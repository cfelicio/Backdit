//! Restore waits are disposable; admitted verification/cache producers retain
//! their operation and stripe ownership through completion or output disposal.
use super::{
    Controller, ControllerError,
    retrieval::{Candidate, RetrievalPlanner},
};
use crate::{
    metadata::PlacementId,
    network::{
        NetworkError,
        protocol::{HostEndpoint, RemoteError},
    },
    vault::Shard,
    workers::PlacementCpu,
};
use futures::{
    StreamExt,
    future::{AbortHandle, Abortable},
    stream::FuturesUnordered,
};
use std::{collections::HashMap, sync::Arc, time::Instant};

impl Controller {
    pub(super) async fn retrieve_pieces(
        &self,
        candidates: Vec<Candidate<HostEndpoint>>,
        ids: Vec<PlacementId>,
        needed: usize,
        chunk: u32,
        lease: Arc<tokio::sync::OwnedSemaphorePermit>,
        hashes: &[[u8; 32]],
    ) -> Result<Vec<Shard>, ControllerError> {
        let started_capacity = candidates.len().max(1);
        let mut planner = RetrievalPlanner::new(candidates, needed)
            .map_err(|_| ControllerError::Internal("Invalid retrieval candidates".into()))?;
        let mut requests = FuturesUnordered::new();
        let mut aborts = HashMap::new();
        // One notification per bounded candidate, emitted only while this loop
        // polls its at-most-eight request futures. Drain before polling more.
        let (started_tx, mut started_rx) = tokio::sync::mpsc::channel(started_capacity);
        let mut pieces = Vec::with_capacity(needed);
        let mut local_pressure = false;
        let cancel = self.workers.cancellation_token();
        loop {
            while let Some(token) = self
                .owner_transfers
                .with_retrieval_quality(|quality| planner.next(quality, Instant::now()))
            {
                let candidate = planner
                    .queue(token)
                    .map_err(|_| ControllerError::Internal("Invalid retrieval start".into()))?;
                let id = ids[token];
                let transfers = self.owner_transfers.clone();
                let cpu = PlacementCpu::with_workers(self.workers.clone());
                let lease = lease.clone();
                let started_tx = started_tx.clone();
                let (abort, registration) = AbortHandle::new_pair();
                aborts.insert(token, abort);
                requests.push(async move {
                    let result = Abortable::new(
                        async move {
                            let (bytes, guards) = transfers
                                .get_verified_leased_observed(id, lease, move |at| {
                                    let _ = started_tx.try_send((token, at));
                                })
                                .await?;
                            cpu.run(move || (candidate.piece, bytes.as_slice().to_vec(), guards))
                                .await
                                .map_err(|_| {
                                    ControllerError::Network(NetworkError::ResourceUnavailable)
                                })
                        },
                        registration,
                    )
                    .await;
                    (token, result)
                });
            }
            if planner.remaining() == 0 || requests.is_empty() {
                break;
            }
            let stall = self
                .owner_transfers
                .with_retrieval_quality(|quality| planner.next_stall(quality, Instant::now()));
            let deadline = async {
                if let Some((_, at)) = stall {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
                } else {
                    futures::future::pending::<()>().await;
                }
            };
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(NetworkError::ChannelClosed.into()),
                started = started_rx.recv() => {
                    if let Some((token, at)) = started { planner.admitted(token, at); }
                    continue;
                }
                next = requests.next() => next,
                _ = deadline => {
                    if let Some((token, _)) = stall {
                        planner.finish(token, false);
                        if let Some(abort) = aborts.remove(&token) { abort.abort(); }
                    }
                    continue;
                }
            };
            let Some((token, result)) = next else {
                break;
            };
            aborts.remove(&token);
            match result {
                Ok(Ok((index, bytes, guards))) => {
                    planner.finish(token, true);
                    // Cache validation/publication runs in one owned blocking
                    // producer, retaining the existing buffer and both guards.
                    let (bytes, _guards, cached) = self
                        .shard_store
                        .put_retained(hashes[index], bytes, guards)
                        .await
                        .map_err(|_| NetworkError::ResourceUnavailable)?;
                    if let Err(error) = cached {
                        tracing::warn!(%error, "Verified restore piece could not be cached");
                    }
                    pieces.push(Shard {
                        chunk_index: chunk,
                        shard_index: index as u8,
                        data: bytes,
                    });
                }
                Ok(Err(ControllerError::Network(error))) => {
                    planner.finish(token, false);
                    match error {
                        NetworkError::ChannelClosed | NetworkError::Shutdown(_) => {
                            return Err(error.into());
                        }
                        NetworkError::ResourceUnavailable
                        | NetworkError::PlacementRejected(
                            RemoteError::ResourceUnavailable | RemoteError::Internal,
                        ) => local_pressure = true,
                        _ => {}
                    }
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => {
                    planner.finish(token, false);
                }
            }
        }
        // Dropping unresolved waiters stops surplus requests. Owned producers
        // keep their guards; historical placements/receipts are never changed.
        drop(requests);
        if pieces.len() < needed && local_pressure {
            return Err(NetworkError::ResourceUnavailable.into());
        }
        Ok(pieces)
    }
}
