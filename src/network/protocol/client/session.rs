use super::*;

impl PlacementClient {
    /// Re-establish an account-pinned route and recipient proof before scheduling work.
    pub async fn authenticate(&self) -> Result<(), NetworkError> {
        let cancel = self.workers.cancellation_token();
        tokio::select! {
            _ = cancel.cancelled() => Err(NetworkError::ChannelClosed),
            result = tokio::time::timeout(Duration::from_secs(120), async {
                let mut session = self.session.lock().await;
                self.ensure_session(&mut session).await.map(|_| ())
            }) => result.map_err(|_| NetworkError::PeerUnreachable("Placement proof deadline exceeded".into()))?,
        }
    }
    pub(super) fn validate_receipt(&self, receipt: &StorageReceipt) -> Result<(), NetworkError> {
        receipt
            .verify_account(self.endpoint.account, &self.revocations())
            .map_err(|_| NetworkError::CorruptedPlacement)?;
        if receipt.owner_account_id != self.identity.account().account_id()
            || receipt.storage_recipient_public_key
                != self.identity.account().storage_recipient_public()
        {
            return Err(NetworkError::PlacementAuthenticationFailed);
        }
        Ok(())
    }

    pub(super) async fn ensure_session(
        &self,
        state: &mut Option<Session>,
    ) -> Result<[u8; 32], NetworkError> {
        let wall_time = now()?;
        if let Some(session) = state.as_ref()
            && wall_time.saturating_add(10) < session.expires_at
        {
            return Ok(session.token);
        }
        let discovered = self
            .discovery_challenge
            .lock()
            .await
            .take()
            .filter(|reply| discovery_challenge_is_fresh(reply, wall_time));
        let mut candidate = discovered;
        loop {
            let used_discovered = candidate.is_some();
            match self.establish_session(candidate.take()).await {
                Ok(session) => {
                    let token = session.token;
                    *state = Some(session);
                    return Ok(token);
                }
                Err(error)
                    if used_discovered
                        && matches!(
                            error,
                            NetworkError::PlacementAuthenticationFailed
                                | NetworkError::PlacementRejected(
                                    RemoteError::Unauthorized
                                        | RemoteError::Expired
                                        | RemoteError::Replay
                                )
                        ) =>
                {
                    // Cached discovery challenges expire after REQUEST_TTL (120s) or may be
                    // evicted on host restart; fall back once to a fresh Hello handshake.
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn establish_session(
        &self,
        discovered: Option<Response>,
    ) -> Result<Session, NetworkError> {
        let wall_time = now()?;
        let reply = if let Some(reply) = discovered {
            reply
        } else {
            let hello = Request::signed(
                &self.identity,
                Some(self.endpoint.account),
                [0; 32],
                RequestOperation::Hello,
                None,
                wall_time,
            )
            .map_err(|_| NetworkError::PlacementAuthenticationFailed)?;
            self.network
                .placement_request(self.endpoint.peer, hello, self.revocations())
                .await?
        };
        reject_error(&reply)?;
        let ResponseOperation::Challenge { challenge } = reply.control.body else {
            return Err(NetworkError::PlacementAuthenticationFailed);
        };
        let token = reply.control.auth.session;
        let challenge = challenge
            .into_challenge()
            .map_err(|_| NetworkError::PlacementAuthenticationFailed)?;
        let expected = StorageConnection {
            account: self.identity.account().account_id(),
            peer: self.identity.device_keypair().public().to_peer_id(),
            session: token,
        };
        let identity = self.identity.clone();
        let host = self.endpoint.account;
        let peer = self.endpoint.peer;
        let proof = self
            .workers
            .spawn_blocking(move || {
                let local_now = now()?;
                sealing::answer_challenge(
                    identity.account(),
                    identity.device_keypair(),
                    &challenge,
                    ProofRecipientContext {
                        host,
                        connection: &expected,
                        now: local_now,
                    },
                )
                .map_err(|err| {
                    tracing::warn!(
                        peer = %peer,
                        error = %err,
                        local_now,
                        challenge_issued_at = challenge.issued_at,
                        challenge_expires_at = challenge.expires_at,
                        "Placement answer_challenge failed"
                    );
                    sealing_error(err)
                })
            })
            .await
            .map_err(|_| NetworkError::PlacementAuthenticationFailed)??;
        let prove = Request::signed(
            &self.identity,
            Some(self.endpoint.account),
            token,
            RequestOperation::Prove {
                proof: proof.into(),
            },
            None,
            now()?,
        )
        .map_err(|err| {
            tracing::warn!(peer = %self.endpoint.peer, error = %err, "Failed to sign Prove request");
            NetworkError::PlacementAuthenticationFailed
        })?;
        let reply = self
            .network
            .placement_request(self.endpoint.peer, prove, self.revocations())
            .await?;
        reject_error(&reply)?;
        let ResponseOperation::Ready {
            expires_at,
            pool_open,
        } = reply.control.body
        else {
            return Err(NetworkError::PlacementAuthenticationFailed);
        };
        if let Some(open) = pool_open {
            if let Some(ref closed_set) = self.pool_closed_peers {
                let mut guard = closed_set.lock().unwrap_or_else(|e| e.into_inner());
                if !open {
                    guard.insert(self.endpoint.peer);
                } else {
                    guard.remove(&self.endpoint.peer);
                }
            }
            self.network
                .try_record_peer_pool_status(self.endpoint.peer, Some(open));
        }
        Ok(Session { token, expires_at })
    }

    pub(super) async fn exchange(
        &self,
        body: RequestOperation,
        source: Option<Arc<[u8]>>,
    ) -> Result<Response, NetworkError> {
        self.exchange_with_progress(body, source, true, None).await
    }

    pub(super) async fn exchange_with_retry_policy(
        &self,
        body: RequestOperation,
        source: Option<Arc<[u8]>>,
        retry_unreachable: bool,
    ) -> Result<Response, NetworkError> {
        self.exchange_with_progress(body, source, retry_unreachable, None)
            .await
    }

    pub(super) async fn exchange_with_progress(
        &self,
        body: RequestOperation,
        source: Option<Arc<[u8]>>,
        retry_unreachable: bool,
        on_progress: Option<crate::network::protocol::wire::WireProgressCallback>,
    ) -> Result<Response, NetworkError> {
        let cancel = self.workers.cancellation_token();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(NetworkError::ChannelClosed),
            result = tokio::time::timeout(
                Duration::from_secs(120),
                self.exchange_inner(body, source, retry_unreachable, on_progress),
            ) =>
                result.map_err(|_| NetworkError::PeerUnreachable("Placement operation deadline exceeded".into()))?,
        }
    }

    async fn exchange_inner(
        &self,
        body: RequestOperation,
        source: Option<Arc<[u8]>>,
        retry_unreachable: bool,
        on_progress: Option<crate::network::protocol::wire::WireProgressCallback>,
    ) -> Result<Response, NetworkError> {
        let mut state = self.session.lock().await;
        let cancel = self.workers.cancellation_token();
        for attempt in 0..3 {
            if self.workers.cancellation_token().is_cancelled() {
                return Err(NetworkError::ChannelClosed);
            }
            let outcome = async {
                let token = self.ensure_session(&mut state).await?;
                let identity = self.identity.clone();
                let endpoint = self.endpoint;
                let source = source.clone();
                let body = body.clone();
                let progress = on_progress.clone();
                let request = self
                    .cpu
                    .run(move || {
                        let payload = match source {
                            Some(source) => {
                                let mut buffer = UnsealedPayload::allocate(source.len())
                                    .map_err(sealing_error)?;
                                buffer.as_mut_slice().copy_from_slice(&source);
                                Some(buffer)
                            }
                            None => None,
                        };
                        Request::signed(
                            &identity,
                            Some(endpoint.account),
                            token,
                            body,
                            payload,
                            now()?,
                        )
                        .map(|req| req.with_wire_progress(progress))
                        .map_err(|err| {
                            tracing::warn!(peer = %endpoint.peer, error = %err, "Failed to sign placement request");
                            NetworkError::PlacementAuthenticationFailed
                        })
                    })
                    .await
                    .map_err(cpu_error)??;
                let reply = self
                    .network
                    .placement_request(self.endpoint.peer, request, self.revocations())
                    .await?;
                reject_error(&reply)?;
                Ok(reply)
            }
            .await;
            match outcome {
                Ok(reply) => return Ok(reply),
                Err(error) => {
                    let auth_renew = matches!(
                        error,
                        NetworkError::PlacementRejected(
                            RemoteError::Unauthorized | RemoteError::Expired | RemoteError::Replay
                        )
                    );
                    let renew = auth_renew
                        || (retry_unreachable && matches!(error, NetworkError::PeerUnreachable(_)));
                    let retry = renew
                        || (retry_unreachable
                            && matches!(
                                error,
                                NetworkError::ResourceUnavailable
                                    | NetworkError::PlacementRejected(
                                        RemoteError::ResourceUnavailable
                                    )
                            ));
                    if renew {
                        *state = None;
                    }
                    if !retry || attempt == 2 {
                        return Err(error);
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => return Err(NetworkError::ChannelClosed),
                        _ = tokio::time::sleep(Duration::from_millis(100 * (attempt + 1))) => {},
                    }
                }
            }
        }
        Err(NetworkError::ResourceUnavailable)
    }
}
