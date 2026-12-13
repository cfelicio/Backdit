use super::*;

impl Controller {
    pub(super) async fn try_encode_stripe_from_local_source(
        &self,
        local_path: &std::path::Path,
        backup: &crate::metadata::BackupIntent,
        stripe_idx: u32,
        expected_hashes: &[[u8; 32]],
    ) -> Option<Vec<vault::Shard>> {
        use std::io::{Read, Seek, SeekFrom};

        if expected_hashes.len() != TOTAL_SHARDS || expected_hashes.contains(&[0u8; 32]) {
            return None;
        }
        let stripe_len = backup
            .profile
            .stripe_length(backup.source_size, stripe_idx)
            .ok()?;
        let offset = (stripe_idx as u64).checked_mul(backup.profile.stripe_bytes as u64)?;
        let _permit = self
            .acquire_stripe(backup.profile, stripe_len as u64)
            .await
            .ok()?;

        let path = local_path.to_path_buf();
        let expected_size = backup.source_size;
        let expected = expected_hashes.to_vec();
        let key_bytes = self.encryption_key;
        let nonce = backup.nonce;
        let stripe_ctx = vault::StripeContext::new(
            backup.owner_account_id,
            backup.file_id,
            backup.file_version_id,
            stripe_idx,
        );

        self.workers
            .spawn_blocking(move || {
                let mut file = match std::fs::File::open(&path) {
                    Ok(f) => f,
                    Err(error) => {
                        tracing::info!(
                            path = %path.display(),
                            stripe = stripe_idx,
                            %error,
                            "Local source unavailable for repair; falling back to 8-of-14 P2P reconstruction"
                        );
                        return None;
                    }
                };
                let meta = match file.metadata() {
                    Ok(m) => m,
                    Err(error) => {
                        tracing::info!(
                            path = %path.display(),
                            stripe = stripe_idx,
                            %error,
                            "Local source metadata unreadable; falling back to P2P reconstruction"
                        );
                        return None;
                    }
                };
                if !meta.is_file() || meta.len() != expected_size {
                    tracing::info!(
                        path = %path.display(),
                        stripe = stripe_idx,
                        actual_size = meta.len(),
                        expected_size,
                        "Local source size changed; falling back to 8-of-14 P2P reconstruction"
                    );
                    return None;
                }
                if let Err(error) = file.seek(SeekFrom::Start(offset)) {
                    tracing::debug!(
                        path = %path.display(),
                        stripe = stripe_idx,
                        %error,
                        "Local source seek failed; falling back to P2P reconstruction"
                    );
                    return None;
                }
                let mut buf = vec![0u8; stripe_len];
                if let Err(error) = file.read_exact(&mut buf) {
                    tracing::debug!(
                        path = %path.display(),
                        stripe = stripe_idx,
                        %error,
                        "Local source read failed; falling back to P2P reconstruction"
                    );
                    return None;
                }
                // Release transient read-only handle before CPU encoding.
                drop(file);

                let (chunk_manifest, shards) =
                    match vault::process_chunk(&buf, &key_bytes, &nonce, &stripe_ctx) {
                        Ok(res) => res,
                        Err(error) => {
                            tracing::debug!(
                                path = %path.display(),
                                stripe = stripe_idx,
                                %error,
                                "Local source vault encoding failed; falling back to P2P reconstruction"
                            );
                            return None;
                        }
                    };
                if chunk_manifest.shard_hashes != expected {
                    tracing::info!(
                        path = %path.display(),
                        stripe = stripe_idx,
                        "Local source stripe hash mismatch; falling back to 8-of-14 P2P reconstruction"
                    );
                    return None;
                }
                tracing::info!(
                    path = %path.display(),
                    stripe = stripe_idx,
                    "Reconstructed stripe shards from local source (zero WAN download)"
                );
                Some(shards)
            })
            .await
            .ok()
            .flatten()
    }

    /// Background repair worker that processes due repair jobs.
    pub async fn run_repair_worker(self: Arc<Self>, stop: tokio_util::sync::CancellationToken) {
        let worker_cancel = self.workers.cancellation_token();
        loop {
            if worker_cancel.is_cancelled() || stop.is_cancelled() {
                break;
            }
            let now = match crate::common::time::unix_timestamp() {
                Ok(t) => t,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            };
            let config = self.config.active().repair;
            let bw_config = self.config.active().bandwidth;
            if config.enabled {
                let limit = config.max_concurrent_jobs;
                let due = self
                    .metadata_work(move |db| db.due_repairs(now, limit))
                    .await;
                if let Ok(jobs) = due {
                    for job in jobs {
                        if worker_cancel.is_cancelled() || stop.is_cancelled() {
                            break;
                        }
                        // Phase 12 Decision 3: In metered mode, pause routine/non-critical repairs
                        // Urgent (8..9 surviving) and Critical (< 8 surviving) bypass metered mode.
                        let is_emergency = matches!(
                            job.condition,
                            crate::metadata::repair_policy::RepairCondition::Urgent
                                | crate::metadata::repair_policy::RepairCondition::Critical
                        );
                        if bw_config.metered_mode && !is_emergency {
                            tracing::debug!(?job.key, "Skipping non-critical repair in metered mode");
                            continue;
                        }

                        crate::metrics::dec_repair_queue_dequeued();
                        crate::metrics::mark_repair_started(now);
                        let ctrl = self.clone();
                        let key = job.key;
                        match ctrl.repair_stripe_for_worker(key).await {
                            Ok(super::RepairOutcome::Repaired(repaired_count)) => {
                                let finish_now =
                                    crate::common::time::unix_timestamp().unwrap_or(now);
                                crate::metrics::mark_repair_completed(finish_now);
                                crate::metrics::record_incident(
                                    crate::metrics::IncidentKind::RepairCompleted,
                                    crate::metrics::IncidentSeverity::Info,
                                    format!(
                                        "Auto-repaired {} shard(s) on stripe {}",
                                        repaired_count, key.stripe
                                    ),
                                    Some(key.file.to_string()),
                                    None,
                                );
                            }
                            Ok(
                                super::RepairOutcome::AlreadyHealthy
                                | super::RepairOutcome::DeferredLocalPressure,
                            ) => {
                                crate::metrics::mark_repair_finished_noop();
                            }
                            Err(error) => {
                                let finish_now =
                                    crate::common::time::unix_timestamp().unwrap_or(now);
                                crate::metrics::mark_repair_failed(finish_now);
                                crate::metrics::record_incident(
                                    crate::metrics::IncidentKind::RepairFailed,
                                    crate::metrics::IncidentSeverity::Warning,
                                    format!(
                                        "Stripe {} repair attempt failed; scheduled backoff retry",
                                        key.stripe
                                    ),
                                    Some(key.file.to_string()),
                                    None,
                                );
                                tracing::warn!(%error, ?key, "Background stripe repair failed");
                            }
                        }
                    }
                }
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                _ = worker_cancel.cancelled() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {},
            }
        }
    }
}
