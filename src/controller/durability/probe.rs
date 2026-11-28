use super::*;

impl Controller {
    /// Passive read wrapper used by list/detail/status projections (zero P2P traffic).
    pub fn file_durability(&self, manifest: &crate::metadata::FileManifest) -> DurabilityFacts {
        self.file_durability_passive(manifest)
    }

    /// Record verified durability facts produced by an explicit Merkle audit, post-repair verification,
    /// or Sentinel verification.
    pub fn record_verified_durability(&self, file: Uuid, facts: DurabilityFacts) {
        self.durability.record_verified(&self.db, file, facts);
    }

    /// Trigger an active post-repair verification in the background, strictly gated by
    /// `metered_mode` and `routine_audits_allowed`.
    pub fn trigger_post_repair_verification(&self, file: Uuid, size: u64) {
        if !self.routine_audits_allowed() || self.workers.cancellation_token().is_cancelled() {
            return;
        }
        let now = Instant::now();
        let token = {
            let mut cache = self
                .durability
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.active >= MAX_OBSERVATIONS {
                return;
            }
            if let Some(entry) = cache.entries.get(&file)
                && (entry.refreshing || entry.retry_at > now)
            {
                return;
            }
            if !cache.entries.contains_key(&file) && cache.entries.len() >= MAX_VERIFIED_FILES {
                let oldest = cache
                    .entries
                    .iter()
                    .filter(|(_, e)| !e.refreshing)
                    .min_by_key(|(_, e)| e.expires)
                    .map(|(id, _)| *id);
                if let Some(id) = oldest {
                    cache.entries.remove(&id);
                } else {
                    return;
                }
            }
            let prev = cache.entries.get(&file).and_then(|e| e.facts.observed_at);
            cache.active += 1;
            let token = Uuid::new_v4();
            cache.entries.insert(
                file,
                Entry {
                    token,
                    facts: DurabilityFacts::unknown(
                        size,
                        crate::metadata::StripeProfile::default(),
                        prev,
                    ),
                    expires: now,
                    retry_at: now + RETRY_AFTER,
                    refreshing: true,
                },
            );
            token
        };

        let controller = self.clone();
        let monitor = self.durability.clone();
        let workers = self.workers.clone();
        let guard = ObservationGuard {
            monitor: monitor.clone(),
            file,
            token,
        };
        workers.spawn(async move {
            let _guard = guard;
            let cancel = controller.workers.cancellation_token();
            tracing::debug!(%file, "durability post-repair observation worker spawned");
            let result = tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::debug!(%file, "durability observation worker cancelled");
                    None
                }
                res = tokio::time::timeout(OBSERVATION_DEADLINE, controller.observe_file_durability(file, size)) => {
                    match res {
                        Ok(Ok(facts)) => {
                            tracing::debug!(%file, ?facts.state, ?facts.reachable_shards, ?facts.min_independent_hosts, "durability observation SUCCEEDED");
                            Some(facts)
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(%file, %err, "durability observation FAILED with error");
                            None
                        }
                        Err(_) => {
                            tracing::warn!(%file, "durability observation TIMED OUT after deadline");
                            None
                        }
                    }
                }
            };
            let mut cache = monitor.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = cache.entries.get_mut(&file)
                && entry.token == token
                && let Some(facts) = result
            {
                entry.facts = facts;
                entry.expires = Instant::now() + FRESH_FOR;
                drop(cache);
                controller.db.bump_summary_epoch();
            }
        });
    }

    pub fn invalidate_file_durability(&self, file: Uuid) {
        self.durability
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .remove(&file);
        self.db.bump_summary_epoch();
    }

    pub(crate) async fn observe_file_durability(
        &self,
        file: Uuid,
        size: u64,
    ) -> Result<DurabilityFacts, ControllerError> {
        let observed_at = crate::common::time::unix_timestamp()?;
        tracing::debug!(%file, size, "observe_file_durability started");
        let db = self.db.clone();
        let backup = self
            .workers
            .spawn_blocking(move || {
                let manifest = db.get_storage_manifest(file)?;
                let backup = db.get_backup_intent(manifest.id)?.ok_or_else(|| {
                    crate::metadata::MetadataError::InvalidRecord(
                        "File has no backup intent".into(),
                    )
                })?;
                if manifest.size != size
                    || manifest.size != backup.source_size
                    || manifest.content_hash != backup.source_hash
                    || manifest.nonce != backup.nonce
                    || manifest.profile != backup.profile
                {
                    return Err(crate::metadata::MetadataError::InvalidRecord(
                        "Durability manifest binding mismatch".into(),
                    ));
                }
                Ok::<_, crate::metadata::MetadataError>(backup)
            })
            .await
            .map_err(|_| ControllerError::Internal("Durability metadata worker failed".into()))??;
        let logical = file;
        let file = backup.file_id;
        let chunks = backup.profile.stripe_count(size)? as u64;
        tracing::debug!(%file, chunks, "observe_file_durability backup resolved");
        let mut minimum = crate::config::TOTAL_SHARDS;
        let mut independent = crate::config::TOTAL_SHARDS;
        let mut shards = 0;
        for chunk in 0..chunks {
            let db = self.db.clone();
            let account = backup.owner_account_id;
            let now = crate::common::time::unix_timestamp()?;
            let rows = self
                .workers
                .spawn_blocking(move || {
                    let hashes = db.get_shard_hashes_for_chunk(&file, chunk as u32).ok();
                    let mut usable = Vec::new();
                    let placements =
                        db.placements_for_chunk(file, backup.file_version_id, chunk)?;
                    for (journal, row) in placements {
                        if journal.state != JournalState::Committed
                            || row.state != PlacementState::Committed
                        {
                            continue;
                        }
                        let index = row.shard_index as usize;
                        if row.owner_account_id != account {
                            continue;
                        }
                        if let Some(ref h_list) = hashes
                            && let Some(expected_hash) = h_list.get(index)
                            && *expected_hash != [0u8; 32]
                            && expected_hash != &row.source_hash
                        {
                            return Err(crate::metadata::MetadataError::InvalidRecord(
                                "Durability placement binding mismatch".into(),
                            ));
                        }
                        let host = row.host.as_ref().ok_or_else(|| {
                            crate::metadata::MetadataError::InvalidRecord(
                                "Durability host missing".into(),
                            )
                        })?;
                        if db
                            .get_peer(&host.device_peer_id)?
                            .is_some_and(|p| p.ban_state(now).is_banned())
                        {
                            continue;
                        }
                        usable.push(row);
                    }
                    Ok::<_, crate::metadata::MetadataError>(usable)
                })
                .await
                .map_err(|_| {
                    ControllerError::Internal("Durability placement worker failed".into())
                })??;
            tracing::debug!(%file, chunk, row_count = rows.len(), "probing rows for chunk");
            let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
            let mut probes = stream::iter(rows.into_iter().map(|row| {
                let transfers = self.owner_transfers.clone();
                let db = self.db.clone();
                let workers = self.workers.clone();
                async move {
                    let Some(host) = row.host.as_ref().map(|h| h.account_id) else {
                        return Err(ControllerError::Internal(
                            "Validated placement missing host".into(),
                        ));
                    };
                    let mut last_err = None;
                    for attempt in 0..10 {
                        match transfers.audit_background(row.id).await {
                            Ok(()) => {
                                let id = row.id;
                                let still_current = workers
                                    .spawn_blocking(move || db.get_placement(id))
                                    .await
                                    .map_err(|_| {
                                        ControllerError::Internal(
                                            "Durability state worker failed".into(),
                                        )
                                    })??
                                    .is_some_and(|current| current == row);
                                return Ok(
                                    still_current.then_some((row.shard_index as usize, host))
                                );
                            }
                            Err(ControllerError::Network(
                                crate::network::NetworkError::ResourceUnavailable
                                | crate::network::NetworkError::ChannelClosed
                                | crate::network::NetworkError::PlacementRejected(
                                    crate::network::protocol::RemoteError::ResourceUnavailable
                                    | crate::network::protocol::RemoteError::Internal,
                                ),
                            )) => {
                                last_err = Some(ControllerError::Network(
                                    crate::network::NetworkError::ResourceUnavailable,
                                ));
                                if transfers.is_metered() {
                                    break;
                                }
                                if attempt < 9 {
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                }
                            }
                            Err(ControllerError::Network(_)) => return Ok(None),
                            Err(error) => return Err(error),
                        }
                    }
                    if let Some(err) = last_err {
                        Err(err)
                    } else {
                        Ok(None)
                    }
                }
            }))
            .buffer_unordered(2);
            while let Some(result) = probes.next().await {
                if let Some((shard, host)) = result? {
                    graph[shard].push(host);
                }
            }
            let present = graph.iter().filter(|hosts| !hosts.is_empty()).count();
            minimum = minimum.min(present);
            independent = independent.min(independent_shard_hosts(&graph));
            shards += present;
            tracing::debug!(%file, chunk, present, minimum, independent, "chunk probes finished");
        }
        let db = self.db.clone();
        let expected = backup.clone();
        self.workers
            .spawn_blocking(move || {
                let manifest = db.get_storage_manifest(logical)?;
                if db.get_backup_intent(file)?.as_ref() != Some(&expected) {
                    return Err(crate::metadata::MetadataError::InvalidRecord(
                        "Durability changed during observation".into(),
                    ));
                }
                if manifest.size != expected.source_size
                    || manifest.content_hash != expected.source_hash
                    || manifest.nonce != expected.nonce
                    || manifest.profile != expected.profile
                {
                    return Err(crate::metadata::MetadataError::InvalidRecord(
                        "Durability changed during observation".into(),
                    ));
                }
                Ok::<_, crate::metadata::MetadataError>(())
            })
            .await
            .map_err(|_| {
                ControllerError::Internal("Durability publication worker failed".into())
            })??;
        tracing::debug!(%file, shards, minimum, independent, "observe_file_durability completed successfully");
        Ok(DurabilityFacts::observed(
            size,
            backup.profile,
            backup.policy,
            shards,
            minimum,
            independent,
            observed_at,
        ))
    }
}
