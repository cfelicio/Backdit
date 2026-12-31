use super::*;

impl HostService {
    pub(super) async fn operation(
        &self,
        request: &mut Request,
        peer: PeerId,
        observed_subnet: Option<SubnetPrefix>,
        now: u64,
    ) -> io::Result<([u8; 32], ResponseOperation, Vec<u8>)> {
        let session = request.control.auth.session;
        match &request.control.body {
            RequestOperation::Hello => {
                if request.payload.is_some() {
                    return Err(invalid());
                }
                let challenge = self.admission.hello(&request.control, peer, now)?;
                return Ok((
                    challenge.session,
                    ResponseOperation::Challenge { challenge },
                    vec![],
                ));
            }
            RequestOperation::Prove { .. } => {
                if request.payload.is_some() {
                    return Err(invalid());
                }
                let expires_at = self.admission.prove(&request.control, peer, now)?;
                let pool_open = self.live_pool_open().await;
                return Ok((
                    session,
                    ResponseOperation::Ready {
                        expires_at,
                        pool_open: Some(pool_open),
                    },
                    vec![],
                ));
            }
            _ => {
                // Full payload validation ran on the owned request immediately
                // above; recheck the live capability without another large hash.
                self.admission.authorize_request_permit(
                    request.permit.as_ref().ok_or_else(denied)?,
                    &request.control,
                    peer,
                    now,
                )?;
            }
        }
        let body = request.control.body.clone();
        let owner = request.permit.as_ref().ok_or_else(denied)?.owner();
        let recipient = request.permit.as_ref().ok_or_else(denied)?.recipient();
        if matches!(observed_subnet, Some(SubnetPrefix::Relayed))
            && matches!(
                body,
                RequestOperation::Store { .. }
                    | RequestOperation::Get { .. }
                    | RequestOperation::Audit { .. }
                    | RequestOperation::StoreCapsule { .. }
                    | RequestOperation::GetCapsule { .. }
                    | RequestOperation::GetCapsuleHeader { .. }
            )
        {
            return Err(denied());
        }
        match body {
            RequestOperation::Store {
                placement,
                length,
                sealed_length,
                sealed_root,
                ..
            } => {
                let full_cfg = self.objects.config().active();
                if full_cfg.storage.is_zero_storage(full_cfg.network.profile) {
                    let code =
                        if full_cfg.network.profile == crate::config::NetworkProfile::Bootstrap {
                            RemoteError::BootstrapOnly
                        } else {
                            RemoteError::QuotaExceeded
                        };
                    return Ok((session, ResponseOperation::Error { code }, vec![]));
                }
                let fingerprint = request.control.body.store_fingerprint(owner, recipient)?;
                let db = self.metadata.clone();
                let existing = self.db(move || db.get_hosted_placement(placement)).await?;
                if let Some(record) = &existing {
                    if record.receipt.owner_account_id != owner
                        || record.receipt.host_account_id != self.host_account()
                        || record.receipt.storage_recipient_public_key != recipient
                        || record.receipt.source_size != length
                        || record.receipt.sealed_size != sealed_length
                        || record.receipt.sealed_root != sealed_root
                        || record.receipt.store_fingerprint != fingerprint
                    {
                        return Err(conflict());
                    }
                    if matches!(
                        record.state,
                        HostedPlacementState::DeletePending | HostedPlacementState::Deleted
                    ) {
                        return Err(conflict());
                    }
                    if let Some(object) = self
                        .objects
                        .get_sealed(placement)
                        .await
                        .map_err(object_error)?
                    {
                        verify_object(record, &object)?;
                        // Re-sync a possibly interrupted publication before claiming durability.
                        self.objects
                            .confirm_durable(placement)
                            .await
                            .map_err(object_error)?;
                        let db = self.metadata.clone();
                        let record = record.clone();
                        let committed =
                            self.db(move || db.commit_hosted_placement(&record)).await?;
                        let db = self.metadata.clone();
                        let peer_bytes = peer.to_bytes();
                        self.db(move || db.record_partner_route_hint(owner, &peer_bytes, &[], now))
                            .await?;
                        return Ok((
                            session,
                            ResponseOperation::Stored {
                                receipt: committed.receipt,
                            },
                            vec![],
                        ));
                    }
                    if record.state == HostedPlacementState::Committed {
                        // Loss/corruption is not repaired by replacing an immutable receipt.
                        return Err(internal());
                    }
                } else if self
                    .objects
                    .get_sealed(placement)
                    .await
                    .map_err(object_error)?
                    .is_some()
                {
                    return Err(conflict());
                }
                let full_cfg = self.objects.config().active();
                let storage_cfg = full_cfg.storage.clone();
                let economy_cfg = full_cfg.economy.clone();
                let allow_local =
                    crate::network::address_hygiene::allow_local_network(&full_cfg.network);
                let is_friend = full_cfg.network.is_friend_peer(&peer);
                let is_trusted = economy_cfg.trusted_quota(&owner).is_some();
                let usage = self.objects.usage().await.map_err(object_error)?;
                let subnet_accounts = if !is_trusted
                    && !is_friend
                    && let Some(subnet) = observed_subnet
                    && subnet.enforces_inbound_cap(allow_local)
                {
                    self.subnet_guard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .starter_accounts_for(subnet)
                } else {
                    Vec::new()
                };
                let db = self.metadata.clone();
                let peer_bytes = peer.to_bytes();
                let (total_debt, ledger, committed_objects, subnet_committed_debts, peer_stats) =
                    self.db(move || {
                        let total_debt = db.total_bootstrap_debt()?;
                        let ledger = db.get_or_create_bilateral_ledger(owner, now)?;
                        let committed_objects = db.hosted_object_count_for_owner(owner)?;
                        let peer_stats = match db.get_peer(&peer_bytes)? {
                            Some(stats) => Some(stats),
                            None => db.get_peer_stats_for_account(owner)?,
                        };
                        let mut subnet_debts = Vec::with_capacity(subnet_accounts.len());
                        for acct in subnet_accounts {
                            let debt = if acct == owner {
                                ledger.bootstrap_debt_bytes
                            } else {
                                db.get_bilateral_ledger(acct)?
                                    .map(|mut l| {
                                        l.accrue(now);
                                        if l.bytes_stored_by_peer == 0
                                            && l.balance_byte_seconds >= 0
                                        {
                                            l.bootstrap_debt_bytes
                                        } else {
                                            0
                                        }
                                    })
                                    .unwrap_or(0)
                            };
                            subnet_debts.push((acct, debt));
                        }
                        Ok((
                            total_debt,
                            ledger,
                            committed_objects,
                            subnet_debts,
                            peer_stats,
                        ))
                    })
                    .await?;
                let peer_zero_storage = if let Some(net) = self.network.read().await.clone() {
                    net.zero_storage_peers().await.contains(&peer)
                } else {
                    false
                };
                let relayed_only =
                    !allow_local && matches!(observed_subnet, Some(SubnetPrefix::Relayed));
                let cryptographically_banned = peer_stats
                    .as_ref()
                    .is_some_and(|s| s.is_cryptographically_banned(now));
                let peer_unreachable = peer_stats
                    .as_ref()
                    .is_some_and(|s| s.is_currently_unreachable);
                let starter_loan_eligible =
                    !peer_zero_storage && !relayed_only && !peer_unreachable;
                let usable_bytes = storage_cfg.usable_capacity_bytes_for(full_cfg.network.profile);
                let host_disk_utilization = if usable_bytes == 0 {
                    1.0
                } else {
                    (usage.committed_bytes as f64) / (usable_bytes as f64)
                };
                let elastic_multiplier = peer_stats.as_ref().map_or(1.0, |s| {
                    s.elastic_multiplier(ledger.bytes_stored_by_peer, host_disk_utilization)
                });
                let admission_ctx = crate::storage::PartnerAdmissionContext {
                    elastic_multiplier,
                    starter_loan_eligible,
                    cryptographically_banned,
                };
                let _reservation = match super::InFlightBootstrapReservations::try_reserve(
                    &self.bootstrap_reservations,
                    &self.subnet_guard,
                    super::StoreAdmissionParams {
                        storage_cfg: &storage_cfg,
                        profile: full_cfg.network.profile,
                        economy_cfg: &economy_cfg,
                        allow_local_network: allow_local,
                        is_friend,
                        observed_subnet,
                        committed_bytes: usage.committed_bytes,
                        total_debt,
                        committed_objects,
                        ledger: &ledger,
                        subnet_committed_debts: &subnet_committed_debts,
                        incoming_bytes: length,
                        admission_ctx,
                    },
                ) {
                    Ok(guard) => guard,
                    Err(err) => {
                        let code = match &err {
                            crate::storage::HeadroomError::PeerCryptographicallyBanned => {
                                tracing::warn!(
                                    peer_id = %peer,
                                    owner = %owner,
                                    "Rejected inbound Store from cryptographically banned peer"
                                );
                                RemoteError::Unauthorized
                            }
                            crate::storage::HeadroomError::StarterLoanIneligible { reason } => {
                                tracing::debug!(
                                    peer_id = %peer,
                                    owner = %owner,
                                    reason,
                                    "Rejected unbacked starter Store"
                                );
                                RemoteError::InsufficientCredit
                            }
                            crate::storage::HeadroomError::PhysicalCapacityExceeded { .. }
                            | crate::storage::HeadroomError::TrustedQuotaExceeded { .. }
                            | crate::storage::HeadroomError::UnbackedCapsuleBudgetExceeded {
                                ..
                            } => RemoteError::QuotaExceeded,
                            crate::storage::HeadroomError::DustObjectQuotaExceeded {
                                objects,
                                cap,
                            } => {
                                tracing::debug!(
                                    peer_id = %peer,
                                    owner = %owner,
                                    objects = objects,
                                    cap = cap,
                                    "Rejected Store exceeding per-account dust object quota"
                                );
                                RemoteError::QuotaExceeded
                            }
                            crate::storage::HeadroomError::SubnetBootstrapDebtExceeded {
                                subnet,
                                current,
                                incoming,
                                limit,
                            } => {
                                tracing::warn!(
                                    peer_id = %peer,
                                    owner = %owner,
                                    subnet = %subnet,
                                    current = current,
                                    incoming = incoming,
                                    limit = limit,
                                    "Rejected unbacked Store exceeding per-subnet starter-pool cap"
                                );
                                RemoteError::InsufficientCredit
                            }
                            crate::storage::HeadroomError::AccountDebtCapExceeded {
                                unbacked,
                                cap,
                            } => {
                                tracing::debug!(
                                    peer_id = %peer,
                                    owner = %owner,
                                    unbacked = unbacked,
                                    cap = cap,
                                    "Rejected Store exceeding per-account starter debt cap"
                                );
                                RemoteError::InsufficientCredit
                            }
                            crate::storage::HeadroomError::BootstrapPoolExceeded {
                                current,
                                incoming,
                                limit,
                            } => {
                                tracing::debug!(
                                    peer_id = %peer,
                                    owner = %owner,
                                    current = current,
                                    incoming = incoming,
                                    limit = limit,
                                    "Rejected Store exceeding 5% aggregate starter pool"
                                );
                                RemoteError::InsufficientCredit
                            }
                        };
                        return Ok((session, ResponseOperation::Error { code }, vec![]));
                    }
                };

                let permit = request.permit.take().ok_or_else(denied)?;
                let payload = request.payload.take().ok_or_else(invalid)?;
                let admission = self.admission.clone();
                let object = self
                    .cpu
                    .run(move || {
                        admission.admit_sealed(
                            &permit,
                            peer,
                            placement,
                            length,
                            sealed_root,
                            payload,
                            current_time()?,
                        )
                    })
                    .await??;
                let receipt = StorageReceipt::sign(
                    ReceiptBinding {
                        placement_id: placement,
                        owner_account_id: owner,
                        storage_recipient_public_key: recipient,
                        source_size: length,
                        sealed_size: object.sealed_bytes().len() as u64,
                        sealed_root: object.sealed_root(),
                        sealed_audit_root: object.sealed_audit_root(),
                        store_fingerprint: fingerprint,
                    },
                    current_time()?,
                    self.identity.certificate(),
                    self.identity.device_keypair(),
                )
                .map_err(metadata_error)?;
                let db = self.metadata.clone();
                let prepared = self
                    .db(move || match existing {
                        Some(existing) => db.replace_hosted_preparation(&existing, receipt),
                        None => db.prepare_hosted_placement(receipt),
                    })
                    .await?;
                verify_object(&prepared, &object)?;
                self.checkpoint(Checkpoint::Prepared).await?;
                self.objects.put(object).await.map_err(object_error)?;
                self.checkpoint(Checkpoint::Published).await?;
                let db = self.metadata.clone();
                let committed = self
                    .db(move || db.commit_hosted_placement(&prepared))
                    .await?;
                drop(_reservation);
                let db = self.metadata.clone();
                let peer_bytes = peer.to_bytes();
                self.db(move || db.record_partner_route_hint(owner, &peer_bytes, &[], now))
                    .await?;
                Ok((
                    session,
                    ResponseOperation::Stored {
                        receipt: committed.receipt,
                    },
                    vec![],
                ))
            }
            RequestOperation::Get { placement } | RequestOperation::Audit { placement, .. } => {
                let is_trusted = self
                    .objects
                    .config()
                    .active()
                    .economy
                    .trusted_quota(&owner)
                    .is_some();
                if !is_trusted {
                    let is_audit = matches!(body, RequestOperation::Audit { .. });
                    let allowed = {
                        let mut limiter = self
                            .rpc_rate_limiter
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let now_instant = std::time::Instant::now();
                        if is_audit {
                            limiter.check_audit(peer, now_instant)
                        } else {
                            limiter.check_get(peer, now_instant)
                        }
                    };
                    if !allowed {
                        tracing::debug!(
                            peer_id = %peer,
                            owner = %owner,
                            op = if is_audit { "audit" } else { "get" },
                            "Rate-limiting inbound placement RPC"
                        );
                        return Ok((
                            session,
                            ResponseOperation::Error {
                                code: RemoteError::ResourceUnavailable,
                            },
                            vec![],
                        ));
                    }
                }
                let db = self.metadata.clone();
                let record = self
                    .db(move || db.get_hosted_placement(placement))
                    .await?
                    .ok_or_else(not_found)?;
                if record.receipt.host_account_id != self.host_account()
                    || record.receipt.owner_account_id != owner
                    || record.receipt.storage_recipient_public_key != recipient
                {
                    return Err(denied());
                }
                if record.state == HostedPlacementState::Evicted {
                    return Ok((
                        session,
                        ResponseOperation::Error {
                            code: RemoteError::Evicted,
                        },
                        vec![],
                    ));
                }
                if record.state != HostedPlacementState::Committed {
                    return Err(not_found());
                }
                if let RequestOperation::Audit { block_index, .. } = body {
                    crate::storage::audit::block_length(record.receipt.sealed_size, block_index)
                        .map_err(|_| invalid())?;
                }
                let is_audit_op = matches!(body, RequestOperation::Audit { .. });
                let object = match self.objects.get_sealed(placement).await {
                    Ok(Some(object)) => object,
                    Ok(None) => return Err(not_found()),
                    Err(HostedStorageError::InvalidObject(reason)) => {
                        tracing::warn!(
                            peer_id = %peer,
                            owner = %owner,
                            placement = %placement,
                            reason,
                            "Corrupted local .hosted object detected"
                        );
                        if is_audit_op {
                            let db = self.metadata.clone();
                            let peer_id_bytes = peer.to_bytes();
                            let owner_bytes = owner.as_bytes().to_vec();
                            let _ = self
                                .db(move || {
                                    let _ = db.record_inbound_audit_challenge(
                                        &peer_id_bytes,
                                        false,
                                        now,
                                    );
                                    db.record_inbound_audit_challenge(&owner_bytes, false, now)
                                })
                                .await;
                        }
                        return Err(internal());
                    }
                    Err(err) => return Err(object_error(err)),
                };
                if let Err(err) = verify_object(&record, &object) {
                    tracing::warn!(
                        peer_id = %peer,
                        owner = %owner,
                        placement = %placement,
                        error = %err,
                        "Corrupted local .hosted object failed receipt verification"
                    );
                    if is_audit_op {
                        let db = self.metadata.clone();
                        let peer_id_bytes = peer.to_bytes();
                        let owner_bytes = owner.as_bytes().to_vec();
                        let _ = self
                            .db(move || {
                                let _ =
                                    db.record_inbound_audit_challenge(&peer_id_bytes, false, now);
                                db.record_inbound_audit_challenge(&owner_bytes, false, now)
                            })
                            .await;
                    }
                    return Err(internal());
                }
                if let RequestOperation::Audit {
                    challenge,
                    block_index,
                    ..
                } = body
                {
                    let (block, proof, sealed_root, sealed_audit_root, sealed_size) = self
                        .cpu
                        .run(move || {
                            let (block, proof) =
                                object.audit_block(block_index).map_err(|err| match err {
                                    HostedStorageError::InvalidObject(_) => internal(),
                                    other => object_error(other),
                                })?;
                            Ok::<_, io::Error>((
                                block,
                                proof,
                                object.sealed_root(),
                                object.sealed_audit_root(),
                                object.sealed_bytes().len() as u64,
                            ))
                        })
                        .await??;
                    let db = self.metadata.clone();
                    let peer_id_bytes = peer.to_bytes();
                    let owner_bytes = owner.as_bytes().to_vec();
                    let _ = self
                        .db(move || {
                            let _ = db.record_inbound_audit_challenge(&peer_id_bytes, true, now);
                            db.record_inbound_audit_challenge(&owner_bytes, true, now)
                        })
                        .await;
                    Ok((
                        session,
                        ResponseOperation::Audit {
                            placement,
                            block_index,
                            challenge,
                            sealed_root,
                            sealed_audit_root,
                            sealed_size,
                            proof,
                            draining_deadline: record.draining_deadline,
                        },
                        block,
                    ))
                } else {
                    let db = self.metadata.clone();
                    let peer_id_bytes = peer.to_bytes();
                    let _ = self
                        .db(move || {
                            let _ = db.record_inbound_get_served(&peer_id_bytes, true);
                            let _ = db.update_last_shard_served(&peer_id_bytes, now);
                            Ok(())
                        })
                        .await;
                    Ok((
                        session,
                        ResponseOperation::Found {
                            receipt: record.receipt,
                        },
                        object.into_sealed_bytes(),
                    ))
                }
            }
            RequestOperation::Delete { placement } => {
                let db = self.metadata.clone();
                let current = self
                    .db(move || db.get_hosted_placement(placement))
                    .await?
                    .ok_or_else(not_found)?;
                if current.receipt.owner_account_id != owner
                    || current.receipt.host_account_id != self.host_account()
                {
                    return Err(denied());
                }
                let db = self.metadata.clone();
                let record = self
                    .db(move || db.begin_hosted_delete(placement, owner))
                    .await?
                    .ok_or_else(not_found)?;
                if record.receipt.host_account_id != self.host_account() {
                    return Err(denied());
                }
                if record.state != HostedPlacementState::Deleted {
                    self.checkpoint(Checkpoint::DeleteIntent).await?;
                    self.objects
                        .delete_for_owner(placement, owner)
                        .await
                        .map_err(object_error)?;
                    self.checkpoint(Checkpoint::ObjectDeleted).await?;
                    self.objects
                        .confirm_absent_durable(placement)
                        .await
                        .map_err(object_error)?;
                    let db = self.metadata.clone();
                    self.db(move || db.finish_hosted_delete(&record)).await?;
                }
                Ok((session, ResponseOperation::Deleted { placement }, vec![]))
            }
            RequestOperation::Revoke { revocation } => {
                if revocation.account_id != owner || revocation.revoked_at > now.saturating_add(30)
                {
                    return Err(denied());
                }
                let db = self.metadata.clone();
                let revocation = self
                    .db(move || db.persist_device_revocation(revocation))
                    .await?;
                self.admission.apply_revocation(revocation)?;
                Ok((session, ResponseOperation::Revoked, vec![]))
            }
            RequestOperation::StoreCapsule { locator, length } => {
                let full_cfg = self.objects.config().active();
                if full_cfg.storage.is_zero_storage(full_cfg.network.profile) {
                    let code =
                        if full_cfg.network.profile == crate::config::NetworkProfile::Bootstrap {
                            RemoteError::BootstrapOnly
                        } else {
                            RemoteError::QuotaExceeded
                        };
                    return Ok((session, ResponseOperation::Error { code }, vec![]));
                }
                let payload = request.payload.take().ok_or_else(invalid)?;
                if payload.len() as u64 != length {
                    return Err(invalid());
                }
                let capsule = crate::recovery::capsule::RecoveryCapsule::decode(payload.as_slice())
                    .map_err(|_| invalid())?;
                if capsule.header.owner_account_id != owner || capsule.header.locator != locator {
                    return Err(denied());
                }

                // Check physical usable capacity, per-subnet account cap, and unbacked capsule budget
                let full_cfg = self.objects.config().active();
                let storage_cfg = full_cfg.storage.clone();
                let economy_cfg = full_cfg.economy.clone();
                let allow_local =
                    crate::network::address_hygiene::allow_local_network(&full_cfg.network);
                let is_trusted = economy_cfg.trusted_quota(&owner).is_some();
                let is_friend = full_cfg.network.is_friend_peer(&peer);
                let (usage, capsules) = self
                    .objects
                    .usage_and_capsules()
                    .await
                    .map_err(object_error)?;
                const MAX_CAPSULES_PER_ACCOUNT: usize = 16;
                let old_size = match capsules.get(&(owner, locator)) {
                    Some(&existing_len) => existing_len,
                    None => {
                        let owner_capsule_count =
                            capsules.keys().filter(|(acct, _)| *acct == owner).count();
                        if !is_trusted && owner_capsule_count >= MAX_CAPSULES_PER_ACCOUNT {
                            return Ok((
                                session,
                                ResponseOperation::Error {
                                    code: RemoteError::QuotaExceeded,
                                },
                                vec![],
                            ));
                        }
                        0
                    }
                };
                let capsule_subnet = match observed_subnet {
                    Some(subnet @ (SubnetPrefix::V4(_) | SubnetPrefix::V6(_)))
                        if !is_trusted
                            && !is_friend
                            && subnet.enforces_inbound_cap(allow_local) =>
                    {
                        Some(subnet)
                    }
                    _ => None,
                };
                let subnet_capsule_accounts = if let Some(subnet) = capsule_subnet {
                    self.subnet_guard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .capsule_accounts_for(subnet)
                } else {
                    Vec::new()
                };
                let mut accounts_to_check: std::collections::HashSet<crate::account::AccountId> =
                    capsules.keys().map(|(acct, _)| *acct).collect();
                accounts_to_check.extend(subnet_capsule_accounts.iter().copied());
                let db = self.metadata.clone();
                let (total_debt, ledger, reciprocating_accounts) = self
                    .db(move || {
                        let total_debt = db.total_bootstrap_debt()?;
                        let ledger = db.get_or_create_bilateral_ledger(owner, now)?;
                        let mut reciprocating = std::collections::HashSet::new();
                        for acct in accounts_to_check {
                            let is_recip = if acct == owner {
                                ledger.bytes_stored_by_peer > 0 || ledger.balance_byte_seconds < 0
                            } else if let Some(mut l) = db.get_bilateral_ledger(acct)? {
                                l.accrue(now);
                                l.bytes_stored_by_peer > 0 || l.balance_byte_seconds < 0
                            } else {
                                false
                            };
                            if is_recip {
                                reciprocating.insert(acct);
                            }
                        }
                        Ok((total_debt, ledger, reciprocating))
                    })
                    .await?;
                let is_reciprocating =
                    ledger.bytes_stored_by_peer > 0 || ledger.balance_byte_seconds < 0;
                if !is_reciprocating && let Some(subnet) = capsule_subnet {
                    let reciprocating_in_subnet: Vec<_> = subnet_capsule_accounts
                        .into_iter()
                        .filter(|acct| reciprocating_accounts.contains(acct))
                        .collect();
                    let allowed = self
                        .subnet_guard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .check_capsule_subnet_cap(subnet, owner, &reciprocating_in_subnet);
                    if !allowed {
                        tracing::debug!(
                            peer_id = %peer,
                            owner = %owner,
                            subnet = %subnet,
                            "Rejected unbacked StoreCapsule exceeding per-subnet account cap"
                        );
                        return Ok((
                            session,
                            ResponseOperation::Error {
                                code: RemoteError::QuotaExceeded,
                            },
                            vec![],
                        ));
                    }
                }
                let current_unbacked_without_target: u64 = capsules
                    .iter()
                    .filter(|((acct, loc), _)| {
                        !(*acct == owner && *loc == locator)
                            && economy_cfg.trusted_quota(acct).is_none()
                            && !reciprocating_accounts.contains(acct)
                    })
                    .fold(0u64, |acc, (_, sz)| acc.saturating_add(*sz));
                let net_incoming_bytes = length.saturating_sub(old_size);
                let snapshot = crate::storage::StorageHeadroomSnapshot::compute_for_profile(
                    &storage_cfg,
                    full_cfg.network.profile,
                    usage.committed_bytes,
                    total_debt,
                );
                if let Err(err) = snapshot.admit_capsule_store_with_budget(
                    net_incoming_bytes,
                    is_trusted || is_reciprocating,
                    current_unbacked_without_target,
                    length,
                ) {
                    tracing::debug!(
                        peer_id = %peer,
                        owner = %owner,
                        error = %err,
                        "Rejected StoreCapsule under headroom/unbacked capsule budget"
                    );
                    return Ok((
                        session,
                        ResponseOperation::Error {
                            code: RemoteError::QuotaExceeded,
                        },
                        vec![],
                    ));
                }

                match self.objects.store_capsule(locator, capsule).await {
                    Ok(_old_size) => {
                        if !is_reciprocating && let Some(subnet) = capsule_subnet {
                            self.subnet_guard
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .record_unreciprocated_capsule_account(subnet, owner);
                        }
                        if let Some(net) = self.network.read().await.as_ref() {
                            let _ = net.queue_start_providing(locator).await;
                        }
                        Ok((
                            session,
                            ResponseOperation::CapsuleStored { locator },
                            vec![],
                        ))
                    }
                    Err(HostedStorageError::StaleSequence { .. }) => Ok((
                        session,
                        ResponseOperation::Error {
                            code: RemoteError::StaleSequence,
                        },
                        vec![],
                    )),
                    Err(e) => Err(object_error(e)),
                }
            }
            RequestOperation::GetCapsuleHeader { locator } => {
                let header = self
                    .objects
                    .get_capsule_header(owner, &locator)
                    .await
                    .map_err(object_error)?
                    .ok_or_else(not_found)?;
                if header.owner_account_id != owner {
                    return Err(denied());
                }
                Ok((
                    session,
                    ResponseOperation::CapsuleHeaderFound {
                        header: Box::new(header),
                    },
                    vec![],
                ))
            }
            RequestOperation::GetCapsule { locator } => {
                let capsule = self
                    .objects
                    .get_capsule(owner, &locator)
                    .await
                    .map_err(object_error)?
                    .ok_or_else(not_found)?;
                if capsule.header.owner_account_id != owner {
                    return Err(denied());
                }
                Ok((
                    session,
                    ResponseOperation::CapsuleFound {
                        header: Box::new(capsule.header),
                    },
                    capsule.ciphertext,
                ))
            }
            _ => Err(invalid()),
        }
    }
}
