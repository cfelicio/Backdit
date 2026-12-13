use super::*;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestControl {
    pub auth: PacketAuth,
    pub body: RequestOperation,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseControl {
    pub auth: PacketAuth,
    pub body: ResponseOperation,
}

/// Optional callback invoked with cumulative payload bytes written to the outbound stream.
pub type WireProgressCallback = Arc<dyn Fn(u64) + Send + Sync>;

pub struct Request {
    pub control: RequestControl,
    pub payload: Option<UnsealedPayload>,
    pub(in crate::network::protocol) permit: Option<RequestPermit>,
    pub(crate) on_wire_progress: Option<WireProgressCallback>,
}
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlacementRequest(redacted)")
    }
}
impl Request {
    pub fn signed(
        identity: &IdentityBundle,
        target: Option<AccountId>,
        session: [u8; 32],
        body: RequestOperation,
        payload: Option<UnsealedPayload>,
        now: u64,
    ) -> io::Result<Self> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| invalid())?;
        let auth = PacketAuth::signed(identity, target, session, nonce, &body, false, now)?;
        let request = Self {
            control: RequestControl { auth, body },
            payload,
            permit: None,
            on_wire_progress: None,
        };
        request.validate_shape(now)?;
        Ok(request)
    }

    pub fn with_wire_progress(mut self, callback: Option<WireProgressCallback>) -> Self {
        self.on_wire_progress = callback;
        self
    }
    pub fn authorize<'a>(
        &'a self,
        admission: &Admission,
        actual_peer: PeerId,
        now: u64,
    ) -> io::Result<&'a RequestPermit> {
        self.validate(now)?;
        let permit = self.permit.as_ref().ok_or_else(denied)?;
        admission.authorize_request_permit(permit, &self.control, actual_peer, now)?;
        Ok(permit)
    }
    #[cfg(test)]
    pub(crate) fn admit_for_test(
        &mut self,
        admission: &Admission,
        actual_peer: PeerId,
        now: u64,
    ) -> io::Result<()> {
        self.validate(now)?;
        let permit = admission.admit(&self.control, now)?;
        admission.authorize_request_permit(&permit, &self.control, actual_peer, now)?;
        self.permit = Some(permit);
        Ok(())
    }
    pub fn validate(&self, now: u64) -> io::Result<()> {
        self.validate_shape(now)?;
        if let RequestOperation::Store { sealed_root, .. } = &self.control.body
            && Sha256::digest(self.payload.as_ref().ok_or_else(invalid)?.as_slice())[..]
                != sealed_root[..]
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn validate_shape(&self, now: u64) -> io::Result<()> {
        self.control.validate(now)?;
        let expected = self.control.body.payload_length()?;
        if expected != self.payload.as_ref().map_or(0, UnsealedPayload::len) {
            return Err(invalid());
        }
        Ok(())
    }
}
impl RequestControl {
    pub fn validate(&self, now: u64) -> io::Result<()> {
        self.auth.verify(&self.body, false, now)?;
        match &self.body {
            RequestOperation::Hello if self.auth.session != [0; 32] => return Err(invalid()),
            RequestOperation::Hello => {}
            _ if self.auth.session == [0; 32] || self.auth.target.is_none() => return Err(denied()),
            RequestOperation::Prove { proof } if proof.device_signature.len() != 64 => {
                return Err(invalid());
            }
            RequestOperation::Audit {
                challenge,
                block_index,
                ..
            } if *challenge == [0; 32]
                || *block_index
                    >= (MAX_SEALED_BYTES / crate::storage::audit::BLOCK_BYTES) as u32 =>
            {
                return Err(invalid());
            }
            RequestOperation::Revoke { revocation } => {
                if revocation.peer_id.len() > 128 {
                    return Err(invalid());
                }
                revocation
                    .validate(revocation.account_id)
                    .map_err(|_| denied())?;
            }
            _ => {}
        }
        self.body.payload_length()?;
        Ok(())
    }
}
pub struct Response {
    pub control: ResponseControl,
    pub payload: Vec<u8>,
}
impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlacementResponse(redacted)")
    }
}
impl Response {
    pub(crate) fn recheck_auth(&self, now: u64) -> io::Result<()> {
        self.control.auth.verify(&self.control.body, true, now)
    }
    pub fn signed(
        identity: &IdentityBundle,
        request: &RequestControl,
        session: [u8; 32],
        body: ResponseOperation,
        payload: Vec<u8>,
        now: u64,
    ) -> io::Result<Self> {
        let auth = PacketAuth::signed(
            identity,
            Some(request.auth.certificate.account_id),
            session,
            request.auth.nonce,
            &body,
            true,
            now,
        )?;
        let response = Self {
            control: ResponseControl { auth, body },
            payload,
        };
        response.validate(now)?;
        Ok(response)
    }
    pub fn verify_for(
        &self,
        request: &RequestControl,
        actual_peer: PeerId,
        expected_host: Option<AccountId>,
        revocations: &[DeviceRevocation],
        now: u64,
    ) -> io::Result<()> {
        self.validate(now)
            .map_err(|e| io::Error::new(e.kind(), format!("response.validate: {e}")))?;
        let auth = &self.control.auth;
        let host = expected_host
            .or(request.auth.target)
            .unwrap_or(auth.certificate.account_id);
        auth.verify_transport(host, actual_peer, revocations, now)
            .map_err(|e| io::Error::new(e.kind(), format!("response.verify_transport: {e}")))?;
        if auth.target != Some(request.auth.certificate.account_id)
            || auth.nonce != request.auth.nonce
            || (!matches!(request.body, RequestOperation::Hello)
                && auth.session != request.auth.session)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "response target/nonce/session mismatch",
            ));
        }
        // A host signature alone cannot turn a reply for another operation into success.
        let correlated = match (&request.body, &self.control.body) {
            (_, ResponseOperation::Error { .. }) => true,
            (RequestOperation::Hello, ResponseOperation::Challenge { challenge }) => {
                challenge.host == host
                    && challenge.owner == request.auth.certificate.account_id
                    && challenge.peer == request.auth.certificate.peer_id
                    && challenge.session == auth.session
                    && auth.session != [0; 32]
                    && challenge.recipient == request.auth.certificate.storage_recipient_public_key
                    && challenge.device_public_key == request.auth.certificate.device_public_key
                    && challenge.certificate_serial == request.auth.certificate.serial
            }
            (RequestOperation::Prove { .. }, ResponseOperation::Ready { expires_at, .. }) => {
                *expires_at > now
                    && *expires_at <= now.saturating_add(900 + MAX_FUTURE_SKEW)
                    && *expires_at <= request.auth.certificate.expires_at
            }
            (
                RequestOperation::Store {
                    placement,
                    length,
                    sealed_length,
                    sealed_root,
                    ..
                },
                ResponseOperation::Stored { receipt },
            ) => {
                receipt.placement_id == *placement
                    && receipt.source_size == *length
                    && receipt.sealed_size == *sealed_length
                    && receipt.sealed_root == *sealed_root
                    && receipt.store_fingerprint
                        == request.body.store_fingerprint(
                            request.auth.certificate.account_id,
                            request.auth.certificate.storage_recipient_public_key,
                        )?
            }
            (RequestOperation::Get { placement }, ResponseOperation::Found { receipt }) => {
                receipt.placement_id == *placement
            }
            (
                RequestOperation::Delete { placement },
                ResponseOperation::Deleted { placement: reply },
            ) => placement == reply,
            (
                RequestOperation::Audit {
                    placement,
                    challenge,
                    block_index,
                },
                ResponseOperation::Audit {
                    placement: reply,
                    challenge: nonce,
                    block_index: reply_index,
                    ..
                },
            ) => placement == reply && challenge == nonce && block_index == reply_index,
            (RequestOperation::Revoke { .. }, ResponseOperation::Revoked) => true,
            (
                RequestOperation::StoreCapsule { locator, .. },
                ResponseOperation::CapsuleStored { locator: reply },
            ) => locator == reply,
            (
                RequestOperation::GetCapsuleHeader { locator },
                ResponseOperation::CapsuleHeaderFound { header },
            ) => header.locator == *locator,
            (
                RequestOperation::GetCapsule { locator },
                ResponseOperation::CapsuleFound { header },
            ) => header.locator == *locator,
            _ => false,
        };
        if !correlated {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "response body not correlated with request",
            ));
        }
        if let ResponseOperation::Stored { receipt } | ResponseOperation::Found { receipt } =
            &self.control.body
        {
            receipt.verify_account(host, revocations).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "receipt.verify_account failed",
                )
            })?;
            if receipt.stored_at > now.saturating_add(MAX_FUTURE_SKEW) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("receipt.stored_at {} > now+skew {}", receipt.stored_at, now),
                ));
            }
            if matches!(self.control.body, ResponseOperation::Stored { .. })
                && (receipt.stored_at < now.saturating_sub(REQUEST_TTL)
                    || receipt.host_device_peer_id != actual_peer.to_bytes())
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "receipt.stored_at {} stale or host_device_peer_id mismatch (now={})",
                        receipt.stored_at, now
                    ),
                ));
            }
            if receipt.owner_account_id != request.auth.certificate.account_id
                || receipt.storage_recipient_public_key
                    != request.auth.certificate.storage_recipient_public_key
            {
                return Err(denied());
            }
        }
        Ok(())
    }
    pub fn validate(&self, now: u64) -> io::Result<()> {
        self.control.auth.verify(&self.control.body, true, now)?;
        if self.control.auth.target.is_none()
            || self.payload.len() != self.control.body.payload_length()?
        {
            return Err(invalid());
        }
        match &self.control.body {
            ResponseOperation::Found { receipt } => {
                if Sha256::digest(&self.payload)[..] != receipt.sealed_root[..] {
                    return Err(invalid());
                }
                if crate::storage::audit::SealedAuditTree::new(&self.payload)
                    .map_err(|_| invalid())?
                    .root()
                    != receipt.sealed_audit_root
                {
                    return Err(invalid());
                }
            }
            ResponseOperation::Audit {
                sealed_size,
                block_index,
                proof,
                sealed_audit_root,
                ..
            } => {
                crate::storage::audit::verify(
                    *sealed_size,
                    *block_index,
                    &self.payload,
                    proof,
                    *sealed_audit_root,
                )
                .map_err(|_| invalid())?;
            }
            ResponseOperation::Stored { receipt } => receipt.validate().map_err(|_| invalid())?,
            ResponseOperation::Challenge { challenge } => {
                challenge.clone().into_challenge()?;
            }
            ResponseOperation::CapsuleFound { header } => {
                if header.ciphertext_len != self.payload.len() as u64 {
                    return Err(invalid());
                }
                if *blake3::hash(&self.payload).as_bytes() != header.ciphertext_hash {
                    return Err(invalid());
                }
                header.verify_signature().map_err(|_| invalid())?;
            }
            ResponseOperation::CapsuleHeaderFound { header } => {
                header.verify_signature().map_err(|_| invalid())?;
            }
            _ => {}
        }
        Ok(())
    }
}
