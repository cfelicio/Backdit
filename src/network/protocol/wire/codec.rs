use super::*;

const INBOUND_READ_CHUNK_BYTES: usize = 64 * 1024;
const OUTBOUND_WRITE_CHUNK_BYTES: usize = 64 * 1024;
const OUTBOUND_PROGRESS_BYTE_INTERVAL: usize = 256 * 1024;
const OUTBOUND_PROGRESS_TIME_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);
const INBOUND_CHUNK_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Clone, Default)]
pub struct PlacementCodec {
    admission: Option<Arc<Admission>>,
    cpu: PlacementCpu,
    reject_inbound_payloads: bool,
}
impl std::fmt::Debug for PlacementCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlacementCodec")
    }
}
impl PlacementCodec {
    pub fn with_admission(admission: Arc<Admission>) -> Self {
        Self {
            admission: Some(admission),
            cpu: PlacementCpu::default(),
            reject_inbound_payloads: false,
        }
    }
    pub(crate) fn with_cpu(mut self, cpu: PlacementCpu) -> Self {
        self.cpu = cpu;
        self
    }
    pub(crate) fn with_reject_inbound_payloads(mut self, reject: bool) -> Self {
        self.reject_inbound_payloads = reject;
        self
    }

    async fn validated_request(&self, request: Request) -> io::Result<Request> {
        let request = self
            .cpu
            .run(move || {
                request.validate(current_time()?)?;
                Ok::<_, io::Error>(request)
            })
            .await??;
        // Admission waiting must not extend packet/session authorization.
        request.validate_shape(current_time()?)?;
        Ok(request)
    }
    async fn validated_response(&self, response: Response) -> io::Result<Response> {
        let response = self
            .cpu
            .run(move || {
                response.validate(current_time()?)?;
                Ok::<_, io::Error>(response)
            })
            .await??;
        response
            .control
            .auth
            .verify(&response.control.body, true, current_time()?)?;
        Ok(response)
    }

    pub(crate) async fn read_stream_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        io: &mut T,
        peer: PeerId,
    ) -> io::Result<Request> {
        self.read_request_frame(io, Some(peer)).await
    }

    async fn read_request_frame<T: AsyncRead + Unpin + Send>(
        &mut self,
        io: &mut T,
        peer: Option<PeerId>,
    ) -> io::Result<Request> {
        let (control, length) = read_control(io, 1).await?;
        let control: RequestControl = serde_json::from_slice(&control).map_err(|_| invalid())?;
        let now = current_time()?;
        control.validate(now)?;
        if length != control.body.payload_length()? {
            return Err(invalid());
        }
        if let Some(peer) = peer {
            // Persistent streams know the authenticated transport peer before
            // allocation. A certificate from another peer cannot consume a
            // session nonce or allocate an unsealed body.
            control
                .auth
                .verify_transport(control.auth.certificate.account_id, peer, &[], now)?;
        }
        // The registry contains only receiver-issued proven sessions. This claim is
        // atomic and consumes the nonce before a body is allocated/read. Transport
        // peer verification remains mandatory at the event handler boundary.
        let permit = match &control.body {
            RequestOperation::Hello | RequestOperation::Prove { .. } => None,
            _ => Some(
                self.admission
                    .as_ref()
                    .ok_or_else(denied)?
                    .admit(&control, now)?,
            ),
        };
        if let (Some(peer), Some(permit)) = (peer, &permit) {
            self.admission
                .as_ref()
                .ok_or_else(denied)?
                .authorize_request_permit(permit, &control, peer, now)?;
        }
        if length > 0
            && self.reject_inbound_payloads
            && matches!(control.body, RequestOperation::Store { .. })
        {
            return Err(denied());
        }
        let mut payload = if length == 0 {
            None
        } else {
            Some(
                self.cpu
                    .run(move || UnsealedPayload::allocate_inbound(length).map_err(memory_error))
                    .await??,
            )
        };
        if let Some(payload) = &mut payload {
            read_payload_chunked(io, payload.as_mut_slice(), INBOUND_CHUNK_IDLE_TIMEOUT).await?;
        }
        let request = Request {
            control,
            payload,
            permit,
            on_wire_progress: None,
        };
        let request = self.validated_request(request).await?;
        if let (Some(peer), Some(permit)) = (peer, &request.permit) {
            self.admission
                .as_ref()
                .ok_or_else(denied)?
                .authorize_request_permit(permit, &request.control, peer, current_time()?)?;
        }
        Ok(request)
    }
    pub(crate) async fn read_stream_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        io: &mut T,
    ) -> io::Result<Response> {
        let (control, length) = read_control(io, 2).await?;
        let control: ResponseControl = serde_json::from_slice(&control).map_err(|_| invalid())?;
        let now = current_time()?;
        control.auth.verify(&control.body, true, now)?;
        if length != control.body.payload_length()? {
            return Err(invalid());
        }
        // This body is ciphertext only. The caller still verifies actual peer,
        // reply correlation, receipt and owner unseal/hash before accepting it.
        let mut payload = self.cpu.run(move || vec![0; length]).await?;
        io.read_exact(&mut payload).await?;
        let response = Response { control, payload };
        self.validated_response(response).await
    }
    pub(crate) async fn write_stream_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        io: &mut T,
        request: Request,
    ) -> io::Result<()> {
        let request = self.validated_request(request).await?;
        let control = serde_json::to_vec(&request.control).map_err(|_| invalid())?;
        let on_progress = request.on_wire_progress.clone();
        let payload = request
            .payload
            .as_ref()
            .map_or(&[][..], UnsealedPayload::as_slice);
        write_frame(io, 1, &control, payload, on_progress.as_ref()).await
    }
    pub(crate) async fn write_stream_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        io: &mut T,
        response: Response,
    ) -> io::Result<()> {
        let response = self.validated_response(response).await?;
        let control = serde_json::to_vec(&response.control).map_err(|_| invalid())?;
        write_frame(io, 2, &control, &response.payload, None).await
    }
    pub async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        io: &mut T,
    ) -> io::Result<Request> {
        let request = self.read_request_frame(io, None).await?;
        require_eof(io).await?;
        Ok(request)
    }

    pub async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        io: &mut T,
    ) -> io::Result<Response> {
        let response = self.read_stream_response(io).await?;
        require_eof(io).await?;
        Ok(response)
    }

    pub async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        io: &mut T,
        request: Request,
    ) -> io::Result<()> {
        self.write_stream_request(io, request).await?;
        io.close().await
    }

    pub async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        io: &mut T,
        response: Response,
    ) -> io::Result<()> {
        self.write_stream_response(io, response).await?;
        io.close().await
    }
}
async fn read_payload_chunked<T: AsyncRead + Unpin + Send>(
    io: &mut T,
    buf: &mut [u8],
    chunk_timeout: std::time::Duration,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let end = (offset + INBOUND_READ_CHUNK_BYTES).min(buf.len());
        let n = tokio::time::timeout(chunk_timeout, io.read(&mut buf[offset..end]))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "inbound payload chunk read timed out",
                )
            })??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "early eof reading inbound payload",
            ));
        }
        offset += n;
    }
    Ok(())
}

async fn read_control<T: AsyncRead + Unpin>(
    io: &mut T,
    direction: u8,
) -> io::Result<(Vec<u8>, usize)> {
    let mut header = [0; HEADER_BYTES];
    io.read_exact(&mut header).await?;
    if &header[..8] != MAGIC
        || crate::common::bytes::read_u16_be(&header, 8) != Some(WIRE_VERSION)
        || header[10] != direction
        || header[11] != 0
    {
        return Err(invalid());
    }
    let control_len = crate::common::bytes::read_u32_be(&header, 12).ok_or_else(invalid)? as usize;
    let payload_len = crate::common::bytes::read_u64_be(&header, 16).ok_or_else(invalid)?;
    if control_len == 0 || control_len > MAX_CONTROL_BYTES || payload_len > MAX_SEALED_BYTES as u64
    {
        return Err(invalid());
    }
    let mut control = vec![0; control_len];
    io.read_exact(&mut control).await?;
    Ok((control, payload_len as usize))
}
async fn write_frame<T: AsyncWrite + Unpin>(
    io: &mut T,
    direction: u8,
    control: &[u8],
    payload: &[u8],
    on_progress: Option<&super::messages::WireProgressCallback>,
) -> io::Result<()> {
    if control.is_empty() || control.len() > MAX_CONTROL_BYTES || payload.len() > MAX_SEALED_BYTES {
        return Err(invalid());
    }
    io.write_all(MAGIC).await?;
    io.write_all(&WIRE_VERSION.to_be_bytes()).await?;
    io.write_all(&[direction, 0]).await?;
    io.write_all(&(control.len() as u32).to_be_bytes()).await?;
    io.write_all(&(payload.len() as u64).to_be_bytes()).await?;
    io.write_all(control).await?;
    if let Some(cb) = on_progress
        && !payload.is_empty()
    {
        let mut offset = 0usize;
        let mut last_reported_bytes = 0usize;
        let mut last_reported_at = std::time::Instant::now();
        while offset < payload.len() {
            let end = (offset + OUTBOUND_WRITE_CHUNK_BYTES).min(payload.len());
            io.write_all(&payload[offset..end]).await?;
            offset = end;
            if offset == payload.len()
                || offset.saturating_sub(last_reported_bytes) >= OUTBOUND_PROGRESS_BYTE_INTERVAL
                || last_reported_at.elapsed() >= OUTBOUND_PROGRESS_TIME_INTERVAL
            {
                cb(offset as u64);
                last_reported_bytes = offset;
                last_reported_at = std::time::Instant::now();
            }
        }
    } else {
        io.write_all(payload).await?;
    }
    io.flush().await
}
async fn require_eof<T: AsyncRead + Unpin>(io: &mut T) -> io::Result<()> {
    let mut trailing = [0; 1];
    if io.read(&mut trailing).await? != 0 {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod slowloris_tests {
    use super::*;
    use futures::io::AsyncRead;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct StalledReader;

    impl AsyncRead for StalledReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn chunked_inbound_payload_read_times_out_promptly_on_stall() {
        let mut reader = StalledReader;
        let mut buf = vec![0u8; 4096];
        let err = read_payload_chunked(&mut reader, &mut buf, std::time::Duration::from_millis(50))
            .await
            .expect_err("stalled stream must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
