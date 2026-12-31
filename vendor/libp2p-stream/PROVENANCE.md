Source: crates.io `libp2p-stream 0.5.0-alpha`, upstream rust-libp2p commit
`7171dce2f90c05ba7892d4ba926abb1881db27c7`, directory `protocols/stream`.
The upstream MIT license is included. Public negotiation remains unchanged, with
one additive constructor (`Behaviour::new_direct_only`).

Local changes:

- Add `Behaviour::new_direct_only()` and `Handler::new_relayed_disabled()` so
  bulk data streams refuse inbound and outbound negotiation over `/p2p-circuit`
  relayed connections. Relayed detection inspects both `local_addr` and
  `remote_addr` on inbound connections and `endpoint.is_relayed() ||
  is_relayed_addr(endpoint.get_remote_address())` on `ConnectionEstablished` to
  match `libp2p-relay 0.22.0`'s `ConnectedPoint::Listener` layout (`local_addr`
  ends with `/p2p-circuit`, `send_back_addr` is bare `/p2p/<peer>`).
- Track active `relayed_connections` in `direct_only` mode and fast-fail
  `DialError::DialPeerConditionFalse` when a peer is relayed-only and lacks any
  direct connection (`Shared::has_connection`), letting concurrent direct dials
  finish normally.
- Release each connection's sender when that connection closes, and also in
  `Handler::drop` so connections denied by a sibling `NetworkBehaviour` (which never
  emit `ConnectionClosed`) cannot leak `Shared::senders` entries.
- Replace the lossy single-slot dial notification channel with a queue containing
  at most one pending dial per pending peer, waking the behaviour when work arrives.
  Backdit bounds concurrent open calls and peer ownership before reaching this queue.
- Remove queued dial hints once a connection establishes or dial failure resolves.
- Resolve terminal aborted/self-dial failures so a later open can retry.
- Recover from poisoned `Shared` mutexes via `unwrap_or_else(|e| e.into_inner())`
  rather than panicking in the swarm loop.
- Add unit regressions for burst dial notification, repeated connection cleanup,
  handler drop cleanup, and `direct_only` inbound/outbound relayed connection
  exclusion (`direct_only_ignores_relayed_connections`).
- Simplify the package manifest to runtime dependencies and these library tests;
  raise futures minimum to 0.3.32, which provides upstream's `Receiver::try_recv`.

Review this patch when replacing the pinned crate. Upstream integration tests are
not vendored; Backdit's real TCP/QUIC runtime journeys exercise this implementation.
