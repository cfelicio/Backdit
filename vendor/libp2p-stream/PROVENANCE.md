Source: crates.io `libp2p-stream 0.5.0-alpha`, upstream rust-libp2p commit
`7171dce2f90c05ba7892d4ba926abb1881db27c7`, directory `protocols/stream`.
The upstream MIT license is included. Public API and negotiation remain unchanged.

Local changes:

- Release each connection's sender when that connection closes, and also in
  `Handler::drop` so connections denied by a sibling `NetworkBehaviour` (which never
  emit `ConnectionClosed`) cannot leak `Shared::senders` entries.
- Replace the lossy single-slot dial notification channel with a queue containing
  at most one pending dial per pending peer, waking the behaviour when work arrives.
  Backdit bounds concurrent open calls and peer ownership before reaching this queue.
- Remove queued dial hints once a connection establishes or dial failure resolves.
- Resolve terminal aborted/self-dial failures so a later open can retry.
- Add unit regressions for burst dial notification and repeated connection cleanup.
- Simplify the package manifest to runtime dependencies and these library tests;
  raise futures minimum to 0.3.32, which provides upstream's `Receiver::try_recv`.

Review this patch when replacing the pinned crate. Upstream integration tests are
not vendored; Backdit's real TCP/QUIC runtime journeys exercise this implementation.
