Fork of `ironrdp-acceptor` 0.12.0.

## Input backlog limit

While it waits for the client's Font List PDU, `FinalizationSequence` keeps every other PDU
for replay, with no limit on their number or size, so a client that never sends the Font
List makes the server hold everything it sends (GHSA-38vq-c9v3-255x). The fork caps the
backlog at 16 MiB and ends the handshake past it. Each entry is charged 64 bytes on top of
its length: an entry is its own allocation, and without the charge a client sending 2-byte
PDUs would hold many times the cap.

Upstream caps the same backlog at 16 MiB of payload in 0.13.0, without the per-entry
charge. 0.13.0 needs `ironrdp-async` / `ironrdp-connector` 0.13, the generation after the
one the vendored `ironrdp-server` snapshot builds against.

## Auto-reconnect packets the server cannot verify

A Client Info PDU that carries an Auto-Reconnect Packet skips `handle_credentials`: the
acceptor leaves the client to the server, which verifies the packet only once the handshake
is over. Any client can send such a packet, so it gets through capability exchange and
finalization with nothing about it checked. `Acceptor::set_honor_auto_reconnect(false)`
drops the packet, and the client's credentials are then handled as for any other logon;
`ironrdp-server` (vendored) passes `false` whenever it holds no cookie a packet could
verify against. Not upstream.

## Manifest

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, so this vendored path dependency's warnings don't surface in
Warpgate's builds. That is not in `warpgate.patch` (which is source-only); re-apply it by
hand on re-vendor.

## Tests

The published manifest sets `test = false` and the Warpgate workspace excludes this crate.
To run the unit tests, copy this directory and `vendor/ironrdp-{async,connector,svc}` into
an empty directory with `rust-toolchain.toml`, set `test = true`, add a `Cargo.toml` with
`[workspace] members = ["ironrdp-acceptor"]` and a `[patch.crates-io]` entry for each of
the three, and run `cargo test -p ironrdp-acceptor --lib` there.
