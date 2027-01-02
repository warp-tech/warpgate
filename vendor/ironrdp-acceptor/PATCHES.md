Fork of `ironrdp-acceptor` 0.14.0.

## Input backlog entry charge

Until the client's Font List PDU arrives, the acceptor keeps the other PDUs a client sends
for replay. Upstream ends the handshake once their payload passes 16 MiB, but each entry is
its own allocation, so a client that sends 2-byte PDUs makes the server hold many times
that (GHSA-38vq-c9v3-255x). The fork charges each entry 64 bytes on top of its length.
Not upstream.

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, so this vendored path dependency's warnings don't surface in
Warpgate's builds. That is not in `warpgate.patch` (which is source-only); re-apply it by
hand on re-vendor.

## Tests

The published manifest sets `test = false` and the Warpgate workspace excludes this crate.
To run the unit tests, copy this directory and `vendor/ironrdp-{connector,pdu}` into an
empty directory with `rust-toolchain.toml`, set `test = true`, add a `Cargo.toml` with
`[workspace] members = ["ironrdp-acceptor"]` and a `[patch.crates-io]` entry for each of
the two, and run `cargo test -p ironrdp-acceptor --lib` there.
