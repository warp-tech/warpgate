Fork of `ironrdp-dvc` 0.10.0.

## Dynamic channel message size limit

`CompleteData` keeps a fragmented message until the length declared in its `DataFirst` PDU
(32-bit) is reached, so a client can make the server hold up to 4 GiB per open dynamic
channel (GHSA-r86f-pgmf-4c7f). The fork adds `DrdynvcServer::with_max_message_size`, which
rejects a `DataFirst` / `DataFirstCompressed` declaring more before anything is kept;
`ironrdp-server` (vendored) sets it via `with_max_dynamic_channel_message_size`.

Upstream has the equivalent (#2430) past 0.10.0, where an oversized message closes only its
channel; here it fails `process` and ends the session. Drop this fork once a release carries it.

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, so this vendored path dependency's warnings don't surface in
Warpgate's builds. That is not in `warpgate.patch` (which is source-only); re-apply it by
hand on re-vendor.
