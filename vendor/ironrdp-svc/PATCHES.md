Fork of `ironrdp-svc` 0.10.0.

## Static channel message size limit

`ChunkProcessor::dechunkify` keeps a fragmented message until its declared 32-bit length is
reached, and skips that comparison entirely for `PACKET_COMPRESSED` chunks, so a client can
make the server hold up to 4 GiB per static channel, or unboundedly with compressed chunks
(GHSA-r86f-pgmf-4c7f). The fork adds `StaticChannelSet::set_max_message_size`, which bounds
both the declared length and the bytes kept for each channel in the set, now and inserted
later; `ironrdp-server` (vendored) sets it via `with_max_static_channel_message_size`.

Upstream has the equivalent (`SvcProcessor::max_message_size`,
`StaticChannelSet::set_max_message_size`, #2430) past 0.10.0; drop this fork once a release
carries it.

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, so this vendored path dependency's warnings don't surface in
Warpgate's builds. That is not in `warpgate.patch` (which is source-only); re-apply it by
hand on re-vendor.
