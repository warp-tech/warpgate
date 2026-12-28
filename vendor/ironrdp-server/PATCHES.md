Fork of `ironrdp-server` 0.15.0.

## TLS config picked per client

`RdpServerSecurity::TlsPerClient` (`RdpServerBuilder::with_tls_config_per_client`) takes a
`TlsConfigSelector` instead of a `TlsAcceptor` and calls it with each viewer's ClientHello
to get the config for that handshake, or an error that refuses the viewer. rustls negotiates
the first key exchange group in the client's order that the server has, so a server that
prefers a post-quantum group over the client's own order needs a second config and a look at
the ClientHello before choosing.

Otherwise the variant behaves as `Tls`, except that UDP multitransport is not offered: that
reuses the acceptor's one config for the sideband transport. Not upstream.

## Opaque alpha plane in planar bitmaps

The RDP 6.0 planar bitmaps of the bitmap update fallback (`encoder/bitmap.rs`) always carry an
alpha plane, set to opaque. MS-RDPEGDI 2.2.2.5.1 lets a 32 bpp bitmap leave it out, but Windows
App on macOS then swaps red and blue. It takes this fallback because it advertises no codec the
server encodes. After RLE the constant plane adds a few bytes per tile. Not upstream.

## No reqwest

Upstream hands CredSSP an `ironrdp_tokio::reqwest::ReqwestNetworkClient`, which is what would
reach a KDC. It passes no Kerberos config, so no KDC request is ever made. `warpgate.patch`
passes a `NoNetworkClient` that refuses every request, so no HTTP client is built outside
`warpgate-tls`, and `Cargo.toml` drops the `reqwest` feature of `ironrdp-tokio`. Not upstream.

## Manifest

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }` under
`[lints.rust]`, and `ironrdp-tokio` without its `reqwest` feature. The `tests` directory is
omitted. None of this is in `warpgate.patch` (source-only).
