Snapshot of `ironrdp-server` from IronRDP master at `1f4dee6b` (2026-10-27, "fix(server):
size the display for non-resizing clients before input", #2261), version `0.14.0`.

## Why a git snapshot

IronRDP published the rest of its crates on 2026-10-27/28 (`ironrdp-pdu` 0.11,
`ironrdp-connector` 0.12, `ironrdp-session` 0.13, `ironrdp-egfx` 0.5, ...) but not
`ironrdp-server`, whose last release (0.13.0) only builds against the previous generation.
`1f4dee6b` is the latest server commit whose dependencies are all those published
releases: the commits after it (#2232, #2272, #2293, #2107, ...) rely on changes to
`ironrdp-acceptor`, `ironrdp-error` and `ironrdp-dvc` that have no release yet.

Re-vendor from a published `ironrdp-server` 0.14+ once one exists.

## RemoteFX header blocks lost to a buffer retry

`RemoteFxHandler` carries the desktop size as an `Option`, and `Some` is what makes
`RfxEncoder::encode` emit the once-per-connection RFX header blocks (`TS_RFX_SYNC`,
`TS_RFX_CONTEXT`, `TS_RFX_CHANNELS`, `TS_RFX_CODEC_VERSIONS`). The snapshot `take()`s that
`Option` *inside* the loop that grows the output buffer on `NotEnoughBytes`, so a first
frame whose encoding overruns the buffer consumes the headers on the attempt that failed
and re-encodes without them. The buffer is sized from the frame's raw BGRA length, and RFX
always emits whole 64x64 tiles, so anything tile-padded — a few-pixel rect, or a thin strip
like a 1px window border — encodes larger than its source and takes that path. The headers
are never re-armed, so every later frame is rejected (FreeRDP: `rfx_process_message:
incomplete header blocks processing`) and the viewer stays black for the life of the
connection while input still works; see warp-tech/warpgate#2606.

`warpgate.patch` reads the size without consuming it, so every message carries the headers
(the `.take()` removed in its `encoder/mod.rs` hunk). Upstream fixed the same bug
differently in #2274 (take before the loop, buffer reused), which is past the snapshot.

## A faster RemoteFX tile coder

Every 64x64 tile of every frame goes through `ironrdp_graphics::rfx_encode_component` three
times (Y, Cb, Cr). Two of its four steps dominate: the forward DWT's vertical pass walks the
tile a column at a time, with a bounds check and a branch per sample, and RLGR writes each
code through a `bitvec` range `fill`/`store_be`, several per coefficient.
`src/encoder/rfx_component.rs` replaces both and keeps IronRDP's sub-band reconstruction. The
vertical pass works on whole rows, which the compiler vectorises. The RLGR coder packs bits in
a 64-bit accumulator and writes whole bytes. Both produce IronRDP's values and bytes, and its
tests compare the DWT, the RLGR coder (both modes, including the too-small-buffer error) and
the whole component against IronRDP's on flat, gradient, edge, noise and sparse inputs and the
i16 extremes. The quantization differs on purpose; see below. Run them with
`cargo test -p ironrdp-server --lib rfx_component` (the crate sets `test = false`, so they
only run when the library is named).

## RemoteFX picture quality

Three things the snapshot's encoder got wrong, each visible on a viewer as noise around text,
blotchy gradients, coloured fringes or a seam along the edge of a changed area:

- **Quantization rounds down.** `ironrdp_graphics::quantization::encode` shifts each
  coefficient right, so a coefficient just below zero goes as a whole step below zero, one just
  above goes as zero, and every coefficient decodes below the one encoded, by up to a whole step
  rather than half of one. `rfx_component::quantize` rounds to the nearest step, as FreeRDP's
  encoder does; the decoder is unchanged, as is everything on the wire but the values.
- **Edge tiles are padded with grey.** A tile at the right or bottom of an update is less than
  64x64, and the colour conversion leaves the rest of it zero, mid grey. The wavelet carries the
  step to that grey back into the picture, and quantization keeps it. `rfx::extend_edges`
  repeats the last column and row instead, as FreeRDP does. Updates the size of a line of text
  are almost all edge tiles.
- **A component over 4 KB ends the session.** Each component gets 4096 bytes; one that needs
  more fails its tile, the update, and then the connection. Fine detail at fine quantization can
  need more, so `rfx::encode_tile_in` encodes such a tile again with the most a component can
  take (64 KB, its length being 16 bits on the wire).

The quantization values themselves are the server's choice (`with_remotefx_quant`); Warpgate
sets finer ones than the default, and the `Viewer graphics` report now names them. The tests
read the messages back with IronRDP's own decoder (`TileDecoder`) and bound how far the pixels
are from the bitmap, and check that a flat colour decodes as itself at any tile size.

## Default and hidden pointers that were never sent

`UpdateFragmenter` (`src/encoder/fast_path.rs`) ended as soon as no payload was left, before
writing anything, so an update without a payload produced no PDU. The default pointer and the
hidden pointer are exactly those (MS-RDPBCGR 2.2.9.1.2.1.5 and 2.2.9.1.2.1.6), so a client
never heard of either, and kept showing the last pointer shape it had been sent. In Warpgate
that was the text cursor after the pointer left a text field, whenever the target's next
pointer was its system default one (or one Warpgate falls back to the default for). The patch
takes upstream's later fix: an empty update is sent as one empty `Single` fragment.

## Pointer shapes a client cannot take

Upstream drops an `RGBAPointer` or `LargePointer` that the client's negotiated pointer
capabilities do not cover, which leaves the client on the shape before it. `pointer_shape`
in `src/encoder/mod.rs` sends either kind as a New Pointer Update if the client takes one that
size, as a Large Pointer Update if the client takes those, and as the default pointer
otherwise, so a target's large cursors (a scaled display, a larger pointer size) are shown
where the client allows and never leave a stale shape where it does not.

## RemoteFX messages at their exact size

`RemoteFxHandler` sized its output buffer from the bitmap's length and, when RemoteFX needed
more, doubled it and encoded every tile again; `rfx::UpdateEncoder` also zeroed a scratch
buffer of three 4096-byte components per tile for every message. A 1080p frame zeroed two
buffers of about 6 MB each. `RfxEncoder::encode` (`src/encoder/rfx.rs`) now encodes each tile,
in parallel, into a buffer of exactly its size, then writes the message once into a buffer of
exactly the size its blocks add up to, laid out as upstream lays it out.

## Changed rectangles encoded together

`EncoderIter` encoded the changed rectangles of a bitmap update one blocking task at a time,
and sent each before encoding the next, so an update that changed in several places used one
core at a time. All of them now go to one blocking task (`UpdateEncoder::bitmaps`), RemoteFX
and bitmap rectangles in parallel; they are still sent one command per rectangle, in the
diff's order, and the framebuffer is still updated after the last.

## Lossless bitmaps instead of raw surface bits

A client that shares no codec with the server (RemoteFX, QOI, NSCodec) was sent raw 32-bit
surface bits, about 8 MB for a 1080p frame. It now gets RDP 6.0 bitmap updates, as upstream's
later #2411 does, but tiled: `src/encoder/bitmap.rs` sends tiles of at most 64x64 (FreeRDP's
planar decoder takes no larger, upstream's #2410), each padded to a width that is a multiple of
four (upstream's encoder failed the update otherwise) with the padding outside its destination
rectangle, each RLE-compressed unless that comes out larger than its planes, in parallel. A
client without surface commands, which already got bitmaps, gets the same.

## Display writes and reports

`dispatch_display_update` (`src/server.rs`) wrote, and flushed through TLS, each fast-path PDU
of at most 16 KB on its own. It now gathers them into writes of up to 64 KB. Under the tracing
target `ironrdp_server::graphics` it reports the graphics each activation negotiated (info),
each update's encode and write time and size (trace), and a summary every 10 seconds (debug).

The pointer, RemoteFX, bitmap and update tests are in `src/encoder/` and the write test in
`src/server.rs` (`display_write_tests`): `cargo test -p ironrdp-server --lib encoder` (which
includes `rfx_component`) and `cargo test -p ironrdp-server --lib display_write_tests`.

## Channel message size limits

`RdpServerBuilder::with_max_static_channel_message_size` and
`with_max_dynamic_channel_message_size` bound how much a client can make the server keep for
one static or dynamic channel message; without them reassembly keeps up to the declared
32-bit length, about 4 GiB per channel (GHSA-r86f-pgmf-4c7f). They rest on the
`ironrdp-svc` / `ironrdp-dvc` forks (see their PATCHES.md). The static limit is applied to
the channel set the acceptor hands over, since channel data is only reassembled after
acceptance; the vendored `ironrdp-acceptor` release has no setter for it.

Upstream added the same builder methods in #2430 (`5baa5e1d0`), past the snapshot; there an
oversized dynamic channel message closes only its channel, here it ends the session.

## TLS config picked per client

`RdpServerSecurity::TlsPerClient` (`RdpServerBuilder::with_tls_config_per_client`) takes a
`TlsConfigSelector` instead of a `TlsAcceptor` and calls it with each viewer's ClientHello
to get the config for that handshake, or an error that refuses the viewer. rustls negotiates the first key exchange group in the
client's order that the server has, so a server that prefers a post-quantum group over the
client's own order needs a second config and a look at the ClientHello before choosing.

Otherwise the variant behaves as `Tls`, except that UDP multitransport is not offered: that
reuses the acceptor's one config for the sideband transport. Not upstream.

## No reqwest

The snapshot hands CredSSP an `ironrdp_tokio::reqwest::ReqwestNetworkClient`, which is what
would reach a KDC. It also passes no Kerberos config, so no KDC request is ever made, and the
client's only effect is to pull reqwest 0.12 into the build next to the 0.13 that Warpgate
uses. `warpgate.patch` passes a `NoNetworkClient` that refuses every request, and
`Cargo.toml` drops the `reqwest` feature of `ironrdp-tokio`. Not upstream.

## Manifest

`Cargo.toml` is the snapshot's with the `*.workspace = true` package fields inlined, the
`path = "../..."` dependency entries removed (every dependency resolves to its crates.io
release), `[lints] workspace = true` replaced by `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, `zstd-safe = "8.2"` (upstream pins `7.2`; the streaming API the
code uses is unchanged), and `ironrdp-tokio` without its `reqwest` feature (see above). `LICENSE-*` are copies: in the IronRDP repository they are
symlinks to the workspace root. None of this is in `warpgate.patch` (source-only).
