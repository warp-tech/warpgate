Fork of `ironrdp-pdu` 0.12.0.

## xrdp license key

xrdp sends a fixed license request whose certificate declares a 512-bit RSA key with a
511-bit modulus. Upstream refuses a modulus with fewer than 512 significant bits, so every
connection to such a target fails with "RSA public key modulus is shorter than 512 bits".
`warpgate.patch` is the `src/crypto/rsa.rs` change of Devolutions/IronRDP#2910: the minimum
applies to the width of the modulus (64 bytes), and the modulus has to be larger than the
message it encrypts.

Covered by `tests/test_rdp_web.py`, whose target is xrdp. Drop the fork once a release
carries the fix.

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, so this vendored path dependency's warnings don't surface in
Warpgate's builds. That is not in `warpgate.patch` (which is source-only); re-apply it by
hand on re-vendor.
