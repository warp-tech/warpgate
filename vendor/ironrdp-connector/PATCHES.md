Fork of `ironrdp-connector` 0.14.0.

## Credential-less CredSSP (interactive logon)

Warpgate's interactive-logon target option authenticates the connection over CredSSP but
delegates nothing, leaving the server to present its own sign-in screen. The fork adds
`Config::credssp_credentialless`, which makes `CredsspSequence::init_for_connector` select
`CredSspMode::CredentialLess` through a `Delegation::Withheld` variant.

Upstream's `ClientConnector::with_restricted_admin` sends the same empty credentials but is
not a replacement: it negotiates Restricted Admin Mode, which the server must support and
which logs the session on as the target computer's network identity.

Worth offering upstream as a `Config` field; drop the fork once a release carries an
equivalent knob.

`Cargo.toml` is the published one plus `warnings = { level = "allow", priority = 1 }`
under `[lints.rust]`, so this vendored path dependency's warnings don't surface in
Warpgate's builds. That is not in `warpgate.patch` (which is source-only); re-apply it by
hand on re-vendor.
