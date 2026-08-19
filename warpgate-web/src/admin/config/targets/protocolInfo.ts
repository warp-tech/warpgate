import { TargetKind } from 'gateway/lib/api'

// Admin-facing per-protocol reference shown at the top of the target editor.
// Authored as Markdown, rendered with snarkdown in ProtocolInfo.svelte.
// Facts reflect the proxy implementations; keep in sync when protocol behaviour changes.

export const protocolInfo: Partial<Record<TargetKind, string>> = {
    [TargetKind.Ssh]: `
## Warpgate ↔ target

* Authenticates with a stored password, Warpgate's managed public key, or an IAM role (EC2 Instance Connect).
* Keyboard-interactive prompts from the target are auto-answered empty.

## Warpgate ↔ client

* Client authenticates with a public key, password or keyboard-interactive (for OTP, SSO and web approval).

## SSH protocol

* Only secure kex and encryption is allowed by default.
* Per-target \`Crypto level\`: \`Allow legacy algorithms\` re-enables DH-group1/14, 3DES, HMAC-SHA1 and RSA-SHA1 for older targets; \`Post-quantum key exchange only\` restricts key exchange to ML-KEM and sntrup761 hybrids.
* Minimum target: any SSH2 server; pre-OpenSSH 6.5 (2014) may require \`Allow legacy algorithms\`; post-quantum only needs OpenSSH 8.5+.

## Supported Warpgate credentials

* Password
* Public key
* OTP
* SSO (browser approval)
* Ticket
`,

    [TargetKind.Http]: `
## Warpgate ↔ target

* No credential injection.
* Basic credentials embedded in the target URL are forwarded as-is.
* Warpgate adds \`X-Warpgate-Username\`, \`X-Warpgate-Authentication-Type\` and \`X-Forwarded-*\`.
* TLS at target is optional.

## Warpgate ↔ client

* Warpgate requires TLS from the client and sets HSTS.
* Target selection: through the menu, \`?warpgate-target=<name>\` or a subdomain bound in the target options.

## HTTP protocol

* HTTP/1.1 and HTTP/2
* HTTP/3 is not supported.

## Supported Warpgate credentials

* Password
* OTP
* SSO
* Ticket
* API token
`,

    [TargetKind.MySql]: `
## Warpgate ↔ target

* Warpgate authenticates against the target using \`caching_sha2_password\`, \`sha256_password\` or \`mysql_native_password\`.
* TLS at target is optional.

## Warpgate ↔ client

* Warpgate requires TLS from the client.
* Client authenticates using cleartext password (must be explicitly enabled) over mandatory TLS.
* The client must support the \`mysql_clear_password\` plugin (for \`caching_sha2_password\` auth).

## MySQL protocol

* Warpgate advertises itself as \`8.0.3-Warpgate\` (configurable).
* Minimum target: MySQL 5.x+ or MariaDB 10.x+.
* Warpgate will emulate MySQL protocol capabilities missing at the target: \`DEPRECATE_EOF\`, \`SESSION_TRACK\`, \`CONNECT_WITH_DB\`.

## Supported Warpgate credentials

* Password
* Ticket
`,

    [TargetKind.Postgres]: `
## Warpgate ↔ target

* Authenticates with a stored password or an IAM role (RDS auth token).
* Auth methods: cleartext, MD5 or SCRAM (SASL).
* TLS at target is optional.

## Warpgate ↔ client

* Warpgate requires TLS from the client.
* Client authenticates using cleartext password over the mandatory TLS.

## PostgreSQL protocol

* Wire protocol 3.0 and 3.2 (configurable).
* Minimum target: PostgreSQL 7.4+
* Warpgate will translate between protocol versions 3.0 and 3.2 in case of a mismatch.

## Supported Warpgate credentials

* Password
* Ticket
* Web approval (browser link prompt)
`,

    [TargetKind.Kubernetes]: `
## Warpgate ↔ target

* Authenticates to the cluster with a client certificate (mTLS), a bearer token, or an IAM role (EKS token).
* TLS at target is optional.

## Warpgate ↔ client

* Client authenticates with a Warpgate-issued client certificate, a Warpgate API token, or an SSO/OIDC id-token (via kubelogin).

## Kubernetes protocol

* WebSocket/SPDY \`exec\`/\`attach\`/\`port-forward\` streams are supported.
* Protobuf streams are not supported.

## Supported Warpgate credentials

* Client certificate
* Warpgate API token as bearer token
* SSO
* Web approval
`,

    [TargetKind.Rdp]: `
## Warpgate ↔ target

* Authenticates over CredSSP/NLA with a username and password.
* TLS at target is required.
* \`Verify TLS certificate\` is off by default (RDP servers commonly self-sign)

## Warpgate ↔ client

* The client connects over NLA/CredSSP.
* Authentication always starts with a password, other credentials (OTP / web approval) are then collected over a visual UI.

## RDP protocol

* CredSSP/NLA logon
* Legacy Standard RDP Security is not supported
* Minimum target: Windows Server 2008 (or any NLA/CredSSP enabled server with TLS support, e.g. xrdp)

## Supported Warpgate credentials

* Password
* OTP
* Web approval
* Ticket
`,

    [TargetKind.Vnc]: `
## Warpgate ↔ target

* Authentication with or without a password.
* No TLS support.

## Warpgate ↔ client

* Mandatory TLS via VeNCrypt (X509Plain) unless Apple-DH authentication is enabled.
* Authentication always starts with a password, other credentials (OTP / web approval) are then collected over a visual UI.
* Optional Apple-DH (ARD) auth does not support TLS and must be enabled in the config file.

## VNC protocol

* RFB 003.008 to the viewer.
* Plain \`None\` and legacy \`VncAuth\` schemes are not supported.
* macOS built-in Screen Sharing client is not supported.
* Minimum target: RFB 3.3+ (e.g. TigerVNC, RealVNC, TightVNC, x11vnc).

## Supported Warpgate credentials

* Password
* OTP
* Web approval
* Ticket
`,

    [TargetKind.Redis]: `
## Warpgate ↔ target

* Authenticates with a stored password (optionally with a Redis ACL username), or an IAM role (ElastiCache/MemoryDB auth token).
* TLS at target is optional.

## Warpgate ↔ client

* TLS is optional: the listener runs in plaintext unless a certificate is configured.
* Client authenticates with \`AUTH <user> <password>\` or \`HELLO <proto> AUTH <user> <password>\`; a bare \`HELLO\`/other command before authenticating gets a \`NOAUTH\` error, same as a \`requirepass\`-enabled Redis.
* The legacy no-username \`AUTH <password>\` form is rejected, since there's nowhere to encode the target name.

## Redis protocol

* RESP2 and RESP3, including pub/sub and transactions.
* Minimum target: any RESP2/RESP3-speaking Redis-compatible server.

## Supported Warpgate credentials

* Password
* Ticket
`,
}
