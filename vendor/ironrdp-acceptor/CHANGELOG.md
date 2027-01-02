# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.14.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.13.0...ironrdp-acceptor-v0.14.0)] - 2026-12-18

### <!-- 0 -->Security

- The acceptor wipes the credentials given to `Acceptor::new` or `set_credential_list` once it has checked the logon, instead of keeping them for its whole life ([#2746](https://github.com/Devolutions/IronRDP/issues/2746)) ([b974666ad5](https://github.com/Devolutions/IronRDP/commit/b974666ad520b2ec42682960bcf820106c7bba84))

- Move the password cookie out of the decoded Client Info instead of cloning it, so it is wiped on drop ([#2722](https://github.com/Devolutions/IronRDP/issues/2722)) ([482bf8dfc0](https://github.com/Devolutions/IronRDP/commit/482bf8dfc07f221c7be992b8dd860316bb865623))

### <!-- 1 -->Features

- [**breaking**] `AcceptorResult` gains `dynamic_time_zone`, the key name a client supporting Dynamic DST sends, and the acceptor announces `RNS_UD_SC_DYNAMIC_DST_SUPPORTED` to it ([#2716](https://github.com/Devolutions/IronRDP/issues/2716)) ([088d9747aa](https://github.com/Devolutions/IronRDP/commit/088d9747aa074eed9cd0c73d9c9e6c65ab4ee473))

- [**breaking**] `AcceptorResult` gains `client_desktop_size`, the size the client asked for ([#2737](https://github.com/Devolutions/IronRDP/issues/2737)) ([1b70ae7267](https://github.com/Devolutions/IronRDP/commit/1b70ae72678ef913d451441e009a53c108b88839))

- [**breaking**] `AcceptorResult` gains `client_monitors_ex`, the client's Monitor Extended Data ([#2724](https://github.com/Devolutions/IronRDP/issues/2724)) ([0ce5703598](https://github.com/Devolutions/IronRDP/commit/0ce5703598011527e18bd05e77e2c72846208493))

- Add `mark_credssp_as_done_with_credentials`, so an embedder that runs CredSSP itself can report who logged on ([#2727](https://github.com/Devolutions/IronRDP/issues/2727)) ([f8bdbfcbd3](https://github.com/Devolutions/IronRDP/commit/f8bdbfcbd3f4f3584d2fd73c0f8ebcc6d723debf))

- Add `set_honor_client_monitor_layout`, which announces the client's monitor layout after validating its geometry ([#2865](https://github.com/Devolutions/IronRDP/issues/2865)) ([919a2384a5](https://github.com/Devolutions/IronRDP/commit/919a2384a5b69ca43e32a59084328b1a7bfa5d45))

### <!-- 4 -->Bug Fixes

- Answer every failed NLA logon the same way, whatever check refused it ([#2745](https://github.com/Devolutions/IronRDP/issues/2745)) ([a597b880c6](https://github.com/Devolutions/IronRDP/commit/a597b880c6431e0ce2cd8fe44fcf64e9cf194587))

- Add `set_accept_auto_reconnect`; a server that holds no auto-reconnect cookie checks the Client Info credentials instead of leaving the decision to activation ([#2726](https://github.com/Devolutions/IronRDP/issues/2726)) ([d0c86be59f](https://github.com/Devolutions/IronRDP/commit/d0c86be59ff7e3fb39731d7412316d928c935491))

### <!-- 7 -->Build

- [**breaking**] Update `ironrdp-async` public dependency to 0.14

- [**breaking**] Update `ironrdp-connector` public dependency to 0.14

- [**breaking**] Update `ironrdp-svc` public dependency to 0.11

- [**breaking**] Update `ironrdp-pdu` public dependency to 0.12



## [[0.13.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.12.0...ironrdp-acceptor-v0.13.0)] - 2026-12-11

### <!-- 1 -->Features

- [**breaking**] Add `CredsspBackend` and `Acceptor::set_credssp_backend`, with a Windows-only `CredsspBackend::Windows` that authenticates CredSSP through Windows Negotiate and returns the delegated credentials, and expose the client's Client Info flags, performance flags, keyboard metadata and `RemoteAppCapabilities` on `Acceptor` and `AcceptorResult`, with new `ConnectionSetupHandler::handle_client_info` and `handle_client_session_config` hooks. The default Rust backend now accepts both SPNEGO-wrapped and bare NTLM tokens and matches UPN and down-level logon names ([#2272](https://github.com/Devolutions/IronRDP/issues/2272)) ([a6ed971711](https://github.com/Devolutions/IronRDP/commit/a6ed971711d392f3446d7bae2b634e24577c2c12))

- [**breaking**] Add `AcceptorResult::client_info_flags`, kept across reactivation, so a server can leave audio playback unstarted for a client that sent `INFO_NOAUDIOPLAYBACK` or `INFO_REMOTECONSOLEAUDIO` ([#2293](https://github.com/Devolutions/IronRDP/issues/2293)) ([8d1fd9f76c](https://github.com/Devolutions/IronRDP/commit/8d1fd9f76cb3e4d3c2d247bb0b26466ed30a5972))

- [**breaking**] Add `AcceptorResult::desktop_scale_factor` and `device_scale_factor`, read from the client's Core Data and kept across reactivation. Out-of-range values read as `None` ([#2107](https://github.com/Devolutions/IronRDP/issues/2107)) ([335d6712ab](https://github.com/Devolutions/IronRDP/commit/335d6712ab88993ee393c1edb315aacefd29a19f))

- [**breaking**] Add `AcceptorResult::timezone_info` with the client's time zone, and buffer Fast-Path and Slow-Path input that arrives during a deactivation-reactivation so it is replayed afterwards instead of being dropped or failing the reactivation ([#2439](https://github.com/Devolutions/IronRDP/issues/2439)) ([eea9abea75](https://github.com/Devolutions/IronRDP/commit/eea9abea758281bcab2e0881d52caae2ba9c311e))

- [**breaking**] Add `AcceptorResult::alternate_shell` and `work_dir`, the program and working directory the client's Info Packet asks for ([#2361](https://github.com/Devolutions/IronRDP/issues/2361)) ([4b78eedbd7](https://github.com/Devolutions/IronRDP/commit/4b78eedbd765760c4616c8e232a5afd2a20ea45f))

- [**breaking**] Add `AcceptorResult::client_name`, `client_version` and `client_build`, with getters on `Acceptor`, from the client's GCC Core Data ([#2604](https://github.com/Devolutions/IronRDP/issues/2604)) ([a3a8127fb1](https://github.com/Devolutions/IronRDP/commit/a3a8127fb1389c05497f29d8c6d3fb223528cd5b))

- Add `Acceptor::set_credential_list` to accept several credentials: CredSSP checks the client against the entry whose user name matches, and Client Info credentials must match one of the entries ([#2356](https://github.com/Devolutions/IronRDP/issues/2356)) ([5a1b06456a](https://github.com/Devolutions/IronRDP/commit/5a1b06456a71d44ad54b0fb1e3b7228877daa99f))

- Add `Acceptor::refuse_logon`, which answers the client's first CredSSP `TSRequest` with a chosen `NStatusCode` (now re-exported) without checking credentials, so the client can tell the user why, for example that the account is locked out ([#2620](https://github.com/Devolutions/IronRDP/issues/2620)) ([76f91e0ef4](https://github.com/Devolutions/IronRDP/commit/76f91e0ef462138477f52f2ab16b99385ac9399c))

- Add `Acceptor::set_max_static_message_size` to bound the messages the acceptor's static channels reassemble when their processor sets no limit of its own ([#2430](https://github.com/Devolutions/IronRDP/issues/2430)) ([5baa5e1d0b](https://github.com/Devolutions/IronRDP/commit/5baa5e1d0bff162bdb52270b49ecb005c4530a21))

- Add `Acceptor::set_multitransport_requested_protocol` to request lossy UDP (`UdpFecL`) instead of the default reliable UDP in the Initiate Multitransport Request ([#2606](https://github.com/Devolutions/IronRDP/issues/2606)) ([822acdc2e0](https://github.com/Devolutions/IronRDP/commit/822acdc2e0125c006deaca0616466e8bcfa0c5cd))

### <!-- 2 -->Improvements

- [**breaking**] `Acceptor::new_deactivation_reactivation` no longer takes the static channels, and `AcceptorResult::static_channels` is now an `Option<StaticChannelSet>` that is `None` after a reactivation ([#2632](https://github.com/Devolutions/IronRDP/issues/2632)) ([3b65a5d527](https://github.com/Devolutions/IronRDP/commit/3b65a5d52793b8cdd98f6768204ea543f45587af))

### <!-- 4 -->Bug Fixes

- `accept_begin` and `accept_finalize` now send the rejection PDU a failing step wrote, such as an RDP Negotiation Failure or a Set Error Info PDU, before returning its error, so the client learns why the connection ends ([#2232](https://github.com/Devolutions/IronRDP/issues/2232)) ([23c8963926](https://github.com/Devolutions/IronRDP/commit/23c8963926ab15f65d811801a8b7cef22297d344))

- A connection whose auto-reconnect cookie fails to verify now continues as a normal logon decided by the credential validator instead of being refused. The new `Acceptor::take_received_credentials` returns the credentials of such an attempt ([#2465](https://github.com/Devolutions/IronRDP/issues/2465)) ([41e777e485](https://github.com/Devolutions/IronRDP/commit/41e777e485c06a97485979aaf3a920abdb9b9626))

- The acceptor can now set `DYNVC_GFX_PROTOCOL_SUPPORTED` in its RDP Negotiation Response, through the new `Acceptor::set_graphics_pipeline_offer` (off by default) ([#2470](https://github.com/Devolutions/IronRDP/issues/2470)) ([9544bd4e5a](https://github.com/Devolutions/IronRDP/commit/9544bd4e5ab011f167d718f2867eda0b06a2b514))

### <!-- 7 -->Build

- [**breaking**] Update `sspi` to 0.24 and `picky` to 7.0.0-rc.31. The re-exported `CredsspAuthIdentity`, `UsernameParts` and `NStatusCode` are now sspi 0.24 types ([#2699](https://github.com/Devolutions/IronRDP/issues/2699)) ([64e7e5af29](https://github.com/Devolutions/IronRDP/commit/64e7e5af293e117e352512a9243f2941d90226b9))

- [**breaking**] Update `ironrdp-async` public dependency to 0.13

- [**breaking**] Update `ironrdp-connector` public dependency to 0.13



## [[0.12.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.11.0...ironrdp-acceptor-v0.12.0)] - 2026-10-27

### <!-- 4 -->Bug Fixes

- Send `RDP` as the Demand Active source descriptor instead of an empty one, which Jump Desktop rejects ([#2119](https://github.com/Devolutions/IronRDP/issues/2119)) ([d921607fc8](https://github.com/Devolutions/IronRDP/commit/d921607fc817b72298cf7434e2bba887ebaf5674))

- Stepping an `Acceptor`, `ChannelConnectionSequence` or `FinalizationSequence` after a failed step or after it finished returns an error instead of panicking ([#2231](https://github.com/Devolutions/IronRDP/issues/2231)) ([e51dcfee4a](https://github.com/Devolutions/IronRDP/commit/e51dcfee4a1edf7e92917c0eb5e8df6cc7a8ad64))

- Send a zero `pduSource` in the Monitor Layout PDU, as MS-RDPBCGR 2.2.12.1 requires ([#2230](https://github.com/Devolutions/IronRDP/issues/2230)) ([3ca12ee636](https://github.com/Devolutions/IronRDP/commit/3ca12ee63687980ace30cd6ed59c2ab4f57cf157))

### <!-- 7 -->Build

- [**breaking**] Update `ironrdp-async` public dependency to 0.12

- [**breaking**] Update `ironrdp-connector` public dependency to 0.12

- [**breaking**] Update `ironrdp-pdu` public dependency to 0.11

- [**breaking**] Update `ironrdp-svc` public dependency to 0.10



## [[0.11.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.10.0...ironrdp-acceptor-v0.11.0)] - 2026-10-23

### <!-- 1 -->Features

- [**breaking**] `Acceptor::set_honor_client_desktop_size` takes an `Option<DesktopSize>` maximum and clamps the client-requested desktop size to it ([#1404](https://github.com/Devolutions/IronRDP/issues/1404)) ([d3747a05b2](https://github.com/Devolutions/IronRDP/commit/d3747a05b202ba2d87ac19698354ae7e487850a2))

- [**breaking**] Add server-side UDP multitransport bootstrapping: `Acceptor::set_multitransport_offer` advertises it and sends an Initiate Multitransport Request to clients that reciprocate, `Acceptor::multitransport_request`, `Acceptor::multitransport_soft_sync_negotiated` and `accept_finalize_with_multitransport` let the caller set up the sideband transport, `MultitransportSecurityRng` replaces the source of the request ID and cookie, and `AcceptorResult::multitransport_flags` and `AcceptorResult::multitransport_response_success` report the client's flags and response ([#1453](https://github.com/Devolutions/IronRDP/issues/1453)) ([f0fc215555](https://github.com/Devolutions/IronRDP/commit/f0fc215555394a89510ff85c7b8a93b20e878074)) ([#1951](https://github.com/Devolutions/IronRDP/issues/1951)) ([c36883027d](https://github.com/Devolutions/IronRDP/commit/c36883027de1975d22c0dbc7943a17b3f73bc5d0)) ([#1953](https://github.com/Devolutions/IronRDP/issues/1953)) ([22006ce1f9](https://github.com/Devolutions/IronRDP/commit/22006ce1f9dae8a052ae8b6131fb5f7f2fce663e)) ([#1954](https://github.com/Devolutions/IronRDP/issues/1954)) ([73dfa30e38](https://github.com/Devolutions/IronRDP/commit/73dfa30e3831e51cf8aa58f93e27b1b00102a7ec))

- [**breaking**] `AcceptorState` is `#[non_exhaustive]` and gains the `MultitransportBootstrapping` state ([#1951](https://github.com/Devolutions/IronRDP/issues/1951)) ([c36883027d](https://github.com/Devolutions/IronRDP/commit/c36883027de1975d22c0dbc7943a17b3f73bc5d0))

- [**breaking**] Add `AcceptorResult::auto_reconnect` with the Client Auto-Reconnect Packet, for the server to verify before resuming a session ([#1509](https://github.com/Devolutions/IronRDP/issues/1509)) ([44f675e244](https://github.com/Devolutions/IronRDP/commit/44f675e244ee76b5311756668ffbbe28e98c7175))

- Add `Acceptor::attach_dynamic_static_channel` to attach several runtime-defined static virtual channels of the same processor type ([#1517](https://github.com/Devolutions/IronRDP/issues/1517)) ([8b4c483ba0](https://github.com/Devolutions/IronRDP/commit/8b4c483ba0c900a8de0b2718347754f56dd363ba))

- `Acceptor::attach_static_channel` ignores a channel whose name is already registered or that exceeds the static channel limit ([#1517](https://github.com/Devolutions/IronRDP/issues/1517)) ([8b4c483ba0](https://github.com/Devolutions/IronRDP/commit/8b4c483ba0c900a8de0b2718347754f56dd363ba))

- [**breaking**] `Acceptor`, `ChannelConnectionSequence` and `FinalizationSequence` implement the `Sequence::step` signature that takes the frame arrival time ([#1530](https://github.com/Devolutions/IronRDP/issues/1530)) ([6a499faece](https://github.com/Devolutions/IronRDP/commit/6a499faece8911e50a715a3fb08d4fd8e7d7dc87))

- [**breaking**] Add `AcceptorResult::keyboard_type` and `AcceptorResult::ime_file_name` from the client's GCC Client Core Data ([#1691](https://github.com/Devolutions/IronRDP/issues/1691)) ([393869b30b](https://github.com/Devolutions/IronRDP/commit/393869b30b1078da7204c6bf20e8a5472e419070))

- [**breaking**] Add `AcceptorResult::client_early_capability_flags` so servers can gate features such as Heartbeat PDUs on client support ([#1842](https://github.com/Devolutions/IronRDP/issues/1842)) ([8f57691a9a](https://github.com/Devolutions/IronRDP/commit/8f57691a9a6e497388dc2824bffe93eeed7bb698))

- Add the `ConnectionSetupHandler` trait with `accept_credssp_with`, `accept_finalize_with` and `accept_finalize_with_handlers` to validate received credentials, exposed as `ReceivedCredentials` with their `CredentialOrigin`, before the handshake completes, and send a Set Error Info PDU when the handler rejects them ([#1413](https://github.com/Devolutions/IronRDP/issues/1413)) ([15bed4ee0e](https://github.com/Devolutions/IronRDP/commit/15bed4ee0ebef4b851c024edfcd4b1675d6e9ee8))

- [**breaking**] `CredsspSequence::handle_process_result` also returns the identity authenticated by CredSSP ([#1413](https://github.com/Devolutions/IronRDP/issues/1413)) ([15bed4ee0e](https://github.com/Devolutions/IronRDP/commit/15bed4ee0ebef4b851c024edfcd4b1675d6e9ee8))

- [**breaking**] Add `AcceptorResult::client_monitors` with the monitors from the client's GCC Client Monitor Data ([#2129](https://github.com/Devolutions/IronRDP/issues/2129)) ([da166aa488](https://github.com/Devolutions/IronRDP/commit/da166aa4883a4868638d3c65ecf44b8b3895acfb))

- [**breaking**] Add `AcceptorResult::routing_token`, `AcceptorResult::client_cluster_data` and `AcceptorResult::password_cookie` so a server can accept a client redirected by a Server Redirection PDU ([#2208](https://github.com/Devolutions/IronRDP/issues/2208)) ([485657a6ec](https://github.com/Devolutions/IronRDP/commit/485657a6eca682a0356e100a9fda229342861fd7))

### <!-- 4 -->Bug Fixes

- Send the Monitor Layout PDU with inclusive right and bottom coordinates ([#1675](https://github.com/Devolutions/IronRDP/issues/1675)) ([063efcdc30](https://github.com/Devolutions/IronRDP/commit/063efcdc3088d8f44e423cc322077d40bf9aadf2))

- Report a wrong password or unknown user during NLA to the client as `STATUS_LOGON_FAILURE`, so it can ask for new credentials ([#2138](https://github.com/Devolutions/IronRDP/issues/2138)) ([cddbe5f730](https://github.com/Devolutions/IronRDP/commit/cddbe5f73095ff9602a2f989a74a65e9ee272c21))

- Pass the server credentials' domain to the CredSSP username instead of dropping it ([#2154](https://github.com/Devolutions/IronRDP/issues/2154)) ([bc64e60220](https://github.com/Devolutions/IronRDP/commit/bc64e60220bf0479e91fa24e3d4e1e9521d84182))

### <!-- 7 -->Build

- [**breaking**] Update `sspi` to 0.23 ([#2080](https://github.com/Devolutions/IronRDP/issues/2080)) ([62246b364a](https://github.com/Devolutions/IronRDP/commit/62246b364a0282bab85087f658a81fe4207b6b31))

- Raise the minimum supported Rust version to 1.94 ([#1495](https://github.com/Devolutions/IronRDP/issues/1495)) ([0aeea76e95](https://github.com/Devolutions/IronRDP/commit/0aeea76e95e6b6b590d65be353dd00596d50a895))

- [**breaking**] Update `ironrdp-async` public dependency to 0.11

- [**breaking**] Update `ironrdp-connector` public dependency to 0.11

- [**breaking**] Update `ironrdp-core` public dependency to 0.3

- [**breaking**] Update `ironrdp-pdu` public dependency to 0.10

- [**breaking**] Update `ironrdp-svc` public dependency to 0.9

## [[0.10.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.9.0...ironrdp-acceptor-v0.10.0)] - 2026-07-10

### <!-- 1 -->Features

- Negotiate the MCS message channel ([#1347](https://github.com/Devolutions/IronRDP/issues/1347)) ([efa5732805](https://github.com/Devolutions/IronRDP/commit/efa573280572f3c0f0270a40ae51a154562706cc)) 

  Updates the handshake to properly negotiate the MCS message channel by advertising Extended Client Data Blocks support and, when requested by the client, allocating/joining the message channel and surfacing its ID in AcceptorResult. This enables server-initiated PDUs that must use the message channel (e.g., network auto-detect) to have a valid transport.

- Expose the client's keyboard layout on AcceptorResult ([#1397](https://github.com/Devolutions/IronRDP/issues/1397)) ([5ca84a5724](https://github.com/Devolutions/IronRDP/commit/5ca84a5724f48093193e39a3097c4f4987d64bbe)) 

- Honor the client-requested desktop size ([#1373](https://github.com/Devolutions/IronRDP/issues/1373)) ([d471bd066f](https://github.com/Devolutions/IronRDP/commit/d471bd066f303df22f4767801fd97ecdbf527869)) 

  Adds an opt-in server/acceptor knob to negotiate the RDP session desktop size using the client’s originally requested resolution (from GCC Client Core Data) so the server can start at the client’s native size without a Deactivation–Reactivation resize round trip.

### <!-- 7 -->Build

- [**breaking**] Update `ironrdp-async` public dependency to 0.10

- [**breaking**] Update `ironrdp-connector` public dependency to 0.10

- [**breaking**] Update `ironrdp-pdu` public dependency to 0.9

- [**breaking**] Update `ironrdp-svc` public dependency to 0.8



## [[0.9.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.8.0...ironrdp-acceptor-v0.9.0)] - 2026-05-27

### <!-- 4 -->Bug Fixes

- Send RDP_NEG_FAILURE on security protocol mismatch ([#1152](https://github.com/Devolutions/IronRDP/issues/1152)) ([02b9f4efbb](https://github.com/Devolutions/IronRDP/commit/02b9f4efbbe634a50efa0601f30e0a2096a6f78e)) 

  When the client and server have no common security protocol, the
  acceptor now sends a proper `RDP_NEG_FAILURE` PDU before returning an
  error, instead of dropping the TCP connection.

### <!-- 1 -->Features

- Expose received client credentials in AcceptorResult ([#1155](https://github.com/Devolutions/IronRDP/issues/1155)) ([eda32d8acf](https://github.com/Devolutions/IronRDP/commit/eda32d8acffbb2e37d13c790105ff022067f5efb)) 

- Skip credential check when server credentials are None ([#1150](https://github.com/Devolutions/IronRDP/issues/1150)) ([84015c9467](https://github.com/Devolutions/IronRDP/commit/84015c946731579dfd7a49294b2e55259e4f8d3f)) 

### <!-- 7 -->Build

- Upgrade sspi to 0.19, picky to rc.22, fix NTLM fallback ([#1188](https://github.com/Devolutions/IronRDP/issues/1188)) ([c70d38a9f1](https://github.com/Devolutions/IronRDP/commit/c70d38a9f190d6ad6c84bd9027a388b5db3296ba)) 


## [[0.8.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.7.0...ironrdp-acceptor-v0.8.0)] - 2025-12-18

### <!-- 4 -->Bug Fixes

- [**breaking**] Use static dispatch for NetworkClient trait ([#1043](https://github.com/Devolutions/IronRDP/issues/1043)) ([bca6d190a8](https://github.com/Devolutions/IronRDP/commit/bca6d190a870708468534d224ff225a658767a9a)) 

  - Rename `AsyncNetworkClient` to `NetworkClient`
  - Replace dynamic dispatch (`Option<&mut dyn ...>`) with static dispatch
  using generics (`&mut N where N: NetworkClient`)
  - Reorder `connect_finalize` parameters for consistency across crates

## [[0.6.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.5.0...ironrdp-acceptor-v0.6.0)] - 2025-07-08

### <!-- 1 -->Features

- [**breaking**] Support for server-side Kerberos (#839) ([33530212c4](https://github.com/Devolutions/IronRDP/commit/33530212c42bf28c875ac078ed2408657831b417)) 

## [[0.5.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.4.0...ironrdp-acceptor-v0.5.0)] - 2025-05-27

### <!-- 1 -->Features

- Make the CredsspSequence type public ([5abd9ff8e0](https://github.com/Devolutions/IronRDP/commit/5abd9ff8e0da8ea48c6747526c4b703a39bf4972)) 

## [[0.4.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.3.1...ironrdp-acceptor-v0.4.0)] - 2025-03-12

### <!-- 7 -->Build

- Bump ironrdp-pdu

## [[0.3.1](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.3.0...ironrdp-acceptor-v0.3.1)] - 2025-03-12

### <!-- 7 -->Build

- Update dependencies (#695) ([c21fa44fd6](https://github.com/Devolutions/IronRDP/commit/c21fa44fd6f3c6a6b74788ff68e83133c1314caa)) 

## [[0.3.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.2.1...ironrdp-acceptor-v0.3.0)] - 2025-01-28

### <!-- 0 -->Security

- Allow using basic RDP/no security ([7c72a9f9bb](https://github.com/Devolutions/IronRDP/commit/7c72a9f9bbe726d6f9f2377c19e9a672d8d086d5)) 

### <!-- 4 -->Bug Fixes

- Drop unexpected PDUs during deactivation-reactivation ([63963182b5](https://github.com/Devolutions/IronRDP/commit/63963182b5af6ad45dc638e93de4b8a0b565c7d3)) 

  The current behavior of handling unmatched PDUs in fn read_by_hint()
  isn't good enough. An unexpected PDUs may be received and fail to be
  decoded during Acceptor::step().
  
  Change the code to simply drop unexpected PDUs (as opposed to attempting
  to replay the unmatched leftover, which isn't clearly needed)

- Reattach existing channels ([c4587b537c](https://github.com/Devolutions/IronRDP/commit/c4587b537c7c0a148e11bc365bc3df88e2c92312)) 

  I couldn't find any explicit behaviour described in the specification,
  but apparently, we must just keep the channel state as they were during
  reactivation. This fixes various state issues during client resize.

- Do not restart static channels on reactivation ([82c7c2f5b0](https://github.com/Devolutions/IronRDP/commit/82c7c2f5b08c44b1a4f6b04c13ad24d9e2ffa371)) 

### <!-- 6 -->Documentation

- Use CDN URLs instead of the blob storage URLs for Devolutions logo (#631) ([dd249909a8](https://github.com/Devolutions/IronRDP/commit/dd249909a894004d4f728d30b3a4aa77a0f8193b)) 

## [[0.2.1](https://github.com/Devolutions/IronRDP/compare/ironrdp-acceptor-v0.2.0...ironrdp-acceptor-v0.2.1)] - 2024-12-14

### Other

- Symlinks to license files in packages ([#604](https://github.com/Devolutions/IronRDP/pull/604)) ([6c2de344c2](https://github.com/Devolutions/IronRDP/commit/6c2de344c2dd93ce9621834e0497ed7c3bfaf91a)) 
