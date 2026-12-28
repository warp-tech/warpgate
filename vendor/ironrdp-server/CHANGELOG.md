# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.15.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.14.0...ironrdp-server-v0.15.0)] - 2026-12-18

### <!-- 1 -->Features

- [**breaking**] Add `RdpServerHandle::shutdown`, which always stops the server, and `ServerEvent::Shutdown` ([#2715](https://github.com/Devolutions/IronRDP/issues/2715)) ([24a6f0bf9f](https://github.com/Devolutions/IronRDP/commit/24a6f0bf9f88008040209bcf1dca96e12486f438))

- [**breaking**] Add `ServerEvent::RdpdrWithCompletionId`, which hands back the CompletionId of each drive request ([#2656](https://github.com/Devolutions/IronRDP/issues/2656)) ([185dcd110f](https://github.com/Devolutions/IronRDP/commit/185dcd110f6fc33c8d8b2affc2dc07c36e81e9e3))

- [**breaking**] The connection info gains `client_desktop_size` and `client_bitmap_capabilities`, so a server can keep the desktop size the client asked for ([#2737](https://github.com/Devolutions/IronRDP/issues/2737)) ([1b70ae7267](https://github.com/Devolutions/IronRDP/commit/1b70ae72678ef913d451441e009a53c108b88839))

- [**breaking**] The connection info gains `client_monitors_ex`, the client's Monitor Extended Data ([#2724](https://github.com/Devolutions/IronRDP/issues/2724)) ([0ce5703598](https://github.com/Devolutions/IronRDP/commit/0ce5703598011527e18bd05e77e2c72846208493))

- [**breaking**] `DisplayContext` gains `max_pointer_size`, the largest pointer the client accepts ([#2840](https://github.com/Devolutions/IronRDP/issues/2840)) ([82997725ce](https://github.com/Devolutions/IronRDP/commit/82997725ce4c77c154099af03ca20227ee0350b1))

- Add `with_negotiation_timeout`, which sets the bound on X.224 negotiation, the TLS handshake and CredSSP instead of a fixed 60 seconds ([#2725](https://github.com/Devolutions/IronRDP/issues/2725)) ([b2f523c48b](https://github.com/Devolutions/IronRDP/commit/b2f523c48b21ad5793226e7ac7b123a96537d14d))

- Add `ServerEvent::UserRequestedDisconnect`, which ends a session without an error dialog on the client ([#2862](https://github.com/Devolutions/IronRDP/issues/2862)) ([cbc614d68c](https://github.com/Devolutions/IronRDP/commit/cbc614d68c14f207ae87fb89979be1315c8ac917))

- Add `with_honor_client_monitor_layout`, which announces the client's monitor layout ([#2865](https://github.com/Devolutions/IronRDP/issues/2865)) ([919a2384a5](https://github.com/Devolutions/IronRDP/commit/919a2384a5b69ca43e32a59084328b1a7bfa5d45))

- Send audio over the UDP tunnel with EGFX ([#2869](https://github.com/Devolutions/IronRDP/issues/2869)) ([90682dca16](https://github.com/Devolutions/IronRDP/commit/90682dca169c97ebdf6f3ed7edc7c778dde74c8f))

- Pace the redraws a client asks for, by `DEFAULT_REDRAW_INTERVAL` unless set otherwise ([#2788](https://github.com/Devolutions/IronRDP/issues/2788)) ([d3e863d746](https://github.com/Devolutions/IronRDP/commit/d3e863d7461be26813a8f5c6943e44bcb1ec1ed1))

### <!-- 4 -->Bug Fixes

- [**breaking**] `ServerEvent` is `#[non_exhaustive]` ([#2765](https://github.com/Devolutions/IronRDP/issues/2765)) ([ad2a131157](https://github.com/Devolutions/IronRDP/commit/ad2a1311577df16f4faa2ddac4f3acbc1293f871)) ([#2802](https://github.com/Devolutions/IronRDP/issues/2802)) ([f7623b8c3a](https://github.com/Devolutions/IronRDP/commit/f7623b8c3a080ba016d2dc3e3ddf97b9c0f191e0))

- Encode NSCodec at the lower of the server's and the client's color loss levels ([#2412](https://github.com/Devolutions/IronRDP/issues/2412)) ([00ace08c3f](https://github.com/Devolutions/IronRDP/commit/00ace08c3ff34c273cabb1d54e4122ca6debbc5a))

- Omit the bitmap compression header when the client allows it, which Jump Desktop on iOS needs to draw correctly ([#2749](https://github.com/Devolutions/IronRDP/issues/2749)) ([349eb3386c](https://github.com/Devolutions/IronRDP/commit/349eb3386ce12ed1ea58752f0ae7a511ccaf779e))

- Choose ImageRemoteFX when a client offers both RemoteFX codecs, so Windows App no longer disconnects on the second frame ([#2839](https://github.com/Devolutions/IronRDP/issues/2839)) ([56ea86decb](https://github.com/Devolutions/IronRDP/commit/56ea86decb863ba1a0ec8e04806113cef05f31ae))

- Check the Client Info credentials when no auto-reconnect cookie can match ([#2726](https://github.com/Devolutions/IronRDP/issues/2726)) ([d0c86be59f](https://github.com/Devolutions/IronRDP/commit/d0c86be59ff7e3fb39731d7412316d928c935491))

- Send logon notifications with the UTF-16 names of `ironrdp-pdu` 0.12 ([#2822](https://github.com/Devolutions/IronRDP/issues/2822)) ([8215c34833](https://github.com/Devolutions/IronRDP/commit/8215c348332036eca4f25adfa535bc64be63ae79))

### <!-- 7 -->Build

- [**breaking**] Update `ironrdp-acceptor` public dependency to 0.14

- Update `ironrdp-async` dependency to 0.14

- [**breaking**] Update `ironrdp-cliprdr` public dependency to 0.10

- [**breaking**] Update `ironrdp-connector` public dependency to 0.14

- [**breaking**] Update `ironrdp-displaycontrol` public dependency to 0.12

- [**breaking**] Update `ironrdp-dvc` public dependency to 0.11

- [**breaking**] Update `ironrdp-echo` public dependency to 0.7

- Update `ironrdp-egfx` dependency to 0.6

- [**breaking**] Update `ironrdp-rdpdr` public dependency to 0.10

- [**breaking**] Update `ironrdp-rdpeai` public dependency to 0.4

- [**breaking**] Update `ironrdp-rdpei` public dependency to 0.4

- [**breaking**] Update `ironrdp-rdpetxt` public dependency to 0.2

- [**breaking**] Update `ironrdp-rdpeudp-tokio` public dependency to 0.4

- Update `ironrdp-rdpeusb` dependency to 0.3

- [**breaking**] Update `ironrdp-rdpsnd` public dependency to 0.12

- [**breaking**] Update `ironrdp-server-session` public dependency to 0.2

- [**breaking**] Update `ironrdp-svc` public dependency to 0.11

- Update `ironrdp-tokio` dependency to 0.14

- [**breaking**] Update `ironrdp-graphics` public dependency to 0.12

- [**breaking**] Update `ironrdp-pdu` public dependency to 0.12



## [[0.14.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.13.0...ironrdp-server-v0.14.0)] - 2026-12-11

### <!-- 0 -->Security

- Bound each `accept_finalize` pass with a 30-second timeout, so a client that completes the security handshake and then stops sending can no longer hold the server indefinitely ([#1890](https://github.com/Devolutions/IronRDP/issues/1890)) ([a8b4b2a7ed](https://github.com/Devolutions/IronRDP/commit/a8b4b2a7ed6f86a16a31e304538823520db0d830))

- Bound X.224 negotiation, the TLS handshake and CredSSP with a 60-second timeout, so a client that connects and then sends nothing no longer keeps its connection open, and under `ConnectionPolicy::Queue` the connections behind it waiting, indefinitely ([#2432](https://github.com/Devolutions/IronRDP/issues/2432)) ([e482e340fb](https://github.com/Devolutions/IronRDP/commit/e482e340fb2d2919a36678c21f5fe9a01e932f68))

- Cap the reassembly of inbound dynamic channel messages at 64 KiB for RDPEI and 256 KiB for EGFX (including `GfxDvcBridge`) and AUDIO_INPUT, and bound touch and pen frame preallocation by the remaining payload. Add `RdpsndServerHandler::unconfirmed_waves_changed` to report RDPSND backpressure ([#2441](https://github.com/Devolutions/IronRDP/issues/2441)) ([e05f890d0a](https://github.com/Devolutions/IronRDP/commit/e05f890d0a6db5121eda2767cb4ca812242461e8))

- Under `ConnectionPolicy::Preempt`, `run` negotiates several preemption candidates concurrently, so peers that connect and stall their handshake can no longer keep every other client from connecting ([#2535](https://github.com/Devolutions/IronRDP/issues/2535)) ([13a0ffaf90](https://github.com/Devolutions/IronRDP/commit/13a0ffaf904e62260f5194659330e822634219bc))

- Give each sideband UDP connection a random initial sequence number instead of 0, and complete the RDPEUDP handshake only on an ACK of the server's SYN+ACK ([#2663](https://github.com/Devolutions/IronRDP/issues/2663)) ([e84778127a](https://github.com/Devolutions/IronRDP/commit/e84778127a4b07430b4a127c1eb39a75bf4f8eb1))

### <!-- 1 -->Features

- [**breaking**] Add `ServerRedirectionHandle` (from `RdpServer::server_redirection_handle`) and `ServerEvent::Redirect` to send the active client a Server Redirection PDU and wait for it to disconnect, and report an incoming connection's `routing_token`, `redirected_session_id` and `password_cookie` in `ConnectionInfo` ([#2208](https://github.com/Devolutions/IronRDP/issues/2208)) ([485657a6ec](https://github.com/Devolutions/IronRDP/commit/485657a6eca682a0356e100a9fda229342861fd7))

- [**breaking**] `RdpServerBuilder::with_honor_client_desktop_size` and `RdpServerOptions::honor_client_desktop_size` take an `Option<DesktopSize>` maximum instead of a `bool`, and the client-requested desktop size is clamped to it in each dimension ([#1404](https://github.com/Devolutions/IronRDP/issues/1404)) ([d3747a05b2](https://github.com/Devolutions/IronRDP/commit/d3747a05b202ba2d87ac19698354ae7e487850a2))

- [**breaking**] Add `ConnectionInfo` with the client's keyboard layout, type and IME file name, and `ConnectionHandler::on_connection_info`, called when a connection is set up, also for connections run with `run_connection` or `run_connection_with` ([#1691](https://github.com/Devolutions/IronRDP/issues/1691)) ([393869b30b](https://github.com/Devolutions/IronRDP/commit/393869b30b1078da7204c6bf20e8a5472e419070))

- [**breaking**] `MouseEvent::Button { x, y, button, pressed }` (with the new `MouseButton`) and `MouseEvent::ButtonRel` replace the position-less `LeftPressed` to `Button5Released` variants, so a click lands where the client sent it. Add `MouseEvent::HorizontalScroll`, and decode the middle button, the horizontal wheel and the X1/X2 buttons correctly ([#1769](https://github.com/Devolutions/IronRDP/issues/1769)) ([e9c5b1c54a](https://github.com/Devolutions/IronRDP/commit/e9c5b1c54a1153e5d7116d7fadf636bd551020ea))

- [**breaking**] Add `ServerError`, `ServerErrorKind`, `ServerResult`, `ServerErrorExt` and `ServerResultExt`. `EchoServerHandle::send_request`, `TlsIdentityCtx::init_from_paths` and `TlsIdentityCtx::make_acceptor` return `ServerResult` instead of `anyhow::Result` ([#1242](https://github.com/Devolutions/IronRDP/issues/1242)) ([b5b9558eae](https://github.com/Devolutions/IronRDP/commit/b5b9558eae164a3500ace069b4db12be25eba7bd))

- [**breaking**] `ConnectionHandler::on_disconnected` receives `Option<&ServerError>` instead of `Option<&anyhow::Error>`, and `RdpServer::run`, `run_connection` and `run_connection_with` return `ServerResult<()>` ([#1244](https://github.com/Devolutions/IronRDP/issues/1244)) ([b919a41932](https://github.com/Devolutions/IronRDP/commit/b919a419320dfabe4b932c0d3d623386883b072f))

- [**breaking**] `RdpServerDisplay::updates` and `RdpServerDisplayUpdates::next_update` return `ServerResult` instead of `anyhow::Result`, and the crate no longer depends on `anyhow` ([#1245](https://github.com/Devolutions/IronRDP/issues/1245)) ([9abd6eb482](https://github.com/Devolutions/IronRDP/commit/9abd6eb482d8e7bcc64d578fc0a97bb12b6c82d9))

- [**breaking**] Expose the measured bandwidth to the embedder (now `AutoDetectHandles::bandwidth`), and add `AutoDetectManager::bandwidth_kbps`. `AutoDetectManager::handle_response` returns an `AutoDetectOutcome` instead of `Option<u32>` ([#1734](https://github.com/Devolutions/IronRDP/issues/1734)) ([e01839bfd8](https://github.com/Devolutions/IronRDP/commit/e01839bfd84ff5a392ca81ae80c0350bf457f7b1))

- [**breaking**] Support the Large Pointer Capability Set: add `DisplayUpdate::LargePointer` and `LargePointer` for pointers up to 384x384, and allow `RGBAPointer` and `ColorPointer` up to 96x96 for clients that negotiated it ([#1787](https://github.com/Devolutions/IronRDP/issues/1787)) ([bde5824213](https://github.com/Devolutions/IronRDP/commit/bde5824213bfbc59d83c8fb3d2cfbc69ad9dab77))

- [**breaking**] Add `ConnectionBinder`, set with `RdpServerBuilder::with_connection_binder` or `RdpServer::set_connection_binder`, which receives a connection's authenticated credentials, including CredSSP-delegated ones, and returns a `BoundConnection` with the display and input handler for that user. Add `CredentialValidator::validate_received`, which also gets where the credentials came from, and re-export `CredentialOrigin` and `ReceivedCredentials` ([#1413](https://github.com/Devolutions/IronRDP/issues/1413)) ([15bed4ee0e](https://github.com/Devolutions/IronRDP/commit/15bed4ee0ebef4b851c024edfcd4b1675d6e9ee8))

- [**breaking**] Add `ConnectionInfo::client_info_flags`, and join RDPSND without starting playback for a client that set `INFO_NOAUDIOPLAYBACK` or `INFO_REMOTECONSOLEAUDIO` ([#2293](https://github.com/Devolutions/IronRDP/issues/2293)) ([8d1fd9f76c](https://github.com/Devolutions/IronRDP/commit/8d1fd9f76cb3e4d3c2d247bb0b26466ed30a5972))

- [**breaking**] Add `ConnectionInfo::desktop_scale_factor` and `ConnectionInfo::device_scale_factor` with the scale factors from the client's Client Core Data ([#2107](https://github.com/Devolutions/IronRDP/issues/2107)) ([335d6712ab](https://github.com/Devolutions/IronRDP/commit/335d6712ab88993ee393c1edb315aacefd29a19f))

- [**breaking**] Add `ServerEvent::StaticChannelWithCompletion`, which reports when a static channel payload has been written to the transport, and `ServerEvent::StaticChannelJoined`, which tells whether the client joined a static channel ([#2316](https://github.com/Devolutions/IronRDP/issues/2316)) ([042ff8842e](https://github.com/Devolutions/IronRDP/commit/042ff8842efeec374141b85fb37ef33808222ccb))

- [**breaking**] Send the client a logon notification (Save Session Info PDU) once per connection at its first activation. Add `RdpServerBuilder::with_logon_notification_on_request` and `RdpServer::set_logon_notification_on_request` to defer it, and `ServerEvent::LogonCompleted` and `RdpServerHandle::logon_completed` to send it once the user has logged on ([#2478](https://github.com/Devolutions/IronRDP/issues/2478)) ([15b4a03ff5](https://github.com/Devolutions/IronRDP/commit/15b4a03ff552b80463287495ff940de3c1989807))

- Add `RdpServerBuilder::with_auto_reconnect_cookie` and `RdpServer::set_auto_reconnect_cookie` to send the client a Server Auto-Reconnect Cookie after activation, so it reconnects on its own after an ungraceful disconnect ([#1405](https://github.com/Devolutions/IronRDP/issues/1405)) ([7d35d65248](https://github.com/Devolutions/IronRDP/commit/7d35d6524886ab4e9f610b4b70566eaa21ea8177))

- Verify the auto-reconnect cookie a returning client presents, under TLS or Hybrid security only, and rotate the cookie for each connection and every hour. Add `AutoReconnectCookieHandle` (from `RdpServer::auto_reconnect_cookie_handle`) and `ServerEvent::SetAutoReconnectCookie` to replace it at runtime, and re-export `ServerAutoReconnect` ([#1509](https://github.com/Devolutions/IronRDP/issues/1509)) ([44f675e244](https://github.com/Devolutions/IronRDP/commit/44f675e244ee76b5311756668ffbbe28e98c7175))

- Add `RdpServer::enable_heartbeat` and `heartbeat::HeartbeatConfig` to send periodic Server Heartbeat PDUs to clients that support them ([#1842](https://github.com/Devolutions/IronRDP/issues/1842)) ([8f57691a9a](https://github.com/Devolutions/IronRDP/commit/8f57691a9a6e497388dc2824bffe93eeed7bb698))

- Add `RdpServerBuilder::with_udp_transport` to offer UDP multitransport under TLS or Hybrid security and move EGFX traffic onto the UDP tunnel once it is up, and `RdpServer::set_connection_local_addr` for embedders that call `run_connection_with` ([#1954](https://github.com/Devolutions/IronRDP/issues/1954)) ([73dfa30e38](https://github.com/Devolutions/IronRDP/commit/73dfa30e3831e51cf8aa58f93e27b1b00102a7ec))

- Apply `ConnectionPolicy` to connections the embedder accepts: add `ConnectionSource`, `IncomingConnection`, `NextConnection`, `AuthenticatedConnection` and `SessionOutcome`, and `RdpServer::serve` and `RdpServer::serve_connection` to serve connections from any source ([#2116](https://github.com/Devolutions/IronRDP/issues/2116)) ([350520684c](https://github.com/Devolutions/IronRDP/commit/350520684c028f9d50343f64f6afb93475b7ac33))

- Add `RdpServer::set_credssp_backend` to select the acceptor's CredSSP provider, and re-export `CredsspBackend` ([#2334](https://github.com/Devolutions/IronRDP/issues/2334)) ([bcf51dd561](https://github.com/Devolutions/IronRDP/commit/bcf51dd5613166885e692102ded7ae7e7785f935))

- Add `RdpServer::set_credential_list`, `RdpServerHandle::set_credential_list` and `ServerEvent::SetCredentialList` to accept several credentials, matched by user name, under CredSSP and ClientInfo logon ([#2356](https://github.com/Devolutions/IronRDP/issues/2356)) ([5a1b06456a](https://github.com/Devolutions/IronRDP/commit/5a1b06456a71d44ad54b0fb1e3b7228877daa99f))

- Add `ConnectionHandler::on_authenticated`, called once per connection with the outcome of the CredSSP exchange, failures included ([#2577](https://github.com/Devolutions/IronRDP/issues/2577)) ([5d523a31f4](https://github.com/Devolutions/IronRDP/commit/5d523a31f4f6193aadbf2c4235e16d7b60eadb86))

- Add `ConnectionHandler::logon_refusal` to refuse a CredSSP logon with a chosen `NStatusCode`, now re-exported, so the client can tell the user why, for example that the account is locked out ([#2620](https://github.com/Devolutions/IronRDP/issues/2620)) ([76f91e0ef4](https://github.com/Devolutions/IronRDP/commit/76f91e0ef462138477f52f2ab16b99385ac9399c))

- Add `StaticChannelFactory` and `RdpServerBuilder::with_static_channel_factory` to attach fresh static channel processors to each connection, and re-export `Acceptor` ([#1633](https://github.com/Devolutions/IronRDP/issues/1633)) ([e48b29c017](https://github.com/Devolutions/IronRDP/commit/e48b29c0173096c1718c9f657bed3a59926aa97c))

- Measure round-trip time and bandwidth from the continuous auto-detect exchange and report them to the client in a Network Characteristics Result, and add `AutoDetectManager::build_bandwidth_measure` and `AutoDetectManager::build_netchar_result` ([#1470](https://github.com/Devolutions/IronRDP/issues/1470)) ([224e8db7ce](https://github.com/Devolutions/IronRDP/commit/224e8db7cec2dad39032aac097f550a6600e742c))

- Add `RdpServerBuilder::with_remotefx_quant` to set the RemoteFX quantization table ([#1685](https://github.com/Devolutions/IronRDP/issues/1685)) ([925e7c0f7c](https://github.com/Devolutions/IronRDP/commit/925e7c0f7cb7ae937a92ec93d4cb758289594cc0))

- Expose the session's lowest round-trip time (baseRTT) to the embedder (now `AutoDetectHandles::baseline_rtt`), and add `AutoDetectManager::baseline_rtt_ms` ([#1737](https://github.com/Devolutions/IronRDP/issues/1737)) ([ac7800c989](https://github.com/Devolutions/IronRDP/commit/ac7800c989dd5926eef2a1adf983458ad0aec9ee))

- Serve multitouch and pen input (MS-RDPEI): add `RdpeiServerFactory` and `RdpServerBuilder::with_rdpei_factory`, and re-export `RdpeiServer`, `RdpeiHandler` and the RDPEI PDU types ([#1773](https://github.com/Devolutions/IronRDP/issues/1773)) ([aa260fef9e](https://github.com/Devolutions/IronRDP/commit/aa260fef9ebbc0a420b17e796616d710fb41e702))

- Add USB redirection (MS-RDPEUSB) behind the `usb` feature: `RdpServerBuilder::with_usb_factory`, `DeviceFactory`, `UsbRedirDevice`, `UsbDeviceHandle` and `ServerEvent::Usb` ([#1417](https://github.com/Devolutions/IronRDP/issues/1417)) ([4755faec5e](https://github.com/Devolutions/IronRDP/commit/4755faec5efb1649e2cb839f553c8aaae7534aad))

- Serve device redirection (RDPDR): add `RdpdrServerFactory` and `RdpServerBuilder::with_rdpdr_factory`, `ServerEvent::Rdpdr`, and re-export `RdpdrServerBackend`, `NoopRdpdrServerBackend` and `RdpdrServerMessage` ([#1784](https://github.com/Devolutions/IronRDP/issues/1784)) ([695af5a6e8](https://github.com/Devolutions/IronRDP/commit/695af5a6e814badb3daa60184a8d2048d0e66716))

- Add `ErrorInfoDisconnectHandle` (from `RdpServer::error_info_disconnect_handle`) and `ServerEvent::Disconnect` to disconnect the client with a reason sent in a Set Error Info PDU, and re-export `ErrorInfo` ([#1798](https://github.com/Devolutions/IronRDP/issues/1798)) ([f7253861fa](https://github.com/Devolutions/IronRDP/commit/f7253861faa430d28c9dbce29d3e9e930c54748f))

- Let a newly authenticated connection replace the running session (now `ConnectionPolicy::Preempt`); the evicted client is told it was disconnected by another connection ([#1476](https://github.com/Devolutions/IronRDP/issues/1476)) ([5198cde0f7](https://github.com/Devolutions/IronRDP/commit/5198cde0f73485f3fbd999ea7c49293c86b80387))

- Add `ConnectionPolicy` and `RdpServerBuilder::with_connection_policy` to choose whether `run` leaves a second connection in the listen backlog (`Queue`), closes it (`Reject`) or lets it replace the running session (`Preempt`) ([#1913](https://github.com/Devolutions/IronRDP/issues/1913)) ([f7732a1639](https://github.com/Devolutions/IronRDP/commit/f7732a16392b5857a698182ffd37221da1010a2a))

- Serve audio input (AUDIO_INPUT): add `RdpeaiServerFactory` and `RdpServerBuilder::with_rdpeai_factory`, `ServerEvent::Rdpeai`, and re-export `RdpeaiServerBackend`, `NoopRdpeaiServerBackend` and `RdpeaiServerMessage` ([#1946](https://github.com/Devolutions/IronRDP/issues/1946)) ([5b139ba3df](https://github.com/Devolutions/IronRDP/commit/5b139ba3df92b05154bcedc5bc13b2c0b61866d8))

- Expose a counter that increments with each new bandwidth measurement (now `AutoDetectHandles::bandwidth_generation`), so an embedder can tell a fresh measurement from a stale one ([#1963](https://github.com/Devolutions/IronRDP/issues/1963)) ([ded2caa118](https://github.com/Devolutions/IronRDP/commit/ded2caa1184fd3b2671b9725ff26052383a0be16))

- Add `RdpServerDisplay::monitor_count`, advertised in the Display Control capabilities (default 1) ([#1918](https://github.com/Devolutions/IronRDP/issues/1918)) ([25331598f3](https://github.com/Devolutions/IronRDP/commit/25331598f37f49573205c54ee45c878d291317f2))

- The default `ConnectionPolicy` follows the security mode: `Preempt` under `RdpServerSecurity::Hybrid` and `Queue` otherwise, see `ConnectionPolicy::default_for` ([#1934](https://github.com/Devolutions/IronRDP/issues/1934)) ([9cb20336f6](https://github.com/Devolutions/IronRDP/commit/9cb20336f6f586cd5c9c06b6907d1b3f2e51b405))

- Add `RdpServerBuilder::with_auto_reconnect_on_request` and `RdpServer::set_auto_reconnect_on_request` to issue auto-reconnect cookies only once the embedder has authenticated the user, and `ConnectionInfo::auto_reconnect` to tell that a connection came back with a verified cookie ([#2046](https://github.com/Devolutions/IronRDP/issues/2046)) ([bf019ca502](https://github.com/Devolutions/IronRDP/commit/bf019ca502d1e52616853a5ded68c885cec1e322))

- Add `RdpServerDisplay::offers_display_control`, so a display that cannot resize can decline the Display Control channel ([#1985](https://github.com/Devolutions/IronRDP/issues/1985)) ([7b976a6965](https://github.com/Devolutions/IronRDP/commit/7b976a6965c96c76ff949313e174ea55dada8c44))

- Add `ConnectionInfo::client_monitors` with the monitors from the client's Client Monitor Data ([#2129](https://github.com/Devolutions/IronRDP/issues/2129)) ([da166aa488](https://github.com/Devolutions/IronRDP/commit/da166aa4883a4868638d3c65ecf44b8b3895acfb))

- Measure bandwidth on the UDP tunnel once EGFX has moved to it ([#2031](https://github.com/Devolutions/IronRDP/issues/2031)) ([cb7ca37680](https://github.com/Devolutions/IronRDP/commit/cb7ca3768092fcc43a09a1b401cdd8abb873db42))

- Add `ServerErrorKind::ErrorInfo`: when `RdpServerDisplay::updates` fails with it, the server sends the client that code in a Set Error Info PDU before closing the connection ([#2309](https://github.com/Devolutions/IronRDP/issues/2309)) ([71f1c1d6e4](https://github.com/Devolutions/IronRDP/commit/71f1c1d6e46822ab56211f53c373e73145065131))

- Add `RdpServerHandle` (from `RdpServer::handle`), a cloneable handle to quit the server, replace its credentials and query its listening address while it runs ([#2313](https://github.com/Devolutions/IronRDP/issues/2313)) ([88cbaf1043](https://github.com/Devolutions/IronRDP/commit/88cbaf1043c09b7a2a14516c9af1e7578c96b94f))

- Deliver RemoteApp window orders: add `RdpServerBuilder::with_remote_app`, `ServerEvent::WindowingOrders` with `WindowingOrders` and `WindowingOrdersStatus`, and `ConnectionHandler::on_remote_app_capabilities` ([#2315](https://github.com/Devolutions/IronRDP/issues/2315)) ([c1bcf2966b](https://github.com/Devolutions/IronRDP/commit/c1bcf2966b03456db8aec05b8812958b0386936d))

- Add `DynamicChannelFactory` and `RdpServerBuilder::with_dynamic_channel_factory` to add dynamic channel processors to each connection ([#2328](https://github.com/Devolutions/IronRDP/issues/2328)) ([6e672d1f79](https://github.com/Devolutions/IronRDP/commit/6e672d1f79f36762f34c5712a31c0ed4f7aff4c0))

- Add `ConnectionInfo::peer_addr` with the remote address of the connection ([#2333](https://github.com/Devolutions/IronRDP/issues/2333)) ([ffacda5c29](https://github.com/Devolutions/IronRDP/commit/ffacda5c2973e6fab5e77d65fbc126e3cc020034))

- Add `ConnectionHandler::on_client_info` and `ConnectionHandler::on_client_session_config` to read the client's settings before capability exchange, and `ConnectionInfo::keyboard_subtype`, `keyboard_functional_keys_count` and `performance_flags` ([#2329](https://github.com/Devolutions/IronRDP/issues/2329)) ([3e5d7150d3](https://github.com/Devolutions/IronRDP/commit/3e5d7150d31485292f3934a77226cf95281ab377))

- Add `EchoServerHandle::is_channel_open` to tell whether the client has the ECHO channel open ([#2340](https://github.com/Devolutions/IronRDP/issues/2340)) ([96bb363792](https://github.com/Devolutions/IronRDP/commit/96bb36379241a1862f462562bd7ea2002da47ea8))

- Add `ServerEvent::ClipboardWithCompletion` to wait until a clipboard event has been handled, including any transport write, before sending more ([#2335](https://github.com/Devolutions/IronRDP/issues/2335)) ([c756ae3e2f](https://github.com/Devolutions/IronRDP/commit/c756ae3e2f803ce83994954adf4b77ed6dadce8d))

- Add `ServerEvent::CreateDynamicChannel` and `ServerEvent::CloseDynamicChannel` to open and close dynamic channels during a session ([#2336](https://github.com/Devolutions/IronRDP/issues/2336)) ([3155fccf83](https://github.com/Devolutions/IronRDP/commit/3155fccf83478927ed9fbd7a0f26b194e4cfc322))

- Add `ServerEvent::DynamicChannelWithCompletion` to wait until data on an open dynamic channel has been written to the transport ([#2337](https://github.com/Devolutions/IronRDP/issues/2337)) ([e8d804ae3c](https://github.com/Devolutions/IronRDP/commit/e8d804ae3cf13963c52ab5ab04c3377df4e1c4f8))

- Add `RdpServer::run_connection_handshake`, which returns a `PendingSession` once the client has authenticated, and `RdpServer::run_connection_session` to start it, so the embedder can inspect the CredSSP identity (`PendingSession::captured_identity`) in between ([#2338](https://github.com/Devolutions/IronRDP/issues/2338)) ([0ffe44f257](https://github.com/Devolutions/IronRDP/commit/0ffe44f2576ffeb4cc299f116b0c1c6becc363c5))

- Add `RdpServerBuilder::with_max_static_channel_message_size` and `with_max_dynamic_channel_message_size` to bound the size of client messages on channels that set no limit of their own ([#2430](https://github.com/Devolutions/IronRDP/issues/2430)) ([5baa5e1d0b](https://github.com/Devolutions/IronRDP/commit/5baa5e1d0bff162bdb52270b49ecb005c4530a21))

- Add `ConnectionInfo::timezone_info` with the client's time zone, and keep input the client sends during a Deactivation-Reactivation Sequence instead of dropping it ([#2439](https://github.com/Devolutions/IronRDP/issues/2439)) ([eea9abea75](https://github.com/Devolutions/IronRDP/commit/eea9abea758281bcab2e0881d52caae2ba9c311e))

- Add `ServerEvent::ClipboardWithValidity`, `RdpsndWithValidity` and `RdpeaiWithValidity`, whose predicate discards an event that went stale while it was queued, and `RdpeaiServerMessage::OpenOnChannel` and `ChangeFormatOnChannel` for audio input channels created at runtime ([#2443](https://github.com/Devolutions/IronRDP/issues/2443)) ([865b2aa3b3](https://github.com/Devolutions/IronRDP/commit/865b2aa3b37ec9ec48abc38b2cbed69b68b9e38d))

- Add `RdpServerInputHandler::advanced_input_opened`, called when the client opens the advanced input channel ([#2358](https://github.com/Devolutions/IronRDP/issues/2358)) ([98e09404b6](https://github.com/Devolutions/IronRDP/commit/98e09404b69dab844a1c8a0c666add65ed2d669a))

- Add `ConnectionInfo::alternate_shell` and `ConnectionInfo::work_dir` with the program and working directory the client asked for ([#2361](https://github.com/Devolutions/IronRDP/issues/2361)) ([4b78eedbd7](https://github.com/Devolutions/IronRDP/commit/4b78eedbd765760c4616c8e232a5afd2a20ea45f))

- Add `ConnectionInfo::client_name`, `client_version`, `client_build` and `client_general_capabilities` to tell which client connected ([#2604](https://github.com/Devolutions/IronRDP/issues/2604)) ([a3a8127fb1](https://github.com/Devolutions/IronRDP/commit/a3a8127fb1389c05497f29d8c6d3fb223528cd5b))

- Add `TextInputServerHandle` behind the `text-input` feature to serve the text input channels (MS-RDPETXT) ([#2612](https://github.com/Devolutions/IronRDP/issues/2612)) ([e559e69b5a](https://github.com/Devolutions/IronRDP/commit/e559e69b5a536405e5384214cd51d2fd19393ed5))

- Serve audio output over the AUDIO_PLAYBACK_DVC dynamic channel when `SoundServerFactory::transport` returns `RdpsndTransport::Dynamic`, falling back to RDPSND when the client declines it ([#2610](https://github.com/Devolutions/IronRDP/issues/2610)) ([fc998f1c62](https://github.com/Devolutions/IronRDP/commit/fc998f1c621d099c385479fdc2000681f98f989a))

### <!-- 2 -->Improvements

- [**breaking**] `AutoDetectManager::send_rtt_request`, `handle_response` and `expire_stale_probes` take the current time from the caller as a millisecond timestamp instead of reading the clock ([#1487](https://github.com/Devolutions/IronRDP/issues/1487)) ([f614e4acfc](https://github.com/Devolutions/IronRDP/commit/f614e4acfcb8abf7113e0f5c653112af94ed80af))

- Log EGFX flow control state changes, frame acknowledgements and dispatch timing at debug level ([#1834](https://github.com/Devolutions/IronRDP/issues/1834)) ([8d1e91eb32](https://github.com/Devolutions/IronRDP/commit/8d1e91eb3256e0ba007e909512bbaf84cb76d67b))

- `RdpServerBuilder::build` warns when the static channel message limit is too small for full-size DRDYNVC PDUs ([#2457](https://github.com/Devolutions/IronRDP/issues/2457)) ([fd8ebeb723](https://github.com/Devolutions/IronRDP/commit/fd8ebeb723d8fca38af8e24a1d0e42abe492c8f5))

- `RdpServer::serve` logs a connection that ends with an error once at INFO, with the peer address, instead of at ERROR ([#2393](https://github.com/Devolutions/IronRDP/issues/2393)) ([19ee8f1ab6](https://github.com/Devolutions/IronRDP/commit/19ee8f1ab6f3485e608aebe6f47623d64718c9db))

### <!-- 4 -->Bug Fixes

- [**breaking**] Remove the `tokio` and `tokio_rustls` re-exports ([#1796](https://github.com/Devolutions/IronRDP/issues/1796)) ([cac7bd6f37](https://github.com/Devolutions/IronRDP/commit/cac7bd6f37120711570b0156dd87c8ce6145fad6))

- [**breaking**] The USB redirection no longer derives a pipe's `MaximumPacketSize` from the device speed and sends zero instead, as Windows does ([#1871](https://github.com/Devolutions/IronRDP/issues/1871)) ([6a5d7c23fe](https://github.com/Devolutions/IronRDP/commit/6a5d7c23fe312b6c7b01f25c6a8e4c436309df00))

- [**breaking**] Keep per-connection state with the connection, so the auto-detect baseline RTT no longer carries over to the next connection. Remove `RdpServer::rtt_snapshot`, `get_svc_processor` and `get_channel_id_by_type` ([#2059](https://github.com/Devolutions/IronRDP/issues/2059)) ([0e9dc1f712](https://github.com/Devolutions/IronRDP/commit/0e9dc1f71237c75ba1f856b1996f5994931dd31e))

- [**breaking**] `RdpServerDisplay::updates` takes a `DisplayContext` with the connection's display-suppressed flag and `AutoDetectHandles`, which replace `RdpServerBuilder::with_display_suppressed_handle`, `with_autodetect_rtt_handle` and the matching `RdpServer` getters ([#2073](https://github.com/Devolutions/IronRDP/issues/2073)) ([9e85975616](https://github.com/Devolutions/IronRDP/commit/9e85975616c14fc2f4ad422d3a53255a4fbee345))

- [**breaking**] `GfxServerFactory::build_gfx_handler` and `build_server_with_handle` take a `GfxContext`, and the connection's EGFX handle is in `DisplayContext::gfx_handle`, replacing `RdpServer::gfx_handle` ([#2104](https://github.com/Devolutions/IronRDP/issues/2104)) ([7bca756755](https://github.com/Devolutions/IronRDP/commit/7bca756755ef856bd5aaaff97612bea875dbad5c))

- [**breaking**] Pass the client's monitor layouts to `RdpServerDisplay::request_layout` on the connection's task instead of a blocking task for each layout ([#2401](https://github.com/Devolutions/IronRDP/issues/2401)) ([b553ed4315](https://github.com/Devolutions/IronRDP/commit/b553ed4315655d9003e37d7bcae13a029405b845))

- [**breaking**] Keep the static channels for the whole connection instead of handing them to the acceptor during a Deactivation-Reactivation Sequence ([#2632](https://github.com/Devolutions/IronRDP/issues/2632)) ([3b65a5d527](https://github.com/Devolutions/IronRDP/commit/3b65a5d52793b8cdd98f6768204ea543f45587af))

- [**breaking**] Add `DisplayUpdate::GraphicsResize` to resize while EGFX carries the desktop without a Deactivation-Reactivation Sequence. A reactivation no longer asks the display for an initial size ([#2695](https://github.com/Devolutions/IronRDP/issues/2695)) ([8858824361](https://github.com/Devolutions/IronRDP/commit/8858824361c57f75bb7a59bf5854a7cf1e0a6f0c))

- The client's Initiate Multitransport Response on the message channel is no longer logged as an unhandled auto-detect PDU ([#1964](https://github.com/Devolutions/IronRDP/issues/1964)) ([6aebe6d0b1](https://github.com/Devolutions/IronRDP/commit/6aebe6d0b11c4aa3c99252bd986e138e43756a6d))

- Pick the RemoteFX entropy coder from all the client advertises instead of the last one, and add `RdpServerBuilder::with_remotefx_entropy_coder` and `pick_remotefx_entropy_coder` to state a preference ([#1686](https://github.com/Devolutions/IronRDP/issues/1686)) ([185f312019](https://github.com/Devolutions/IronRDP/commit/185f3120199f0373a11c7e21cecfac77b7be56af))

- `run_connection` releases the connection's static channels when it ends, so their backends, such as an audio handler, stop ([#1721](https://github.com/Devolutions/IronRDP/issues/1721)) ([8b1f0dab08](https://github.com/Devolutions/IronRDP/commit/8b1f0dab088c2205ec1d9e8cb1b49bf902971b23))

- Honor the client's negotiated pointer cache size and send no New Pointer Update to a client that did not advertise it ([#1786](https://github.com/Devolutions/IronRDP/issues/1786)) ([e01cc76116](https://github.com/Devolutions/IronRDP/commit/e01cc76116fc0b238bca25acccce03eadb158550))

- A clipboard error no longer ends the session ([#1980](https://github.com/Devolutions/IronRDP/issues/1980)) ([124406d881](https://github.com/Devolutions/IronRDP/commit/124406d881af377cb339e8c131831f69e3cf7e45))

- Drop RDPSND waves that arrive before the channel has negotiated, so audio queued for a previous client no longer fails the next connection ([#1990](https://github.com/Devolutions/IronRDP/issues/1990)) ([2e872b085b](https://github.com/Devolutions/IronRDP/commit/2e872b085b504cf3b9ce9994237270f71a35d13a))

- `ConnectionHandler::on_connection_info` is called for the live connection also during a `ConnectionPolicy::Preempt` race ([#2065](https://github.com/Devolutions/IronRDP/issues/2065)) ([458545e6d5](https://github.com/Devolutions/IronRDP/commit/458545e6d5c5963a3673e7f686c0bdee3848b58b))

- Discard the previous session's queued events before every connection, so a client that reconnects quickly no longer receives them ([#2034](https://github.com/Devolutions/IronRDP/issues/2034)) ([2c08bda7c5](https://github.com/Devolutions/IronRDP/commit/2c08bda7c5f9ad490e01f123b3be5521cf3c6e9d))

- Respect the client's frame acknowledgement limit for EGFX and legacy graphics ([#2102](https://github.com/Devolutions/IronRDP/issues/2102)) ([e4143f2630](https://github.com/Devolutions/IronRDP/commit/e4143f26306a6639a889d80c1c484ca69c365a8f))

- Measure bandwidth around a single large EGFX write instead of a fixed window of idle traffic, so a quiet desktop no longer reports a slow network ([#2021](https://github.com/Devolutions/IronRDP/issues/2021)) ([b5bbd8a598](https://github.com/Devolutions/IronRDP/commit/b5bbd8a59829450cb85ca834836b2e030fb53dde))

- Send an AND mask with 32 bpp pointers, which Windows App for macOS requires ([#2108](https://github.com/Devolutions/IronRDP/issues/2108)) ([fb25b47c0c](https://github.com/Devolutions/IronRDP/commit/fb25b47c0ce22233b4992ec0e70560fb56b8f200))

- Drive the clipboard channel's timeouts, so expired locks are released and abandoned file contents requests fail ([#1979](https://github.com/Devolutions/IronRDP/issues/1979)) ([3db08ba869](https://github.com/Devolutions/IronRDP/commit/3db08ba86983ce35c9d36ad33f59ceb4b607dce8))

- Advertise horizontal mouse wheel input, so mstsc sends it ([#2236](https://github.com/Devolutions/IronRDP/issues/2236)) ([2110ab2572](https://github.com/Devolutions/IronRDP/commit/2110ab25728ca0b2f1ad79aa90b834af2d3de5c6))

- The client's core frame acknowledgement limit no longer caps the EGFX frame window by default; `RdpServerBuilder::with_egfx_core_frame_ack_limit` and `RdpServer::set_egfx_core_frame_ack_limit` restore the cap ([#2238](https://github.com/Devolutions/IronRDP/issues/2238)) ([0de133426b](https://github.com/Devolutions/IronRDP/commit/0de133426b8f7423f78dd6c63d8eba4f4d2365eb))

- Send RemoteFX in Stream Surface Bits commands to clients that support them, as MS-RDPRFX requires ([#2229](https://github.com/Devolutions/IronRDP/issues/2229)) ([e20a214703](https://github.com/Devolutions/IronRDP/commit/e20a2147038b8226701d9cf6b59d2c895fa51480))

- Call `RdpServerDisplay::request_initial_size` also for clients that cannot resize, and replay input queued during activation after the display is sized ([#2261](https://github.com/Devolutions/IronRDP/issues/2261)) ([1f4dee6bb9](https://github.com/Devolutions/IronRDP/commit/1f4dee6bb95366a35fe5d3fac308089626bab610))

- Add `DisplayContext::pointer_cache_size` and `color_pointer_cache_size`, and drop pointer updates whose cache index is outside the client's pointer cache ([#2291](https://github.com/Devolutions/IronRDP/issues/2291)) ([24469028b9](https://github.com/Devolutions/IronRDP/commit/24469028b94ab2d1d34fc1232f20d7387465ca97))

- Cap fast-path updates at the client's `MaxRequestSize`, so clients with a smaller reassembly buffer no longer drop them ([#2123](https://github.com/Devolutions/IronRDP/issues/2123)) ([b051a9a2e1](https://github.com/Devolutions/IronRDP/commit/b051a9a2e1a9ca1ee42e602774a4c333c5dc8354))

- Send `HiddenPointer` and `DefaultPointer` updates instead of dropping them, and send oversized `RGBAPointer` and `ColorPointer` updates as large pointers to clients that support them ([#2274](https://github.com/Devolutions/IronRDP/issues/2274)) ([904a7da604](https://github.com/Devolutions/IronRDP/commit/904a7da6045e15300beb8c7928bf722a3d37f624))

- Send RDP 6.0 compressed bitmaps instead of raw surface bits when the client shares no codec with the server ([#2411](https://github.com/Devolutions/IronRDP/issues/2411)) ([78d28d6d2c](https://github.com/Devolutions/IronRDP/commit/78d28d6d2cbfa1efeb3837eedb0d90e02c9928be))

- Send RDP 6.0 bitmap updates as 64x64 tiles, which FreeRDP accepts after a resize ([#2410](https://github.com/Devolutions/IronRDP/issues/2410)) ([a56d4577c7](https://github.com/Devolutions/IronRDP/commit/a56d4577c717356a1d2075fc4893e463444cd8b2))

- Pad bitmap tiles to a width that is a multiple of 4 instead of ending the session ([#2413](https://github.com/Devolutions/IronRDP/issues/2413)) ([b17dfc60cc](https://github.com/Devolutions/IronRDP/commit/b17dfc60ccc884da8757c66f8056f11f866cc725))

- `ServerEvent::Disconnect` ends with an MCS Disconnect Provider Ultimatum, so clients that do not take error info, like FreeRDP, no longer reconnect ([#2385](https://github.com/Devolutions/IronRDP/issues/2385)) ([c1dcf654e2](https://github.com/Devolutions/IronRDP/commit/c1dcf654e27713fb02eb83add422141fe68d59ca))

- Handle input and other client PDUs while a large write to a slow client is in progress ([#2312](https://github.com/Devolutions/IronRDP/issues/2312)) ([2588733a1b](https://github.com/Devolutions/IronRDP/commit/2588733a1b3dc1ab38f02b434750bc20cc9097c7))

- Wait for the client before closing the connection, so it receives the Set Error Info PDU and the Disconnect Provider Ultimatum instead of a reset ([#2485](https://github.com/Devolutions/IronRDP/issues/2485)) ([e9e0b1d875](https://github.com/Devolutions/IronRDP/commit/e9e0b1d875c5e996229ae247d4fead782de75e2a))

- A client whose auto-reconnect cookie cannot be verified logs on with its credentials instead of being refused ([#2465](https://github.com/Devolutions/IronRDP/issues/2465)) ([41e777e485](https://github.com/Devolutions/IronRDP/commit/41e777e485c06a97485979aaf3a920abdb9b9626))

- End refusals after connection finalization with an MCS Disconnect Provider Ultimatum, so the client stops reconnecting ([#2486](https://github.com/Devolutions/IronRDP/issues/2486)) ([5102131cf1](https://github.com/Devolutions/IronRDP/commit/5102131cf1c23a23c149a6603347c9ff866f7f58))

- Offer EGFX only to clients that advertise support for it ([#2452](https://github.com/Devolutions/IronRDP/issues/2452)) ([741b905ed9](https://github.com/Devolutions/IronRDP/commit/741b905ed9caa4a4ec3b46f867ec743fca7b2643))

- Advertise EGFX support in the RDP Negotiation Response when a `GfxServerFactory` is configured ([#2470](https://github.com/Devolutions/IronRDP/issues/2470)) ([9544bd4e5a](https://github.com/Devolutions/IronRDP/commit/9544bd4e5ab011f167d718f2867eda0b06a2b514))

- Issue no auto-reconnect cookie when a `ConnectionBinder` is configured, since such a server refuses every auto-reconnect ([#2479](https://github.com/Devolutions/IronRDP/issues/2479)) ([61862bc832](https://github.com/Devolutions/IronRDP/commit/61862bc832c86ab6dae9584094a55eb0e99a2d75))

- Keep a pending UDP multitransport accept across a Deactivation-Reactivation Sequence, so the connection moves to UDP ([#2553](https://github.com/Devolutions/IronRDP/issues/2553)) ([9f1c559970](https://github.com/Devolutions/IronRDP/commit/9f1c5599706559396fecbfa538ca7e23cb0bed4f))

- Display errors and session takeovers end with an MCS Disconnect Provider Ultimatum, so clients that do not take error info no longer reconnect ([#2389](https://github.com/Devolutions/IronRDP/issues/2389)) ([84fcb0008c](https://github.com/Devolutions/IronRDP/commit/84fcb0008ca559825201fb22c122c293a00192d5))

- Answer a Refresh Rect PDU by redrawing the requested area, and add `RdpServerDisplay::request_redraw` for the area the server cannot redraw itself ([#2649](https://github.com/Devolutions/IronRDP/issues/2649)) ([81c552788e](https://github.com/Devolutions/IronRDP/commit/81c552788ebef44dd8c481ddea7dbf8d0b3b6482))

- Redraw the desktop when the client resumes display updates with Suppress Output ([#2683](https://github.com/Devolutions/IronRDP/issues/2683)) ([2489b14b16](https://github.com/Devolutions/IronRDP/commit/2489b14b1695aafb2ffcf5d7f7c7f2048866491e))

### <!-- 5 -->Performance

- Disable Nagle's algorithm on accepted connections ([#1799](https://github.com/Devolutions/IronRDP/issues/1799)) ([915e681845](https://github.com/Devolutions/IronRDP/commit/915e681845d9c27198776d735952c272e19566b9))

- Reuse the bitmap output buffer instead of allocating one for each bitmap update ([#2466](https://github.com/Devolutions/IronRDP/issues/2466)) ([625bac8a76](https://github.com/Devolutions/IronRDP/commit/625bac8a763b19f8b96c9446ea6b2209c6c7ddcd))

### <!-- 6 -->Documentation

- Document how the encoder promotes an oversized `RGBAPointer` or `ColorPointer` to a Large Pointer Update ([#2304](https://github.com/Devolutions/IronRDP/issues/2304)) ([a78e7ae769](https://github.com/Devolutions/IronRDP/commit/a78e7ae769e57398acf17048024abadc14f099ad))

- Document that `UsbDeviceHandle` delivers completions in the order the client reports them ([#2566](https://github.com/Devolutions/IronRDP/issues/2566)) ([1ae033e368](https://github.com/Devolutions/IronRDP/commit/1ae033e368845059656282211ef76c648f45fa01))

### <!-- 7 -->Build

- [**breaking**] Add the `rustls-aws-lc-rs` (default) and `rustls-ring` features to choose the crypto provider for `tokio-rustls`, which no longer uses its default features. `TlsIdentityCtx::make_acceptor` returns an error when neither is enabled and no process-level default provider is installed ([#2139](https://github.com/Devolutions/IronRDP/issues/2139)) ([1a54d7a66f](https://github.com/Devolutions/IronRDP/commit/1a54d7a66f5f777cd4edcd207af750f42d981ffb))

- [**breaking**] Update `ironrdp-acceptor` public dependency to 0.13

- [**breaking**] Update `ironrdp-cliprdr` public dependency to 0.9

- [**breaking**] Update `ironrdp-displaycontrol` public dependency to 0.11

- [**breaking**] Update `ironrdp-dvc` public dependency to 0.10

- [**breaking**] Update `ironrdp-echo` public dependency to 0.6

- [**breaking**] Update `ironrdp-graphics` public dependency to 0.11

- [**breaking**] Update `ironrdp-pdu` public dependency to 0.11

- [**breaking**] Update `ironrdp-rdpsnd` public dependency to 0.11

- [**breaking**] Update `ironrdp-svc` public dependency to 0.10

- [**breaking**] Update `ironrdp-connector` public dependency to 0.13

- [**breaking**] Update `ironrdp-rdpeudp-tokio` public dependency to 0.3

- Update `ironrdp-async` dependency to 0.13

- Update `ironrdp-tokio` dependency to 0.13



## [[0.13.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.12.0...ironrdp-server-v0.13.0)] - 2026-07-10

### <!-- 0 -->Security

- [**breaking**] Send NetworkAutoDetect over the MCS message channel ([#1348](https://github.com/Devolutions/IronRDP/issues/1348)) ([8a1fd0118e](https://github.com/Devolutions/IronRDP/commit/8a1fd0118e0bac214c9050b6ca6b36a040046dd3)) 

  Corrects Network Auto-Detect framing and routing to match MS-RDPBCGR by
  moving it off the I/O channel slow-path Share Data PDUs and onto the MCS
  message channel with the required Basic Security Header
  (SEC_AUTODETECT_REQ / SEC_AUTODETECT_RSP). This aligns IronRDP with
  mstsc/xfreerdp behavior and enables both connect-time and continuous
  auto-detection to actually function.

### <!-- 1 -->Features

- Expose NetworkAutoDetect RTT via a shared handle ([#1346](https://github.com/Devolutions/IronRDP/issues/1346)) ([481ea5d161](https://github.com/Devolutions/IronRDP/commit/481ea5d161964b06a08f0b1ace0a1efd11773b4a)) 

  Exposes the server’s NetworkAutoDetect RTT measurement via a shared Arc<AtomicU32> handle so display backends can read a fresh RTT value even after run() takes ownership of the server.

- Dispatch initiate_file_copy via ClipboardMessage ([#1388](https://github.com/Devolutions/IronRDP/issues/1388)) ([b6325f9ea6](https://github.com/Devolutions/IronRDP/commit/b6325f9ea6900a84643b4415f9ebc7b1010cf3cd)) 

  Extends the CLIPRDR backend-facing API to properly support offering clipboard file lists (so later FileContentsRequests can be serviced) by introducing ClipboardMessage::SendInitiateFileCopy(Vec<FileDescriptor>) and wiring it through the in-tree ClipboardMessage dispatchers.

- Honor the client-requested desktop size ([#1373](https://github.com/Devolutions/IronRDP/issues/1373)) ([d471bd066f](https://github.com/Devolutions/IronRDP/commit/d471bd066f303df22f4767801fd97ecdbf527869)) 

  Adds an opt-in server/acceptor knob to negotiate the RDP session desktop size using the client’s originally requested resolution (from GCC Client Core Data) so the server can start at the client’s native size without a Deactivation–Reactivation resize round trip.

- Accept connections with TLS terminated at a lower layer ([#1281](https://github.com/Devolutions/IronRDP/issues/1281)) ([18bf75c7b3](https://github.com/Devolutions/IronRDP/commit/18bf75c7b3442881b42ee79b5f530ca97ab391ed)) 

  Adds a way to run a single RDP connection over a byte stream whose
  confidentiality is already provided by the embedder's transport, rather
  than having ironrdp-server perform the inner TLS handshake itself when
  X.224 selects PROTOCOL_SSL.



## [[0.12.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.11.0...ironrdp-server-v0.12.0)] - 2026-06-05

### <!-- 1 -->Features

- Opt-in support for NSCodec via feature flag ([#1332](https://github.com/Devolutions/IronRDP/issues/1332)) ([54af8f677f](https://github.com/Devolutions/IronRDP/commit/54af8f677fde726e2734f7bb1b451f3099d63532)) 

  Adds an opt-in implementation of the legacy RDP NSCodec encoder as a standalone crate, and wires it into `ironrdp-server` behind a feature flag so servers can serve NSCodec-only clients (notably macOS Microsoft Remote Desktop / Windows App) without default-build behavior changes.

- Add CredentialValidator trait for server-side auth ([#1172](https://github.com/Devolutions/IronRDP/issues/1172)) ([8a3b126396](https://github.com/Devolutions/IronRDP/commit/8a3b12639632f58291442a292a89fc6e22f82985)) 

### <!-- 4 -->Bug Fixes

- Emit RGB-channel QOI for opaque captures so ironrdp-session can decode ([#1335](https://github.com/Devolutions/IronRDP/issues/1335)) ([8a9ee6268c](https://github.com/Devolutions/IronRDP/commit/8a9ee6268ccdb5704c2bb60bed6d2adf57761427)) 

### <!-- 7 -->Build

- [**breaking**] Update `ironrdp-displaycontrol`, `ironrdp-dvc`, and `ironrdp-echo` public dependencies



## [[0.11.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.10.0...ironrdp-server-v0.11.0)] - 2026-06-01

### <!-- 1 -->Features

- Add clipboard data locking methods ([#1064](https://github.com/Devolutions/IronRDP/issues/1064)) ([58c3df84bb](https://github.com/Devolutions/IronRDP/commit/58c3df84bb9cafc8669315834cead35a71483c34)) 

  Per MS-RDPECLIP sections 2.2.4.6 and 2.2.4.7, the Local
  Clipboard Owner may lock the Shared Clipboard Owner's clipboard data before
  requesting file contents to ensure data stability during multi-request transfers.
  
  This enables server implementations to safely request file data from
  clients when handling clipboard paste operations.

- Add request_file_contents method ([#1065](https://github.com/Devolutions/IronRDP/issues/1065)) ([c30fc35a28](https://github.com/Devolutions/IronRDP/commit/c30fc35a28d6218603c1662e98e8b3053bea3aa5)) 

  Per MS-RDPECLIP section 2.2.5.3, the Local Clipboard Owner
  sends File Contents Request PDU to retrieve file data from the Shared
  Clipboard Owner during paste operations.
  
  This enables server implementations to request file contents from
  clients, completing the bidirectional file transfer capability.

- Add SendFileContentsResponse message variant ([#1066](https://github.com/Devolutions/IronRDP/issues/1066)) ([25f81337aa](https://github.com/Devolutions/IronRDP/commit/25f81337aa494af9a21f55f12ec27fd946465cbe)) 

  Adds `SendFileContentsResponse` to `ClipboardMessage` enum, enabling
  clipboard backends to signal when file data is ready to send via
  `submit_file_contents()`.
  
  This provides the message-based interface pattern used consistently by
  server implementations for clipboard operations.

- Expose client display size to RdpServerDisplay ([#1083](https://github.com/Devolutions/IronRDP/issues/1083)) ([3cf570788d](https://github.com/Devolutions/IronRDP/commit/3cf570788d418ef0d83670c8581ddb61582237fe)) 

  This allows the server implementation to handle the requested initial
  client display size. The default implementation simply returns
  `self.size()` so there's no change to existing behavior.
  
  Note that this method is also called during reactivations.

- Add EGFX server integration with DVC bridge ([#1099](https://github.com/Devolutions/IronRDP/issues/1099)) ([4ba696c266](https://github.com/Devolutions/IronRDP/commit/4ba696c266c7065c93a691b9f818644fd471429b)) 

- Implement ECHO virtual channel ([#1109](https://github.com/Devolutions/IronRDP/issues/1109)) ([6f6496ad29](https://github.com/Devolutions/IronRDP/commit/6f6496ad29395099563d50417d6dfff623914ee6)) 

- Make run_connection generic over stream type ([#1181](https://github.com/Devolutions/IronRDP/issues/1181)) ([c30d853fa3](https://github.com/Devolutions/IronRDP/commit/c30d853fa34c2da02047b1dcb626f1009de2b61c)) 

  Generalizes `RdpServer::run_connection` to accept arbitrary Tokio `AsyncRead + AsyncWrite` streams instead of a concrete `TcpStream`, enabling non-TCP transports (e.g., Unix sockets, VSOCK, in-process streams) to reuse the same server connection logic.

- Add auto-detect RTT measurement ([#1177](https://github.com/Devolutions/IronRDP/issues/1177)) ([2515470fdb](https://github.com/Devolutions/IronRDP/commit/2515470fdb7187d20ee3fba8244b839efa4cbce4)) 

  Adds server-side RTT measurement using the protocol-standard auto-detect
  mechanism (MS-RDPBCGR 2.2.14).

- IPv6 dual-stack and SO_REUSEADDR for run() ([#1187](https://github.com/Devolutions/IronRDP/issues/1187)) ([f10625cc80](https://github.com/Devolutions/IronRDP/commit/f10625cc806cc0ea9128c711df0dfd3ba8456b4f)) 

- Add ConnectionHandler trait for connection lifecycle hooks ([#1194](https://github.com/Devolutions/IronRDP/issues/1194)) ([5c08c7fe3d](https://github.com/Devolutions/IronRDP/commit/5c08c7fe3ded6f645cbddc53cdc0a02e8c45a037)) 

- Implement clipboard file transfer support ([#1166](https://github.com/Devolutions/IronRDP/issues/1166)) ([c98a8fb774](https://github.com/Devolutions/IronRDP/commit/c98a8fb7741986e9afef00cb5615250c963a7fa9)) 

  Add end-to-end clipboard file transfer (upload and download) across the
  CLIPRDR channel per MS-RDPECLIP.

- Handle SuppressOutput / RefreshRectangle and expose state ([#1319](https://github.com/Devolutions/IronRDP/issues/1319)) ([aa7ff679b9](https://github.com/Devolutions/IronRDP/commit/aa7ff679b914dbbc9bfe137d7f4f26bea30d6323)) 

- Add pointer caching support to ironrdp-server ([1a6b4206d5](https://github.com/Devolutions/IronRDP/commit/1a6b4206d5f0fe3333da721adeaea3f7d2aa65cf)) 

### <!-- 4 -->Bug Fixes

- Make MultifragmentUpdate max_request_size configurable ([#1100](https://github.com/Devolutions/IronRDP/issues/1100)) ([d437b7e0b9](https://github.com/Devolutions/IronRDP/commit/d437b7e0b9a47f5b9246e24c76554df82f47670e)) 

  The hardcoded `max_request_size` of 16,777,215 in the server's
  MultifragmentUpdate capability causes mstsc to reject the connection (it
  likely tries to allocate that buffer upfront). FreeRDP hit the same
  problem and adjusted their value in FreeRDP/FreeRDP#1313.
  
  This adds a configurable `max_request_size` field to `RdpServerOptions`
  with a default of 8 MB (matching what `ironrdp-connector` already uses
  on the client side) and exposes it through the builder via
  `with_max_request_size()`.

- Tile bitmaps that exceed `MultifragmentUpdate` limit ([#1133](https://github.com/Devolutions/IronRDP/issues/1133)) ([db2f40b5b0](https://github.com/Devolutions/IronRDP/commit/db2f40b5b0af66a4c83e0e075e2814467c060b1d)) 

  Split oversized dirty rects into horizontal strips that fit within `max_request_size`
  before handing them to the bitmap encoder.

- Skip bitmap updates that exceed bounds ([#1146](https://github.com/Devolutions/IronRDP/issues/1146)) ([2b97a95e6d](https://github.com/Devolutions/IronRDP/commit/2b97a95e6da8833e8a84e9f42960da91eee87cd6)) 

  After a desktop resize, an RDP server can send a burst of bitmap updates
  for the old resolution before its rendering pipeline has fully
  transitioned to the new one. These updates reference coordinates beyond
  the current image buffer in `DecodedImage`, causing index-out-of-bounds
  panics in the `apply_*` methods. On the server side, the same stale
  bitmaps can reach the encoder with dimensions exceeding the negotiated
  desktop size, panicking in `NoneHandler::handle()`.
  
  This commit adds bounds checks at two levels:
  - `DecodedImage::rect_fits()` guard at the entry of each `apply_*`
  method, returning an empty rectangle when the update doesn't fit
  - Encoder-level guard in `EncoderIter::next()` that drops
  `BitmapUpdate`s exceeding the current desktop size

- Replace all from_bits_truncate with from_bits_retain ([#1144](https://github.com/Devolutions/IronRDP/issues/1144)) ([353e30ddfd](https://github.com/Devolutions/IronRDP/commit/353e30ddfdaafc897db10b8663e364ef7775a7fd)) 

  from_bits_truncate silently discards unknown bits, which breaks the
  encode/decode round-trip property. This matters for fuzzing because a
  PDU that decodes and re-encodes should produce identical bytes.
  from_bits_retain preserves all bits, including those not yet defined in
  our bitflags types, so the round-trip property holds.

- Keep newest queued waves on per-batch overflow ([#1276](https://github.com/Devolutions/IronRDP/issues/1276)) ([6e8479763f](https://github.com/Devolutions/IronRDP/commit/6e8479763f2bcf0938bd4091e35fd5a322a787dd)) 

- Drop raw user_data dump from McsMessage::SendDataRequest debug log ([#1295](https://github.com/Devolutions/IronRDP/issues/1295)) ([424590ac76](https://github.com/Devolutions/IronRDP/commit/424590ac76f3f82de19b3d6d1aa7a0119f616fab)) 

### <!-- 7 -->Build

- Bump rayon from 1.11.0 to 1.12.0 ([#1235](https://github.com/Devolutions/IronRDP/issues/1235)) ([a5dab356e5](https://github.com/Devolutions/IronRDP/commit/a5dab356e5bc29cde2fdcd71b6d11fdf38a96a9f)) 


## [[0.10.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.9.0...ironrdp-server-v0.10.0)] - 2025-12-18

### <!-- 4 -->Bug Fixes

- Send TLS close_notify during graceful RDP disconnect ([#1032](https://github.com/Devolutions/IronRDP/issues/1032)) ([a70e01d9c5](https://github.com/Devolutions/IronRDP/commit/a70e01d9c5675a7dffd65eda7428537c8ad6a857)) 

  Add support for sending a proper TLS close_notify message when the RDP
  client initiates a graceful disconnect PDU.

## [[0.9.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.8.0...ironrdp-server-v0.9.0)] - 2025-09-24

### <!-- 4 -->Bug Fixes

- [**breaking**] RdpServerDisplayUpdates::next_update now returns a Result

## [[0.8.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.7.0...ironrdp-server-v0.8.0)] - 2025-08-29

### <!-- 1 -->Features

- [**breaking**] Add server_codecs_capabilities() ([d3aaa43c23](https://github.com/Devolutions/IronRDP/commit/d3aaa43c23b252077b8720bb8ecfeceaaf7b7a7f)) 

  Teach the server to support customizable codecs set. Use the same
  logic/parsing as the client codecs configuration.
  
  Replace "with_remote_fx" with "codecs".

- Add QOI image codec ([613fd51f26](https://github.com/Devolutions/IronRDP/commit/613fd51f26315d8212662c46f8e625c541e4bb59)) 

  The Quite OK Image format ([1]) losslessly compresses images to a similar size
  of PNG, while offering 20x-50x faster encoding and 3x-4x faster decoding.

- Add QOIZ image codec ([87df67fdc7](https://github.com/Devolutions/IronRDP/commit/87df67fdc76ff4f39d4b83521e34bf3b5e2e73bb)) 

  Add a new QOIZ codec for SetSurface command. The PDU data contains the same
  data as the QOI codec, with zstd compression.

## [[0.7.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.6.1...ironrdp-server-v0.7.0)] - 2025-07-08

### Build

- Update sspi dependency (#839) ([33530212c4](https://github.com/Devolutions/IronRDP/commit/33530212c42bf28c875ac078ed2408657831b417)) 

## [[0.6.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.5.0...ironrdp-server-v0.6.0)] - 2025-05-27

### <!-- 1 -->Features

- Add stride debug info ([7f57817805](https://github.com/Devolutions/IronRDP/commit/7f578178056282e590179a10cd1eedb8f4d9ad63)) 

- Add Framebuffer helper struct ([1e87961d16](https://github.com/Devolutions/IronRDP/commit/1e87961d1611ed31f58b407f208295c97c0d2944)) 

  This will hold the updated bitmap data for the whole framebuffer.

- Add BitmapUpdate::sub() ([a76e84d459](https://github.com/Devolutions/IronRDP/commit/a76e84d45927d61e21c27abcfa31c4f0c7a17bbf)) 

- Implement some Encoder Debug ([137d91ae7a](https://github.com/Devolutions/IronRDP/commit/137d91ae7a096170ada289d420785c8f5de0663b)) 

- Keep last full-frame/desktop update ([aeb1193674](https://github.com/Devolutions/IronRDP/commit/aeb1193674641846ae1873def8c84a62a59213d5)) 

  It should reflect client drawing state.
  
  In following changes, we will fix it to draw bitmap updates on it, to
  keep it up to date.

- Find and send the damaged tiles ([fb3769c4a7](https://github.com/Devolutions/IronRDP/commit/fb3769c4a7fce56e340df8c4b19f7d90cda93e50)) 

  Keep a framebuffer and tile-diff against it, to save from
  encoding/sending the same bitmap data regions.

### <!-- 4 -->Bug Fixes

- Use desktop size for RFX channel size (#756) ([806f1d7694](https://github.com/Devolutions/IronRDP/commit/806f1d7694313b1a59842af300a437ae2f6c2463)) 

- [**breaking**] Remove time_warn! from the public API (#773) ([cc78b1e3dc](https://github.com/Devolutions/IronRDP/commit/cc78b1e3dc1c554dd3fcf6494763caa00ba28ad7)) 

  This is intended to be an internal macro.

### Refactor

- [**breaking**] Drop support for pixelOrder ([db6f4cdb7f](https://github.com/Devolutions/IronRDP/commit/db6f4cdb7f379713979b930e8e1fa1a813ebecc4)) 

  Dealing with multiple formats is sufficiently annoying, there isn't much
  need for awkward image layout. This was done for efficiency reason for
  bitmap encoding, but bitmap is really inefficient anyway and very few
  servers will actually provide bottom to top images (except with GL/GPU
  textures, but this is not in scope yet).

- [**breaking**] Use bytes, allowing shareable bitmap data ([3c43fdda76](https://github.com/Devolutions/IronRDP/commit/3c43fdda76f4ef6413db4010471364d6b1be2798)) 

- [**breaking**] Rename left/top -> x/y ([229070a435](https://github.com/Devolutions/IronRDP/commit/229070a43554927a01541052a819fe3fcd32a913)) 


## [[0.5.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.4.2...ironrdp-server-v0.5.0)] - 2025-03-12

### <!-- 7 -->Build

- Bump ironrdp-pdu


## [[0.4.2](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.4.1...ironrdp-server-v0.4.2)] - 2025-03-12

### <!-- 7 -->Build

- Update dependencies (#695) ([c21fa44fd6](https://github.com/Devolutions/IronRDP/commit/c21fa44fd6f3c6a6b74788ff68e83133c1314caa)) 


## [[0.4.1](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.4.0...ironrdp-server-v0.4.1)] - 2025-01-28

### <!-- 1 -->Features

- Advertize Bitmap::desktopResizeFlag ([a0fccf8d1a](https://github.com/Devolutions/IronRDP/commit/a0fccf8d1a3eeab6c73ed7d9cdbb4342cca173c4)) 

  This makes freerdp keep the flag up and handle desktop
  resize/deactivation-reactivation. It should be okay to advertize,
  if the server doesn't resize anyway, I guess.

- Add volume support (#641) ([a6c36511f6](https://github.com/Devolutions/IronRDP/commit/a6c36511f6584f67b8c6e795c34d5007ec2b24a4)) 

  Add server messages and API to support setting client volume.

### <!-- 4 -->Bug Fixes

- Drop unexpected PDUs during deactivation-reactivation ([63963182b5](https://github.com/Devolutions/IronRDP/commit/63963182b5af6ad45dc638e93de4b8a0b565c7d3)) 

  The current behaviour of handling unmatched PDUs in fn read_by_hint()
  isn't good enough. An unexpected PDUs may be received and fail to be
  decoded during Acceptor::step().
  
  Change the code to simply drop unexpected PDUs (as opposed to attempting
  to replay the unmatched leftover, which isn't clearly needed)

- Reattach existing channels ([c4587b537c](https://github.com/Devolutions/IronRDP/commit/c4587b537c7c0a148e11bc365bc3df88e2c92312)) 

  I couldn't find any explicit behaviour described in the specification,
  but apparently, we must just keep the channel state as they were during
  reactivation. This fixes various state issues during client resize.

- Do not restart static channels on reactivation ([82c7c2f5b0](https://github.com/Devolutions/IronRDP/commit/82c7c2f5b08c44b1a4f6b04c13ad24d9e2ffa371)) 

- Check client size ([0f9877ad39](https://github.com/Devolutions/IronRDP/commit/0f9877ad3901b37f58406095e05f345fbc8a5eaa)) 

  It's problematic when the client didn't resize, as we send bitmap
  updates that don't fit. The client will likely drop the connection.
  Let's have a warning for this case in the server.

### <!-- 6 -->Documentation

- Use CDN URLs instead of the blob storage URLs for Devolutions logo (#631) ([dd249909a8](https://github.com/Devolutions/IronRDP/commit/dd249909a894004d4f728d30b3a4aa77a0f8193b)) 


## [[0.4.0](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.3.1...ironrdp-server-v0.4.0)] - 2024-12-17

### <!-- 1 -->Features

- [**breaking**] Make TlsIdentityCtx accept PEM files ([#623](https://github.com/Devolutions/IronRDP/pull/623)) ([9198284263](https://github.com/Devolutions/IronRDP/commit/9198284263e11706fed76310f796200b75111126)) 

  This is in general more convenient than DER files.

  This patch also includes a breaking change in the public API. 
  The `cert` field in the `TlsIdentityCtx` struct is replaced by a `certs` field containing multiple `CertificateDer` items.

## [[0.3.1](https://github.com/Devolutions/IronRDP/compare/ironrdp-server-v0.3.0...ironrdp-server-v0.3.1)] - 2024-12-14

### Other

- Symlinks to license files in packages ([#604](https://github.com/Devolutions/IronRDP/pull/604)) ([6c2de344c2](https://github.com/Devolutions/IronRDP/commit/6c2de344c2dd93ce9621834e0497ed7c3bfaf91a)) 
