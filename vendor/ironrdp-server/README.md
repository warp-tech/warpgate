# IronRDP Server

Extendable skeleton for implementing custom RDP servers.

For now, it requires the [Tokio runtime](https://tokio.rs/).

---

The server currently supports:

**Security**
 - Enhanced RDP Security with TLS External Security Protocols (TLS 1.2 and TLS 1.3)
 - Selectable `tokio-rustls` crypto provider: `rustls-aws-lc-rs` is enabled by default; disable default features and enable `rustls-ring` to avoid linking `aws-lc-sys`, or disable both and install a process-level `rustls::crypto::CryptoProvider` default before calling `TlsIdentityCtx::make_acceptor`

**Input**
 - FastPath input events
 - x224 input events and disconnect

**Codecs**
 - bitmap display updates with RDP 6.0 compression

---

Custom logic for your RDP server can be added by implementing these traits:
 - `RdpServerInputHandler` - callbacks used when the server receives input events from a client
 - `RdpServerDisplay`      - notifies the server of display updates

## Client session configuration

`ConnectionHandler::on_client_info` observes the client's Client Info flags before capability exchange.
`ConnectionHandler::on_client_session_config` receives those flags with the keyboard settings, performance flags, IME file name, and initial desktop size offered for capability exchange.
The desktop size is the display handler's initial size by default.
With `RdpServerBuilder::with_honor_client_desktop_size` enabled, it reflects a valid client request from GCC Client Core Data, clamped to the configured maximum.
These callbacks do not authenticate the client, and returning an error stops connection setup.
Callback errors close the transport without sending an access-denied PDU.
`ConnectionHandler::on_connection_info` later reports the keyboard subtype, function-key count, performance flags, and other metadata after the connection is established.

## Runtime control

Clone `RdpServer::handle()` before running the server to control it from another task.
Use it for quit and shutdown requests, credential updates, and asynchronous listener-address queries.
See [`RdpServerHandle`] for request timing, lifecycle behavior, and error semantics.

[`RdpServerHandle`]: https://docs.rs/ironrdp-server/latest/ironrdp_server/struct.RdpServerHandle.html

This crate is part of the [IronRDP] project.

## RemoteApp window orders

Opt in with `RdpServerBuilder::with_remote_app(Some(capabilities))` and attach a `rail` static-channel processor with `with_static_channel_factory`.
The server offers Remote Programs and Window List capabilities only to clients requesting RAIL.
`ConnectionHandler::on_remote_app_capabilities` reports the effective client capabilities after each activation, including reactivation.
Desktop sessions are unchanged when RemoteApp is disabled.

Create a `WindowingOrders` batch, send it through `ServerEvent::WindowingOrders`, and await the returned completion receiver.
`Written` means the transport accepted every fragment, not that the client processed the orders.
`NotStarted` means the batch was discarded before writing and can be retried on the same connection.
An error after writing starts must not be retried because some orders may already have reached the client.
Dropping the completion receiver cancels a batch only if writing has not started.

Window orders and display updates share graphics serialization, so fragmented updates stay contiguous and resize waits for an in-progress batch.
Batches exceeding the negotiated reassembly limit are rejected before writing; without the client's Multifragment Update capability, only single-fragment batches are accepted.
Split larger batches at order boundaries before submitting them.
Fields requiring extended Window List support are rejected when the client negotiated only basic support.
The embedder remains responsible for RAIL channel messages and for respecting the reported icon-cache limits.

## Runtime dynamic channels

Send `ServerEvent::CreateDynamicChannel` through `RdpServer::event_sender()` to create a channel after the client joins DRDYNVC and answers its capability negotiation.
The factory receives the reserved channel ID and returns a `DvcServerProcessor`.
Peer acceptance invokes the processor's `start` callback.
If DRDYNVC is unavailable or not ready, the request is discarded without calling the factory.

Retain the reserved ID and send `ServerEvent::CloseDynamicChannel { channel_id, is_current }` to release the processor and notify the peer when appropriate.
Close also cancels creation awaiting peer acceptance; a late response cannot start the canceled processor.
Unknown and already-closed IDs have no effect.
Keep a cancellation guard that sends Close if the caller stops waiting for acceptance, and stop background work when the processor is dropped.
The nonblocking `is_current` predicate must identify the originating connection or processor lifetime, remain valid during pending creation, and become false before a replacement connection can use the same ID.
It runs during event dispatch before the channel is removed; false discards the event without callbacks or wire output.

Submit only for the active connection: `run` and `serve` discard channel events while idle and at connection boundaries, but draining cannot reject old producers submitting afterward.
The queue is unbounded and has no dispatch deadline, so bound outstanding requests in the producer and keep factories nonblocking.

## Echo RTT probes (feature `echo`)

Enable the `echo` feature to use the ECHO dynamic virtual channel (`MS-RDPEECO`) and measure round-trip time.

```rust
use ironrdp_server::{RdpServer, ServerError, ServerErrorExt as _, ServerResult};

# async fn demo(mut server: RdpServer) -> ServerResult<()> {
// Grab and clone the shared handle before moving the server into a task.
let echo = server.echo_handle().clone();

let local = tokio::task::LocalSet::new();
local
	.run_until(async move {
		let server_task = tokio::task::spawn_local(async move { server.run().await });

		// The server drops a request while the client does not have the channel open.
		if echo.is_channel_open() {
			echo.send_request(b"ping".to_vec())?;

			for measurement in echo.take_measurements() {
				println!(
					"echo payload size={} rtt={:?}",
					measurement.payload.len(),
					measurement.round_trip_time
				);
			}
		}

		server_task
			.await
			.map_err(|e| ServerError::custom("server task", e))??;
		Ok::<(), ServerError>(())
	})
	.await?;
# Ok(()) }
```

`send_request` queues a probe via the server event loop. If no client has opened the ECHO channel yet, the request is dropped.

## Dynamic-channel factories

Register a `DynamicChannelFactory` with `RdpServerBuilder::with_dynamic_channel_factory` to add dynamic-channel processors.
Each factory runs for every connection, in registration order, after the built-in channels are registered and before DRDYNVC negotiation.
The processors created by a factory belong to that connection and are dropped when it ends.

## Clipboard dispatch completion

Send `ServerEvent::ClipboardWithCompletion(message, sender)` through `RdpServer::event_sender()` and await its oneshot receiver before submitting another clipboard event.
Completion means event handling finished, including any transport write; it does not mean the peer accepted clipboard data.
A refused request, a backend-reported clipboard error, or a missing clipboard channel can complete without writing data and does not disconnect the session.
A closed receiver means dispatch failed or the event was discarded, not that no bytes were sent.
Dropping the receiver does not cancel the event.

The event queue is unbounded, so bound each payload and await completion to limit queued clipboard data.
Submit only for an active session; idle and stale-session events are discarded.
There is no dispatch deadline, and a stalled transport write delays completion.
Use `ServerEvent::Clipboard` when no completion notification is needed.

## Dynamic-channel writes

Send a validated `ironrdp_dvc::DvcMessageBatch` through `ServerEvent::DynamicChannelWithCompletion` for an already-open dynamic channel.
Build complete messages with `ironrdp_dvc::encode_dvc_messages` before `DvcMessageBatch::try_new` so DVC fragmentation and message boundaries follow the protocol.
Batch validation checks data-PDU type and channel ID, not fragment sizes or sequencing; manually constructed PDUs remain the producer's responsibility.
Dispatch revalidates every batch and rejects control PDUs, including Create and Close responses.
The server writes the batch over the joined DRDYNVC static channel; unavailable channels and channels migrated to a sideband transport are rejected.
Acquire a permit from a shared bounded semaphore before allocating each batch, and cap batch sizes because the server does not impose a byte budget.
The event retains its permit until written or discarded.
Provide an `is_current` predicate tied to the producer's connection or processor generation so a late event cannot target a reused channel ID.
The server relies on this predicate for connection identity; a predicate that always returns true does not protect against stale writes.
The predicate runs during event dispatch and again when the batch reaches the front of the outbound queue, so it must not block or wait on work that needs the connection loop.
Dispatch checks cancellation and producer validity before channel lookup, and the writer checks them again immediately before transmission.
Once transmission starts, producer cancellation does not interrupt the write.
Await the completion receiver before submitting another batch.
Completion confirms the entire transport write, not peer processing.
A closed receiver means failure or discard, not permission to retry: some bytes may already have been sent.
Submit only for an active session; idle and stale-session events are discarded.
There is no dispatch deadline; dispatch queues the batch on the connection's outbound queue, which is written in order, so a slow write delays session output queued after it until it finishes or fails.

## Static-channel writes

Register a per-connection processor through `StaticChannelFactory`, then send `ServerEvent::StaticChannelJoined` through `RdpServer::event_sender()` to check whether the active client joined its channel.
Send a complete, unframed channel PDU with `ServerEvent::StaticChannelWithCompletion`; the server adds headers and sends its chunks in order.
Fragmented writes set `SHOW_PROTOCOL` on every chunk, as required by MS-RDPBCGR section 3.1.5.2.1, "Sending of Virtual Channel PDU"; unfragmented writes do not set it.
This API does not expose a flag override and does not apply the shared SVC encoder's Windows RDPDR compatibility exception, so do not use it for an endpoint that requires `SHOW_PROTOCOL` to be omitted.
The completion receiver resolves only after the entire transport write succeeds, not when the peer processes the PDU.
A closed receiver means failure or discard, but does not prove that no bytes were sent, so it is not permission to retry.

The event queue is unbounded.
Submit only for an active session: `run` and `serve` discard channel events while waiting for a connection.
There is no dispatch deadline; if the event loop is not being driven, queued payloads and permits remain held until the events are drained, discarded, or the server is dropped.
Acquire the event's owned permit from a shared, bounded Tokio semaphore before allocating the payload, cap each payload's size, and await completion before submitting another PDU.
The event retains its permit until written or discarded, even when the producer drops its completion receiver.
These limits belong to the producer; the server does not impose a byte budget.
Dispatch queues the entire PDU on the connection's outbound queue, which is written in order, so a large payload or slow transport delays session output queued after it until its write finishes or fails.

Dropping the completion receiver or making `is_current` return `false` cancels a write that has not started.
Shared generation state in `is_current` lets a different owner invalidate data without owning the completion receiver.
Keep `is_current` nonblocking; it runs during dispatch and before transmission, so waiting on work that needs the connection loop can deadlock the session.
Cancellation does not remove a queued event or immediately release its permit.
Once transmission starts, producer cancellation does not interrupt it or release its permit early.
Unjoined channels and events left over from a previous connection are discarded.

[IronRDP]: https://github.com/Devolutions/IronRDP
