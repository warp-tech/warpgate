"""Cross-node proxying of the live-recording WebSocket.

The HTTP proxy path is covered by `test_cluster_recordings.py`; this is the
WebSocket one, which forwards through its own code path
(`proxy_or_serve_websocket` in `warpgate-admin/src/api/cluster_proxy.rs`).
The peer authenticates the hop by the sending node's pinned TLS client
certificate and runs it as the user in the forwarded identity headers, so
the upgrade must carry those headers just like an HTTP hop.
"""

import aiohttp
import pytest

from .conftest import ProcessManager
from .test_cluster_recordings import in_progress_recording
from .util import wait_port


class Test:
    @pytest.mark.asyncio
    async def test_live_stream_is_proxied_to_the_owning_node(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
    ):
        node_a = processes.start_wg()
        wait_port(node_a.http_port, recv=False)
        node_b = processes.start_wg(share_with=node_a)
        wait_port(node_b.http_port, recv=False)
        url_b = f"https://localhost:{node_b.http_port}"

        recording_id, _ = in_progress_recording(
            processes, node_a, wg_c_ed25519_pubkey, timeout
        )

        # Node B holds no file for this recording and no live subscription for
        # it, so an upgrade that completes and yields the owner's stream preamble
        # proves the socket was proxied through to node A. (What the live tail
        # then replays is the stream endpoint's own concern, not the proxy's.)
        stream_url = (
            f"{url_b}/@warpgate/admin/api/recordings/{recording_id}/stream"
        ).replace("https:", "wss:")
        async with aiohttp.ClientSession() as session:
            ws = await session.ws_connect(
                stream_url,
                headers={"X-Warpgate-Token": "token-value"},
                ssl=False,
            )
            try:
                message = await ws.receive(timeout=timeout)
                assert message.type is aiohttp.WSMsgType.TEXT, (
                    f"expected a stream frame from the owner, got {message.type}"
                )
                assert '"type":"start"' in message.data, message.data
                # `live` is the owner's answer: only node A has a subscription
                # for an in-progress recording, so this could not come from B.
                assert '"live":true' in message.data, message.data
            finally:
                await ws.close()
