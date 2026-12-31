"""The MySQL and VNC listeners greet a client without waiting for it to speak."""

import re
import socket

import pytest

from .api_client import admin_client
from .conftest import ProcessManager, WarpgateProcess
from .util import poll, wait_port

# Seconds that the listener waits for a client that speaks first. A greeting
# that arrives in half of that did not wait for the client.
KNOCK_TIMEOUT = 1


@pytest.fixture(scope="module")
def wg(processes: ProcessManager):
    wg = processes.start_wg()
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.mysql_port, for_process=wg.process, recv=False)
    wait_port(wg.vnc_port, for_process=wg.process, recv=False)
    yield wg


@pytest.fixture(params=["mysql", "vnc"])
def port(request, wg: WarpgateProcess):
    return getattr(wg, f"{request.param}_port")


def test_the_greeting_does_not_wait_for_the_client(port):
    def greeted_in_time():
        try:
            with socket.create_connection(
                ("localhost", port), timeout=KNOCK_TIMEOUT / 2
            ) as client:
                return bool(client.recv(1))
        except TimeoutError:
            return False

    # One greeting in time is enough. A busy machine can be late with some of
    # them, but waiting for the client makes every one of them late.
    assert any(greeted_in_time() for _ in range(5))


def test_a_probe_that_reads_the_greeting_is_not_a_session(
    wg: WarpgateProcess, port, timeout
):
    offset = wg.log_path.stat().st_size
    with socket.create_connection(("localhost", port), timeout=timeout) as probe:
        assert probe.recv(4096)
        source_port = probe.getsockname()[1]

    def log():
        return wg.log_path.read_text()[offset:]

    # The source port tells this probe's line from another connection's.
    knock = re.compile(
        "Client closed connection without sending anything "
        rf"remote_address=\S+:{source_port}$",
        re.MULTILINE,
    )
    assert poll(lambda: knock.search(log())), "the probe was not taken for a knock"
    assert "Session failed" not in log()
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        assert poll(lambda: not api.get_sessions().items), "the probe left a session"
