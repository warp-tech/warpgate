import json
import subprocess

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_proto import echo_through, setup_user_and_target
from .util import poll, wait_port

CLASSICAL_KEX = "curve25519-sha256"
POST_QUANTUM_KEX = "sntrup761x25519-sha512@openssh.com"

# A node follows the policy with a delay of up to five seconds
POLICY_DEADLINE = 10


def classical_https(url, *curl_args):
    """Requests `url` offering only a classical key exchange. Returns the HTTP
    status and body, or `None` if the TLS handshake failed"""
    result = subprocess.run(
        [
            "curl", "-sk", "--curves", "X25519",
            "-w", "\n%{http_code}",
            *curl_args, url,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        return None
    body, _, status = result.stdout.rpartition("\n")
    return int(status), body


def test_policy_applies_per_protocol_and_direction(
    processes: ProcessManager,
    timeout,
    wg_c_ed25519_pubkey,
):
    wg = processes.start_wg()
    wait_port(wg.http_port, recv=False)
    wait_port(wg.ssh_port)
    url = f"https://localhost:{wg.http_port}"

    targets = {
        kex: setup_user_and_target(
            processes, wg, wg_c_ed25519_pubkey,
            extra_config=f"KexAlgorithms {kex}",
        )
        for kex in (CLASSICAL_KEX, POST_QUANTUM_KEX)
    }

    def connects(target_kex, client_kex):
        user, target = targets[target_kex]
        return echo_through(
            processes, wg, user, target, timeout,
            f"-oKexAlgorithms={client_kex}",
        )

    assert connects(CLASSICAL_KEX, CLASSICAL_KEX)
    kubernetes_url = f"https://localhost:{wg.kubernetes_port}/"
    assert classical_https(kubernetes_url) is not None

    with admin_client(url) as api:
        api.update_parameters(sdk.ParameterUpdate(
            post_quantum_only_clients=[sdk.Protocol.SSH],
        ))
    assert poll(lambda: not connects(POST_QUANTUM_KEX, CLASSICAL_KEX), POLICY_DEADLINE)
    assert connects(CLASSICAL_KEX, POST_QUANTUM_KEX)

    with admin_client(url) as api:
        api.update_parameters(sdk.ParameterUpdate(
            post_quantum_only_clients=[sdk.Protocol.KUBERNETES],
            post_quantum_only_targets=[sdk.PostQuantumTargetProtocol.SSH],
            post_quantum_only_services=[sdk.PostQuantumService.GITOPS],
        ))
        parameters = api.get_parameters()
        assert parameters.post_quantum_only_clients == [sdk.Protocol.KUBERNETES]
        assert parameters.post_quantum_only_targets == [
            sdk.PostQuantumTargetProtocol.SSH
        ]
        assert parameters.post_quantum_only_services == [
            sdk.PostQuantumService.GITOPS
        ]
    # One policy read lifts the client requirement and adds the target
    # requirement. Until then the old client requirement refuses everything
    assert poll(lambda: connects(POST_QUANTUM_KEX, CLASSICAL_KEX), POLICY_DEADLINE)
    assert not connects(CLASSICAL_KEX, CLASSICAL_KEX)
    assert classical_https(kubernetes_url) is None


def test_http_clients_cannot_lock_themselves_out(shared_wg: WarpgateProcess):
    url = f"https://localhost:{shared_wg.http_port}"
    token = "X-Warpgate-Token: token-value"

    # The lockout check below also refuses when the key exchange is unknown
    status, body = classical_https(
        f"{url}/@warpgate/admin/api/network/connection-security", "-H", token
    )
    assert status == 200, body
    assert json.loads(body)["post_quantum"] is False

    status, body = classical_https(
        f"{url}/@warpgate/admin/api/parameters",
        "-X", "PUT",
        "-H", token,
        "-H", "Content-Type: application/json",
        "-d", '{"post_quantum_only_clients": ["Http"]}',
    )
    assert status == 400, body

    with admin_client(url) as api:
        assert sdk.Protocol.HTTP not in api.get_parameters().post_quantum_only_clients
