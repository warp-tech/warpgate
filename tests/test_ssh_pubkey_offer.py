import subprocess

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_proto import setup_user_and_target


def _offer_is_accepted(processes: ProcessManager, wg, user, target, timeout) -> bool:
    client = processes.start_ssh_client(
        "-v",
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        "-o",
        "IdentityFile=ssh-keys/id_ed25519",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "BatchMode=yes",
        "true",
        stderr=subprocess.PIPE,
    )
    _, stderr = client.communicate(timeout=timeout)
    return b"Server accepts key" in stderr


def test_offer_reveals_nothing_outside_the_allowed_ip_ranges(
    processes: ProcessManager,
    timeout,
    wg_c_ed25519_pubkey,
    shared_wg: WarpgateProcess,
):
    user, target = setup_user_and_target(processes, shared_wg, wg_c_ed25519_pubkey)
    assert _offer_is_accepted(processes, shared_wg, user, target, timeout)

    with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
        api.update_user(
            user.id,
            sdk.UserDataRequest(
                username=user.username, allowed_ip_ranges=["9.9.9.9/32"]
            ),
        )
    assert not _offer_is_accepted(processes, shared_wg, user, target, timeout)
