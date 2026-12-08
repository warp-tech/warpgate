"""Exercise target-scoped admin access with real SSH sessions and recordings."""

import base64
import json
import time

import requests

from .api_client import admin_client, sdk
from .approval_util import create_approver, grant_admin_role
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_proto import common_args, setup_user_and_target


def _recorded_session(url, user, target):
    # The shared stand has other tests' recordings. Match both the parent user
    # session and its target-session ID, which is the recording's session_id.
    deadline = time.monotonic() + 30
    with admin_client(url) as api:
        while time.monotonic() < deadline:
            for session in api.get_sessions(username=user.username).items:
                target_ids = {
                    child.id
                    for child in session.target_sessions
                    if child.target_id == target.id
                }
                for recording in api.get_session_recordings(session.id):
                    if (
                        recording.session_id in target_ids
                        and recording.kind == sdk.RecordingKind.TERMINAL
                        and recording.ended is not None
                    ):
                        return session, recording
            time.sleep(0.25)
    raise AssertionError(f"no completed terminal recording for target {target.id}")


class Test:
    def test_selected_target_then_global_role(
        self,
        processes: ProcessManager,
        timeout,
        shared_wg: WarpgateProcess,
        wg_c_ed25519_pubkey,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        cases = []
        for _ in range(2):
            user, target = setup_user_and_target(
                processes, shared_wg, wg_c_ed25519_pubkey
            )
            marker = f"scope-{target.id}"
            client = processes.start_ssh_client(
                f"{user.username}:{target.name}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                "-tt",
                *common_args,
                f"echo {marker}",
                password="123",
            )
            output = client.communicate(timeout=timeout)[0]
            assert client.returncode == 0, output
            assert marker.encode() in output
            session, recording = _recorded_session(url, user, target)
            cases.append((user, target, session, recording, marker))

        user_a, target_a, session_a, recording_a, marker_a = cases[0]
        user_b, target_b, session_b, recording_b, marker_b = cases[1]
        permissions = dict(targets_edit=True, sessions_view=True, recordings_view=True)
        admin = create_approver(url, **permissions)
        with admin_client(url) as api:
            (role,) = api.get_user_admin_roles(admin.id)
            scope = api.update_admin_role_targets(
                role.id,
                sdk.AdminRoleTargets(limited_to_targets=True, target_ids=[target_a.id]),
            )
            assert scope.limited_to_targets
            assert scope.target_ids == [target_a.id]

        with requests.Session() as browser:
            browser.verify = False
            browser.headers.update({"Origin": url, "Sec-Fetch-Site": "same-origin"})
            login = browser.post(
                f"{url}/@warpgate/api/auth/login",
                json={"username": admin.username, "password": "123"},
                timeout=10,
            )
            assert login.status_code // 100 == 2, login.text
            assert browser.cookies, "admin must authenticate with a session cookie"

            def request(method, path, status=200, **kwargs):
                response = browser.request(
                    method,
                    f"{url}/@warpgate/admin/api{path}",
                    timeout=10,
                    allow_redirects=False,
                    **kwargs,
                )
                assert "X-Warpgate-Token" not in response.request.headers
                assert response.status_code == status, (path, response.text)
                return response

            def read_recording(recording, marker):
                request("GET", f"/recordings/{recording.id}")
                request("GET", f"/recordings/{recording.id}/index")
                data = request("GET", f"/recordings/{recording.id}/data")
                output = b"".join(
                    base64.b64decode(item["data"])
                    for item in map(json.loads, filter(None, data.text.splitlines()))
                    if "data" in item
                )
                assert marker.encode() in output

            def edit(target, description, status=200):
                body = sdk.TargetDataRequest(
                    name=target.name,
                    description=description,
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=target.options,
                ).to_dict()
                return request("PUT", f"/targets/{target.id}", status, json=body)

            targets = request("GET", "/targets").json()
            assert str(target_a.id) in {target["id"] for target in targets}
            assert str(target_b.id) not in {target["id"] for target in targets}
            request("GET", f"/targets/{target_a.id}")
            visible = request(
                "GET", "/sessions", params={"username": user_a.username}
            ).json()
            assert {item["id"] for item in visible["items"]} == {str(session_a.id)}
            hidden = request(
                "GET", "/sessions", params={"username": user_b.username}
            ).json()
            assert hidden["items"] == []
            assert hidden["total"] == 0
            detail = request("GET", f"/sessions/{session_a.id}").json()
            for snapshot in [*visible["items"], detail]:
                assert {child["target_id"] for child in snapshot["target_sessions"]} == {
                    str(target_a.id)
                }
                assert all(
                    approval["target_id"] != str(target_b.id)
                    for approval in snapshot["admin_approvals"]
                )
                assert str(target_b.id) not in json.dumps(snapshot)
                assert target_b.name not in json.dumps(snapshot)
            recordings = request("GET", f"/sessions/{session_a.id}/recordings").json()
            assert {recording["id"] for recording in recordings} == {str(recording_a.id)}
            read_recording(recording_a, marker_a)
            assert edit(target_a, "edited by selected admin").json()["description"] == (
                "edited by selected admin"
            )
            edit(target_b, "forbidden edit", status=403)
            request("GET", f"/targets/{target_b.id}", status=403)
            for path in (
                f"/sessions/{session_b.id}",
                f"/sessions/{session_b.id}/recordings",
                f"/recordings/{recording_b.id}",
                f"/recordings/{recording_b.id}/data",
                f"/recordings/{recording_b.id}/index",
            ):
                request("GET", path, status=403)

            # A global role with the same permissions must widen this user's
            # access on the existing cookie, without logging in with a token.
            grant_admin_role(url, admin.id, **permissions)
            targets = request("GET", "/targets").json()
            assert str(target_b.id) in {target["id"] for target in targets}
            request("GET", f"/targets/{target_b.id}")
            sessions = request(
                "GET", "/sessions", params={"username": user_b.username}
            ).json()
            assert str(session_b.id) in {item["id"] for item in sessions["items"]}
            request("GET", f"/sessions/{session_b.id}")
            recordings = request("GET", f"/sessions/{session_b.id}/recordings").json()
            assert str(recording_b.id) in {recording["id"] for recording in recordings}
            assert edit(target_b, "edited by global admin").json()["description"] == (
                "edited by global admin"
            )
            read_recording(recording_b, marker_b)
