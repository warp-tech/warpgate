import hashlib
import hmac
import json
import queue
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from uuid import UUID, uuid4

import requests

from .api_client import admin_client, sdk
from .util import wait_port


def test_signed_audit_webhook_and_event_filter(processes):
    received = queue.Queue()

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            self.connection.settimeout(5)
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            received.put((body, self.headers.get("X-Warpgate-Signature"), self.path))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    receiver = HTTPServer(("127.0.0.1", 0), Receiver)
    thread = threading.Thread(target=receiver.serve_forever, daemon=True)
    thread.start()
    try:
        wg = processes.start_wg()
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        url = f"https://127.0.0.1:{wg.http_port}"
        secret = f"audit-secret-{uuid4()}"
        password = f"password-{uuid4()}"
        with admin_client(url) as api:
            user = api.create_user(
                sdk.CreateUserRequest(username=f"audit-user-{uuid4()}"),
                _request_timeout=10,
            )
            api.create_password_credential(
                user.id,
                sdk.NewPasswordCredential(password=password),
                _request_timeout=10,
            )
            destination_url = f"http://127.0.0.1:{receiver.server_port}/audit"
            webhook = api.create_audit_webhook(
                sdk.CreateAuditWebhookRequest(
                    url=destination_url,
                    secret=secret,
                    events=["UserAuthenticated1"],
                ),
                _request_timeout=10,
            )
            try:
                def check_destination(expected_url):
                    for path in ("audit-webhooks", f"audit-webhooks/{webhook.id}"):
                        response = requests.get(
                            f"{url}/@warpgate/admin/api/{path}",
                            headers={"X-Warpgate-Token": "token-value"},
                            verify=False,
                            timeout=10,
                        )
                        response.raise_for_status()
                        assert secret not in response.text
                        data = response.json()
                        if isinstance(data, list):
                            data = next(
                                item for item in data
                                if item["id"] == str(webhook.id)
                            )
                        assert data["url"] == expected_url
                        assert data["has_secret"] is True
                        assert "secret" not in data

                assert webhook.url == destination_url
                check_destination(destination_url)

                def login(candidate):
                    # Every attempt must authenticate afresh, without prior cookies.
                    with requests.Session() as session:
                        return session.post(
                            f"{url}/@warpgate/api/auth/login",
                            json={"username": user.username, "password": candidate},
                            verify=False,
                            timeout=10,
                        )

                def authenticated_event(expected_path):
                    raw_body, signature, path = received.get(timeout=15)
                    assert path == expected_path
                    expected = "sha256=" + hmac.new(
                        secret.encode(), raw_body, hashlib.sha256
                    ).hexdigest()
                    assert signature is not None
                    assert hmac.compare_digest(signature, expected)
                    event = json.loads(raw_body)
                    assert event["target"] == "audit"
                    assert event["_type"] == "UserAuthenticated1"
                    assert event["username"] == user.username
                    assert event["user_id"] == str(user.id)
                    assert event["client_ip"] == "127.0.0.1"
                    assert str(UUID(event["event_id"])) == event["event_id"]
                    timestamp = datetime.fromisoformat(
                        event["timestamp"].replace("Z", "+00:00")
                    )
                    assert timestamp.tzinfo is not None
                    assert started <= timestamp <= datetime.now(timezone.utc)
                    return event

                started = datetime.now(timezone.utc)
                assert login(password).status_code // 100 == 2
                first = authenticated_event("/audit")

                response = login("incorrect-password")
                assert response.status_code // 100 == 4
                # Observe a full interval: an instantaneous empty queue cannot
                # establish that the asynchronous worker filtered a failed login.
                deadline = time.monotonic() + 3
                while (remaining := deadline - time.monotonic()) > 0:
                    try:
                        raw_body, _, _ = received.get(timeout=remaining)
                    except queue.Empty:
                        break
                    event = json.loads(raw_body)
                    assert event["_type"] != "UserAuthenticationFailed1", event
                    assert event["_type"] == "UserAuthenticated1", event
                    assert event["event_id"] == first["event_id"], event

                destination_url += "-updated"
                updated = api.update_audit_webhook(
                    webhook.id,
                    sdk.UpdateAuditWebhookRequest(url=destination_url),
                    _request_timeout=10,
                )
                assert updated.url == destination_url
                check_destination(destination_url)

                # A second delivery proves the worker is still alive after the
                # excluded event and has progressed beyond it in its FIFO queue.
                assert login(password).status_code // 100 == 2
                # It also verifies that changing the URL kept the signing key.
                second = authenticated_event("/audit-updated")
                assert second["event_id"] != first["event_id"]
            finally:
                api.delete_audit_webhook(webhook.id, _request_timeout=10)
    finally:
        receiver.shutdown()
        receiver.server_close()
        thread.join(timeout=10)
        assert not thread.is_alive()
