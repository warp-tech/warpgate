#!/usr/bin/env python3
"""Provision an isolated OpenFGA PDP and run the live HTTP AuthZEN test."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


OPENFGA_IMAGE = "openfga/openfga:v1.23.0"
DISPOSABLE_LABEL = "com.warpgate.authzen-http.disposable=true"
TEST_NODE = (
    "test_http_authzen.py::"
    "test_live_openfga_search_and_evaluation_gate_actual_http_route"
)
HTTP_TIMEOUT = 5
STARTUP_TIMEOUT = 30
AUTHORIZATION_MODEL = {
    "schema_version": "1.1",
    "type_definitions": [
        {"type": "user"},
        {
            "type": "target",
            "relations": {"connect": {"this": {}}},
            "metadata": {
                "relations": {
                    "connect": {
                        "directly_related_user_types": [
                            {
                                "type": "user",
                                "wildcard": {},
                                "condition": "in_group",
                            }
                        ]
                    }
                }
            },
        },
    ],
    "conditions": {
        "in_group": {
            "name": "in_group",
            "expression": "group in subject_groups",
            "parameters": {
                "group": {"type_name": "TYPE_NAME_STRING"},
                "subject_groups": {
                    "type_name": "TYPE_NAME_LIST",
                    "generic_types": [{"type_name": "TYPE_NAME_STRING"}],
                },
            },
        }
    },
}


def docker(*args: str, **kwargs: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        check=True,
        text=True,
        **kwargs,
    )


def request_json(
    method: str,
    url: str,
    token: str,
    body: object | None = None,
) -> object:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            payload = response.read()
    except urllib.error.HTTPError as error:
        # OpenFGA error bodies contain fixture diagnostics, not the bearer token.
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"OpenFGA returned HTTP {error.code}: {detail}") from error
    return json.loads(payload) if payload else {}


def wait_for_openfga(base_url: str, token: str) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT
    last_error: BaseException | None = None
    while time.monotonic() < deadline:
        try:
            request_json("GET", f"{base_url}/stores", token)
            return
        except (OSError, RuntimeError) as error:
            last_error = error
            time.sleep(0.25)
    raise RuntimeError("OpenFGA did not become ready in time") from last_error


def main() -> int:
    tests_dir = Path(__file__).resolve().parent
    pytest = tests_dir / ".venv" / "bin" / "pytest"
    if not pytest.is_file():
        raise RuntimeError(f"pytest virtualenv executable not found: {pytest}")

    container_name = f"warpgate-authzen-http-{uuid.uuid4().hex}"
    token = secrets.token_urlsafe(48)
    target_id = str(uuid.uuid4())

    try:
        docker_env = os.environ.copy()
        # Pass the secret by inherited environment, never as a command argument.
        docker_env["OPENFGA_AUTHN_PRESHARED_KEYS"] = token
        docker(
            "run",
            "--detach",
            "--name",
            container_name,
            "--label",
            DISPOSABLE_LABEL,
            "--publish",
            "127.0.0.1::8080",
            "--env",
            "OPENFGA_AUTHN_METHOD=preshared",
            "--env",
            "OPENFGA_AUTHN_PRESHARED_KEYS",
            "--env",
            "OPENFGA_DATASTORE_ENGINE=memory",
            "--env",
            "OPENFGA_AUTHZEN_BASE_URL=http://127.0.0.1:8080",
            OPENFGA_IMAGE,
            "run",
            "--experimentals=authzen",
            "--playground-enabled=false",
            env=docker_env,
            stdout=subprocess.DEVNULL,
        )

        port_result = docker(
            "port", container_name, "8080/tcp", capture_output=True
        ).stdout.strip()
        prefix = "127.0.0.1:"
        if not port_result.startswith(prefix) or "\n" in port_result:
            raise RuntimeError(f"unexpected loopback port mapping: {port_result!r}")
        port = int(port_result.removeprefix(prefix))
        base_url = f"http://127.0.0.1:{port}"
        wait_for_openfga(base_url, token)

        stores = request_json("GET", f"{base_url}/stores", token)
        if stores.get("stores"):
            raise RuntimeError("new OpenFGA container unexpectedly contains a store")
        store = request_json(
            "POST", f"{base_url}/stores", token, {"name": container_name}
        )
        store_id = store["id"]
        store_url = f"{base_url}/stores/{store_id}"

        model = request_json(
            "POST", f"{store_url}/authorization-models", token, AUTHORIZATION_MODEL
        )
        model_id = model["authorization_model_id"]
        request_json(
            "POST",
            f"{store_url}/write",
            token,
            {
                "writes": {
                    "tuple_keys": [
                        {
                            "user": "user:*",
                            "relation": "connect",
                            "object": f"target:{target_id}",
                            "condition": {
                                "name": "in_group",
                                "context": {"group": "ops"},
                            },
                        }
                    ]
                },
                "authorization_model_id": model_id,
            },
        )

        test_env = os.environ.copy()
        test_env.update(
            {
                "AUTHZEN_LIVE_EVALUATION_ENDPOINT": (
                    f"{store_url}/access/v1/evaluation"
                ),
                "AUTHZEN_LIVE_RESOURCE_SEARCH_ENDPOINT": (
                    f"{store_url}/access/v1/search/resource"
                ),
                "AUTHZEN_LIVE_BEARER_TOKEN": token,
                "AUTHZEN_LIVE_TARGET_ID": target_id,
                "AUTHZEN_LIVE_MODEL_ID_HEADER": (
                    "Openfga-Authorization-Model-Id"
                ),
                "AUTHZEN_LIVE_MODEL_ID": model_id,
                "AUTHZEN_LIVE_OPENFGA_CONTAINER": container_name,
            }
        )
        completed = subprocess.run(
            [str(pytest), TEST_NODE], cwd=tests_dir, env=test_env, check=False
        )
        return completed.returncode
    finally:
        # The random exact name is safe to remove even if `docker run` only
        # partially succeeded (for example, created then failed to start).
        subprocess.run(
            ["docker", "rm", "--force", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyError, OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"live AuthZEN runner failed: {error}", file=sys.stderr)
        raise SystemExit(1)
