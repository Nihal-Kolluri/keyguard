"""Phase 5 tests for the KeyGuard localhost-only dashboard server and persistence."""

from __future__ import annotations

import http.client
import json
import re
import shutil
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from keyguard.backend.cli import app
from keyguard.backend.server import (
    FONTS_DIR,
    FRONTEND_DIR,
    DashboardController,
    KeyGuardHTTPServer,
    create_dashboard_server,
)
from keyguard.backend.store import DISMISSALS_FILENAME
from tests.conftest import FakeSecretFactory

runner = CliRunner()


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def _extract_csrf(html_bytes: bytes) -> str:
    match = re.search(
        r'<meta name="keyguard-csrf" content="([^"]+)">',
        html_bytes.decode("utf-8"),
    )
    assert match is not None
    return match.group(1)


def _wait_for_ready(port: int, *, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, _, raw = _http_request(
            port,
            "GET",
            "/api/state",
            headers={"Host": f"127.0.0.1:{port}"},
        )
        assert status == 200
        payload = json.loads(raw.decode("utf-8"))
        if payload["status"] != "scanning":
            return payload
        time.sleep(0.05)
    raise AssertionError("Dashboard scan did not finish in time")


def test_frontend_has_local_fonts_and_zero_external_urls() -> None:
    expected_fonts = [
        "ibm-plex-sans-400.woff2",
        "ibm-plex-sans-500.woff2",
        "ibm-plex-sans-600.woff2",
        "ibm-plex-mono-400.woff2",
        "ibm-plex-mono-500.woff2",
    ]
    for font_name in expected_fonts:
        assert (FONTS_DIR / font_name).is_file()

    for asset_name in ("index.html", "styles.css", "app.js"):
        text = (FRONTEND_DIR / asset_name).read_text(encoding="utf-8")
        cleaned = text.replace("http://www.w3.org/2000/svg", "")
        assert "http://" not in cleaned
        assert "https://" not in cleaned


def test_server_requires_localhost_binding(tmp_path: Path) -> None:
    controller = DashboardController(tmp_path)
    with pytest.raises(ValueError, match="127.0.0.1"):
        KeyGuardHTTPServer(("0.0.0.0", 0), controller)


def test_ui_server_host_and_csrf_protection_and_masked_findings(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    openai_key = fake_secrets.openai_project_key()
    anthropic_key = fake_secrets.anthropic_key()
    pem_key = fake_secrets.pem_private_key("RSA PRIVATE KEY")

    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={openai_key}\n", encoding="utf-8")
    (tmp_path / "mcp.json").write_text(
        json.dumps({"env": {"ANTHROPIC_API_KEY": anthropic_key}}),
        encoding="utf-8",
    )
    (tmp_path / "server.pem").write_text(pem_key, encoding="utf-8")

    server = create_dashboard_server(tmp_path, port=0, initial_scan_blocking=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. Valid GET / and static assets
        status, headers, index_bytes = _http_request(
            port, "GET", "/", headers={"Host": f"127.0.0.1:{port}"}
        )
        assert status == 200
        assert "default-src 'self'" in headers["content-security-policy"]
        csrf = _extract_csrf(index_bytes)

        for static_path in ("/styles.css", "/app.js", "/fonts/ibm-plex-sans-400.woff2"):
            st, _, _ = _http_request(
                port, "GET", static_path, headers={"Host": f"localhost:{port}"}
            )
            assert st == 200

        # 2. Host header validation (DNS rebinding protection)
        for bad_host in ("evil.com:8765", f"127.0.0.1.evil.com:{port}"):
            st, _, _ = _http_request(port, "GET", "/api/state", headers={"Host": bad_host})
            assert st == 403

        # 3. Masked findings in /api/state
        st, _, state_bytes = _http_request(
            port, "GET", "/api/state", headers={"Host": f"127.0.0.1:{port}"}
        )
        assert st == 200
        raw_json = state_bytes.decode("utf-8")
        assert openai_key not in raw_json
        assert anthropic_key not in raw_json
        assert pem_key.splitlines()[1] not in raw_json

        state = json.loads(raw_json)
        assert state["status"] == "ready"
        assert state["progress"] == 100
        assert len(state["findings"]) == 3
        target_finding = state["findings"][0]
        assert len(target_finding["steps"]) == 4

        # 4. Cross-site POST actions blocked
        valid_headers = {
            "Host": f"127.0.0.1:{port}",
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
            "X-KeyGuard-CSRF": csrf,
        }
        body = json.dumps({"id": target_finding["id"], "dismissed": True}).encode("utf-8")

        # Missing CSRF header
        no_csrf = dict(valid_headers)
        no_csrf.pop("X-KeyGuard-CSRF")
        assert _http_request(port, "POST", "/api/dismiss", headers=no_csrf, body=body)[0] == 403

        # Wrong CSRF header
        bad_csrf = dict(valid_headers, **{"X-KeyGuard-CSRF": "wrong"})
        assert _http_request(port, "POST", "/api/dismiss", headers=bad_csrf, body=body)[0] == 403

        # Cross-site Origin
        bad_origin = dict(valid_headers, Origin="https://evil.example")
        assert _http_request(port, "POST", "/api/dismiss", headers=bad_origin, body=body)[0] == 403

        # Cross-site Sec-Fetch-Site
        bad_fetch = dict(valid_headers, **{"Sec-Fetch-Site": "cross-site"})
        assert _http_request(port, "POST", "/api/dismiss", headers=bad_fetch, body=body)[0] == 403

        # Non-JSON Content-Type
        bad_ct = dict(valid_headers, **{"Content-Type": "application/x-www-form-urlencoded"})
        assert _http_request(port, "POST", "/api/dismiss", headers=bad_ct, body=body)[0] == 403

        # 5. Valid dismiss & checklist step persistence
        st, _, dismiss_bytes = _http_request(
            port, "POST", "/api/dismiss", headers=valid_headers, body=body
        )
        assert st == 200
        dismiss_state = json.loads(dismiss_bytes.decode("utf-8"))
        dismissed_item = [f for f in dismiss_state["findings"] if f["id"] == target_finding["id"]][0]
        assert dismissed_item["dismissed"] is True

        step_body = json.dumps(
            {"id": target_finding["id"], "step_index": 0, "done": True}
        ).encode("utf-8")
        st, _, step_bytes = _http_request(
            port, "POST", "/api/steps", headers=valid_headers, body=step_body
        )
        assert st == 200
        step_state = json.loads(step_bytes.decode("utf-8"))
        step_item = [f for f in step_state["findings"] if f["id"] == target_finding["id"]][0]
        assert step_item["checked_steps"] == [0]

        # Dismissal file contains no full secret
        store_text = (tmp_path / DISMISSALS_FILENAME).read_text(encoding="utf-8")
        assert openai_key not in store_text
        assert anthropic_key not in store_text

        # 6. "Scan again" runs real scan and preserves dismissals + checked steps
        st, _, _ = _http_request(
            port, "POST", "/api/scan", headers=valid_headers, body=b"{}"
        )
        assert st in (200, 202)
        rescanned = _wait_for_ready(port)
        rescan_item = [f for f in rescanned["findings"] if f["id"] == target_finding["id"]][0]
        assert rescan_item["dismissed"] is True
        assert rescan_item["checked_steps"] == [0]
    finally:
        server.shutdown()
        server.server_close()

    # 7. CLI `keyguard scan` also respects saved dismissals
    cli_filtered = runner.invoke(app, ["scan", str(tmp_path), "--json"])
    assert cli_filtered.exit_code == 1
    cli_payload = json.loads(cli_filtered.stdout)
    assert cli_payload["dismissed_skipped"] == 1
    assert cli_payload["findings_count"] == 2

    # Restoring via fresh server (simulating restart) makes all 3 active again
    server2 = create_dashboard_server(tmp_path, port=0, initial_scan_blocking=True)
    port2 = server2.server_address[1]
    thread2 = threading.Thread(target=server2.serve_forever, daemon=True)
    thread2.start()
    try:
        _, _, idx2 = _http_request(port2, "GET", "/", headers={"Host": f"127.0.0.1:{port2}"})
        csrf2 = _extract_csrf(idx2)
        st, _, restored_bytes = _http_request(
            port2,
            "POST",
            "/api/dismiss",
            headers={
                "Host": f"127.0.0.1:{port2}",
                "Content-Type": "application/json",
                "X-KeyGuard-CSRF": csrf2,
            },
            body=json.dumps({"id": target_finding["id"], "dismissed": False}).encode("utf-8"),
        )
        assert st == 200
        restored_state = json.loads(restored_bytes.decode("utf-8"))
        assert all(not f["dismissed"] for f in restored_state["findings"])
    finally:
        server2.shutdown()
        server2.server_close()


def test_ui_clean_and_error_states(tmp_path: Path) -> None:
    project = tmp_path / "clean_proj"
    project.mkdir()
    (project / "main.py").write_text("print('clean')\n", encoding="utf-8")

    server = create_dashboard_server(project, port=0, initial_scan_blocking=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _, _, idx = _http_request(port, "GET", "/", headers={"Host": f"127.0.0.1:{port}"})
        csrf = _extract_csrf(idx)
        state = _wait_for_ready(port)
        assert state["status"] == "ready"
        assert state["findings"] == []

        # Remove target before rescanning to trigger real error state
        shutil.rmtree(project)
        st, _, _ = _http_request(
            port,
            "POST",
            "/api/scan",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Content-Type": "application/json",
                "X-KeyGuard-CSRF": csrf,
            },
            body=b"{}",
        )
        assert st in (200, 202)
        err_state = _wait_for_ready(port)
        assert err_state["status"] == "error"
        assert err_state["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_ui_cli_exits_2_on_missing_path(tmp_path: Path) -> None:
    res = runner.invoke(app, ["ui", str(tmp_path / "missing"), "--no-open"])
    assert res.exit_code == 2
