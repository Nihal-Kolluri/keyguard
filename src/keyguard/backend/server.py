"""Localhost-only HTTP server and JSON API for the KeyGuard dashboard."""

from __future__ import annotations

import hmac
import html
import json
import secrets
import threading
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from keyguard.backend.remediation import HISTORY_WARNING
from keyguard.backend.scanner import Finding, ScanResult, scan_path
from keyguard.backend.store import DismissalStore

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
FONTS_DIR = FRONTEND_DIR / "fonts"
_ALLOWED_FONTS = frozenset(
    {
        "ibm-plex-sans-400.woff2",
        "ibm-plex-sans-500.woff2",
        "ibm-plex-sans-600.woff2",
        "ibm-plex-mono-400.woff2",
        "ibm-plex-mono-500.woff2",
    }
)
_MAX_BODY_BYTES = 16 * 1024

_CSP_POLICY = (
    "default-src 'self'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def _format_target_display(target: Path) -> str:
    resolved = target.resolve()
    try:
        rel_home = resolved.relative_to(Path.home())
        return f"~/{rel_home.as_posix()}"
    except ValueError:
        return str(resolved)


def _serialize_finding(
    finding: Finding,
    dismissed_ids: set[str],
    steps_map: dict[str, list[int]],
) -> dict[str, Any]:
    fid = finding.id
    return {
        "id": fid,
        "severity": finding.severity,
        "type": finding.secret_type,
        "rule_id": finding.rule_id,
        "file": finding.file,
        "line": finding.line,
        "commit": finding.commit,
        "location": f"{finding.display_file}:{finding.line}",
        "masked_value": finding.masked_value,
        "dashboard": finding.dashboard,
        "env_var": finding.env_var,
        "warning": HISTORY_WARNING,
        "steps": list(finding.steps),
        "dismissed": fid in dismissed_ids,
        "checked_steps": steps_map.get(fid, []),
    }


class DashboardController:
    """Thread-safe scan coordinator and state provider for the local UI."""

    def __init__(
        self,
        target: Path,
        *,
        history: bool = False,
        entropy_threshold: float | None = None,
    ) -> None:
        self.target = target.resolve()
        self.target_display = _format_target_display(self.target)
        self.history = history
        self.entropy_threshold = entropy_threshold
        self.store = DismissalStore.for_target(self.target)
        self.csrf_token = secrets.token_urlsafe(32)

        self._lock = threading.Lock()
        self._status: str = "idle"
        self._progress: int = 0
        self._error: str | None = None
        self._result: ScanResult | None = None
        self._scanned_at: str | None = None
        self._scan_id: int = 0
        self._worker: threading.Thread | None = None

    def start_scan(self, *, blocking: bool = False) -> bool:
        """Start a real scan if one is not already running. Returns True if started."""
        with self._lock:
            if self._status == "scanning":
                return False
            self._status = "scanning"
            self._progress = 0
            self._error = None
            self._scan_id += 1
            current_scan_id = self._scan_id

        if blocking:
            self._run_scan_worker(current_scan_id)
            return True

        worker = threading.Thread(
            target=self._run_scan_worker,
            args=(current_scan_id,),
            daemon=True,
            name="keyguard-ui-scan",
        )
        with self._lock:
            self._worker = worker
        worker.start()
        return True

    def _update_progress(self, pct: int) -> None:
        with self._lock:
            if self._status == "scanning":
                self._progress = max(0, min(100, int(pct)))

    def _run_scan_worker(self, scan_id: int) -> None:
        try:
            result = scan_path(
                self.target,
                history=self.history,
                entropy_threshold=self.entropy_threshold,
                progress_callback=self._update_progress,
            )
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                if self._scan_id == scan_id:
                    self._status = "error"
                    self._progress = 100
                    self._error = str(exc)
            return

        with self._lock:
            if self._scan_id == scan_id:
                self._result = result
                self._status = "ready"
                self._progress = 100
                self._error = None
                self._scanned_at = datetime.now(timezone.utc).isoformat()

    def get_state_payload(self) -> dict[str, Any]:
        """Return a secret-free JSON snapshot of scan state and findings."""
        with self._lock:
            status = self._status
            progress = self._progress
            error = self._error
            result = self._result
            scanned_at = self._scanned_at
            scan_id = self._scan_id

        dismissed_ids, steps_map = self.store.snapshot()
        findings_list = (
            [_serialize_finding(f, dismissed_ids, steps_map) for f in result.findings]
            if result is not None
            else []
        )
        return {
            "status": status,
            "progress": progress,
            "error": error,
            "scan_id": scan_id,
            "target": self.target_display,
            "history": self.history,
            "files_scanned": result.files_scanned if result else 0,
            "files_skipped": result.files_skipped if result else 0,
            "commits_scanned": result.commits_scanned if result else 0,
            "scanned_at": scanned_at,
            "findings": findings_list,
        }

    def set_dismissed(self, finding_id: str, dismissed: bool) -> dict[str, Any]:
        """Persist dismissal state for a finding ID."""
        with self._lock:
            result = self._result

        match: Finding | None = None
        if result is not None:
            for item in result.findings:
                if item.id == finding_id:
                    match = item
                    break

        if match is None and finding_id not in self.store.dismissed_ids():
            raise KeyError(f"Unknown finding id: {finding_id}")

        meta = None
        if match is not None:
            meta = {
                "file": match.file,
                "line": match.line,
                "commit": match.commit,
                "rule_id": match.rule_id,
                "type": match.secret_type,
                "masked_value": match.masked_value,
            }
        self.store.set_dismissed(finding_id, dismissed, metadata=meta)
        return self.get_state_payload()

    def set_step(self, finding_id: str, step_index: int, done: bool) -> dict[str, Any]:
        """Persist checklist completion state for a finding step."""
        with self._lock:
            result = self._result

        match: Finding | None = None
        if result is not None:
            for item in result.findings:
                if item.id == finding_id:
                    match = item
                    break

        if match is None:
            raise KeyError(f"Unknown finding id: {finding_id}")
        if step_index < 0 or step_index >= len(match.steps):
            raise ValueError("Invalid step index")

        self.store.set_step(finding_id, step_index, done)
        return self.get_state_payload()


class KeyGuardHTTPServer(ThreadingHTTPServer):
    """Localhost-only HTTP server holding the DashboardController."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], controller: DashboardController) -> None:
        if server_address[0] != "127.0.0.1":
            raise ValueError("KeyGuard dashboard must bind exclusively to 127.0.0.1")
        self.controller = controller
        super().__init__(server_address, _KeyGuardRequestHandler)


class _KeyGuardRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler enforcing Host header validation and CSRF protection."""

    server: KeyGuardHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Never log request details or secrets to stdout/stderr by default.
        return

    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            hosts.update({"127.0.0.1", "localhost"})
        return hosts

    def _allowed_origins(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    def _validate_host(self) -> bool:
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) != 1:
            return False
        return host_headers[0].strip().lower() in self._allowed_hosts()

    def _validate_csrf(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is not None and origin.strip().lower() not in self._allowed_origins():
            return False

        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site is not None and fetch_site.strip().lower() not in {"same-origin", "none"}:
            return False

        content_type = self.headers.get("Content-Type", "")
        if not content_type.lower().split(";", 1)[0].strip() == "application/json":
            return False

        token = self.headers.get("X-KeyGuard-CSRF", "")
        return bool(token) and hmac.compare_digest(token, self.server.controller.csrf_token)

    def _send_common_headers(self, content_type: str, length: int, *, cache: str) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", _CSP_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", cache)

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        *,
        cache: str = "no-store",
    ) -> None:
        self.send_response(status)
        self._send_common_headers(content_type, len(body), cache=cache)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", cache="no-store")

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            raise ValueError("Request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        if not self._validate_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header"})
            return

        path = self.path.split("?", 1)[0]
        if path in {"/", "/index.html"}:
            html_text = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
            csrf_meta = (
                f'<meta name="keyguard-csrf" '
                f'content="{html.escape(self.server.controller.csrf_token, quote=True)}">'
            )
            rendered = html_text.replace("<!--KEYGUARD_CSRF-->", csrf_meta, 1)
            self._send_bytes(
                HTTPStatus.OK,
                rendered.encode("utf-8"),
                "text/html; charset=utf-8",
                cache="no-store",
            )
            return

        if path == "/styles.css":
            data = (FRONTEND_DIR / "styles.css").read_bytes()
            self._send_bytes(HTTPStatus.OK, data, "text/css; charset=utf-8", cache="no-cache")
            return

        if path == "/app.js":
            data = (FRONTEND_DIR / "app.js").read_bytes()
            self._send_bytes(
                HTTPStatus.OK, data, "application/javascript; charset=utf-8", cache="no-cache"
            )
            return

        if path.startswith("/fonts/"):
            font_name = path[len("/fonts/") :]
            if font_name in _ALLOWED_FONTS:
                font_path = FONTS_DIR / font_name
                if font_path.is_file():
                    self._send_bytes(
                        HTTPStatus.OK,
                        font_path.read_bytes(),
                        "font/woff2",
                        cache="public, max-age=3600",
                    )
                    return

        if path == "/api/state":
            self._send_json(HTTPStatus.OK, self.server.controller.get_state_payload())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._validate_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header"})
            return
        if not self._validate_csrf():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-site request blocked"})
            return

        path = self.path.split("?", 1)[0]
        try:
            body = self._read_json_body()
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/scan":
            started = self.server.controller.start_scan(blocking=False)
            status = HTTPStatus.ACCEPTED if started else HTTPStatus.OK
            self._send_json(status, self.server.controller.get_state_payload())
            return

        if path == "/api/dismiss":
            fid = body.get("id")
            dismissed = body.get("dismissed")
            if not isinstance(fid, str) or not isinstance(dismissed, bool):
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": "Expected string 'id' and boolean 'dismissed'"}
                )
                return
            try:
                payload = self.server.controller.set_dismissed(fid, dismissed)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, payload)
            return

        if path == "/api/steps":
            fid = body.get("id")
            step_index = body.get("step_index")
            done = body.get("done")
            if (
                not isinstance(fid, str)
                or isinstance(step_index, bool)
                or not isinstance(step_index, int)
                or not isinstance(done, bool)
            ):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Expected string 'id', integer 'step_index', and boolean 'done'"},
                )
                return
            try:
                payload = self.server.controller.set_step(fid, step_index, done)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, payload)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})


def create_dashboard_server(
    target: Path,
    *,
    port: int = 8765,
    history: bool = False,
    entropy_threshold: float | None = None,
    initial_scan_blocking: bool = False,
) -> KeyGuardHTTPServer:
    """Create a localhost-only KeyGuard dashboard HTTP server and start the initial scan."""
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    controller = DashboardController(
        resolved,
        history=history,
        entropy_threshold=entropy_threshold,
    )
    server = KeyGuardHTTPServer(("127.0.0.1", port), controller)
    controller.start_scan(blocking=initial_scan_blocking)
    return server
