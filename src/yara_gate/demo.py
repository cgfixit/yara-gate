"""Loopback page that scans samples. It does not move files and it does not download rules."""

from __future__ import annotations

import importlib.resources
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from yara_gate import showcase
from yara_gate.models import ScanPolicy, ScanResult, exit_code
from yara_gate.scanner import scan_bytes

_MAX_TEXT = 64 * 1024
_MAX_BODY = (128 * 1024) + 256
# Seconds one read or write on a connection may wait. A browser sends its whole request at
# once; a client that stops partway through its headers or body would otherwise hold a thread.
_IO_SECONDS = 10
_ASSETS = importlib.resources.files("yara_gate")
_KNOWN_ERRORS = ("send a sample or text, not both", "empty text", "text too large")


# The workbench scans the catalog the public replay records. The broken-rule failure needs
# a rules tree of its own, so only the recorder scans that one.
_SAMPLES = {case.id: case for case in showcase.CASES if not case.broken}


class DemoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sample: str | None = None
    text: str | None = None
    policy: ScanPolicy = ScanPolicy.default

    @model_validator(mode="after")
    def _one_input(self) -> DemoRequest:
        has_sample = self.sample is not None
        has_text = self.text is not None
        if has_sample == has_text:
            raise ValueError("send a sample or text, not both")
        if self.sample is not None and self.sample not in _SAMPLES:
            raise ValueError("unknown sample")
        if self.text is not None and self.text == "":
            raise ValueError("empty text")
        if self.text is not None and len(self.text.encode("utf-8")) > _MAX_TEXT:
            raise ValueError("text too large")
        return self


class DemoFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    offset: int | None
    length: int | None
    severity: str
    source: str
    view: str
    member_path: list[str]


class DemoResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: str
    exit_code: int
    sha256: str
    advisory: bool
    note: bool
    incomplete_reason: str | None
    findings: list[DemoFinding]
    policy: str
    policy_reason: str | None
    compiled_rules: int
    skipped_rule_files: int
    engine_version: str | None
    tool_version: str | None
    ruleset_sha256: str | None
    # The scanner build, so two previews can be told apart when the rules did not change.
    detector_sha256: str | None
    units_scanned: int
    views_scanned: dict[str, int]
    web_json_skips: dict[str, int]
    # Units per reader and state (``ScanResult.coverage``).
    coverage: dict[str, dict[str, int]]
    bytes_scanned: int
    scan_seconds: float | None


def view_result(result: ScanResult) -> DemoResponse:
    """Copy the verdict fields the page is allowed to show."""
    return DemoResponse(
        verdict=result.verdict.value,
        exit_code=exit_code(result),
        sha256=result.sha256,
        advisory=result.advisory,
        note=result.note,
        incomplete_reason=result.incomplete_reason,
        policy=result.policy.value,
        policy_reason=result.policy_reason,
        compiled_rules=result.compiled_rules,
        skipped_rule_files=result.skipped_rule_files,
        engine_version=result.engine_version,
        tool_version=result.tool_version,
        ruleset_sha256=result.ruleset_sha256,
        detector_sha256=result.detector_sha256,
        units_scanned=result.units_scanned,
        views_scanned=result.views_scanned,
        web_json_skips=result.web_json_skips,
        coverage=result.coverage,
        bytes_scanned=result.bytes_scanned,
        scan_seconds=result.scan_seconds,
        findings=[
            DemoFinding(
                rule_id=item.rule_id,
                offset=item.offset,
                length=item.length,
                severity=item.severity.value,
                source=item.source.value,
                view=item.view,
                member_path=item.member_path,
            )
            for item in result.findings
        ],
    )


def scan_request(request: DemoRequest, *, rules_dir: Path | None) -> DemoResponse:
    if request.sample is not None:
        case = _SAMPLES[request.sample]
        name, payload = case.name, case.payload
    else:
        name, payload = "paste.txt", (request.text or "").encode("utf-8")
    # In memory: a pasted document never touches the disk, not even under a temporary name.
    result = scan_bytes(payload, name=name, rules_dir=rules_dir, policy=request.policy)
    return view_result(result)


def _known_error(exc: ValidationError) -> str:
    blob = " ".join(str(item.get("msg", "")) for item in exc.errors())
    for known in _KNOWN_ERRORS:
        if known in blob:
            return known
    return "rejected"


def _csp(nonce: str) -> str:
    return (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    )


def catalog_json() -> str:
    """The catalog the page lists: titles, pairs, and expected verdicts, never a payload."""
    data = {
        "policies": list(showcase.DEMO_POLICIES),
        "cases": [
            showcase.public_fields(case) | {"expected": list(case.demo_expected)}
            for case in _SAMPLES.values()
        ],
    }
    # The JSON sits inside a script element, so no string in it may spell a closing tag.
    return json.dumps(data, ensure_ascii=True).replace("<", "\\u003c")


def render_page() -> tuple[bytes, str]:
    nonce = secrets.token_urlsafe(16)
    text = _ASSETS.joinpath("demo_page.html").read_text(encoding="utf-8")
    display = _ASSETS.joinpath("finding_display.js").read_text(encoding="utf-8")
    text = text.replace("__NONCE__", nonce).replace("__FINDING_DISPLAY__", display)
    return text.replace("__CATALOG__", catalog_json()).encode("utf-8"), nonce


class DemoHandler(BaseHTTPRequestHandler):
    server: DemoHTTPServer
    timeout = _IO_SECONDS

    def log_message(self, format: str, *args: Any) -> None:
        # The request line has no body. Skip it so a pasted document never reaches stderr.
        return

    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] != "/":
            self._send(404, b'{"error":"not found"}', "application/json")
            return
        body, nonce = render_page()
        self._send(200, body, "text/html; charset=utf-8", nonce)

    def do_POST(self) -> None:
        if self.path.split("?", 1)[0] != "/api/scan":
            self._send(404, b'{"error":"not found"}', "application/json")
            return
        if not self._same_origin():
            self._error(403, "rejected")
            return
        try:
            raw = self._read_body()
            payload = json.loads(raw)
            request = DemoRequest.model_validate(payload)
        except DemoHTTPError as exc:
            self._error(exc.status, exc.detail)
            return
        except ValidationError as exc:
            # A ValueError too, so it is caught before the decoder's.
            self._error(400, _known_error(exc))
            return
        except (ValueError, RecursionError):
            # A syntax or encoding error, or an integer of more digits than Python converts,
            # is a ValueError. The decoder recurses once per nesting level; a body of brackets
            # inside the size bound can still pass the interpreter's recursion limit.
            self._error(400, "bad json")
            return
        try:
            view = scan_request(request, rules_dir=self.server.rules_dir)
        except Exception:
            self._error(500, "scan failed")
            return
        self._send(200, view.model_dump_json().encode("utf-8"), "application/json")

    def _same_origin(self) -> bool:
        port = int(self.server.server_address[1])
        if self.headers.get("Host", "") != f"127.0.0.1:{port}":
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://127.0.0.1:{port}":
            return False
        content_type = self.headers.get("Content-Type", "")
        return content_type.split(";", 1)[0].strip().lower() == "application/json"

    def _read_body(self) -> bytes:
        header = self.headers.get("Content-Length")
        if header is None:
            raise DemoHTTPError(411, "length required")
        try:
            length = int(header)
        except ValueError as exc:
            raise DemoHTTPError(400, "bad length") from exc
        if length < 0 or length > _MAX_BODY:
            raise DemoHTTPError(413, "body too large")
        try:
            return self.rfile.read(length)
        except TimeoutError as exc:
            raise DemoHTTPError(408, "request timeout") from exc

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # The server's own refusals (a method it has no handler for, a request line it cannot
        # read or that is too long) answer as every other response does, headers included,
        # in place of its HTML error page.
        self.close_connection = True
        self._error(int(code), "rejected")

    def _error(self, status: int, detail: str) -> None:
        body = json.dumps({"error": detail}).encode("utf-8")
        self._send(status, body, "application/json")

    def _send(self, status: int, body: bytes, content_type: str, nonce: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        policy = _csp(nonce) if nonce is not None else "default-src 'none'"
        self.send_header("Content-Security-Policy", policy)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class DemoHTTPError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class DemoHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    rules_dir: Path | None

    def __init__(self, port: int, rules_dir: Path | None) -> None:
        self.rules_dir = rules_dir
        super().__init__(("127.0.0.1", port), DemoHandler)


def bind_demo(host: str, port: int, rules_dir: Path | None) -> DemoHTTPServer:
    if host != "127.0.0.1":
        raise ValueError("demo binds loopback only")
    return DemoHTTPServer(port, rules_dir)


def serve_demo(port: int, rules_dir: Path | None) -> None:
    server = bind_demo("127.0.0.1", port, rules_dir)
    bound = server.server_address[1]
    print(f"http://127.0.0.1:{bound}/", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def serve_in_thread(
    rules_dir: Path | None,
    port: int = 0,
) -> tuple[DemoHTTPServer, threading.Thread]:
    """Start a loopback server for a caller that will shut it down."""
    server = bind_demo("127.0.0.1", port, rules_dir)
    thread = threading.Thread(target=server.serve_forever, name="yara-gate-demo", daemon=True)
    thread.start()
    return server, thread
