#!/usr/bin/env python3
"""Unit and privacy-safety tests for probe.py."""
from __future__ import annotations

import base64
import json
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import probe

REPO_ROOT = Path(__file__).resolve().parents[1]


def _start_mock_server(status_code: int, body: dict):
    payload = json.dumps(body).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt, *args):
            return

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, f"http://127.0.0.1:{port}/health"


def test_healthy_endpoint_passes_without_recovery(capsys) -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    srv, url = _start_mock_server(200, {"ok": True, "ts": now_iso})
    try:
        called = {"ssh": 0, "host": 0}
        res = probe.evaluate_target(
            {"id": "node-1", "url": url, "ok_field": "ok", "ts_field": "ts", "max_age_sec": 300, "retries": 2, "retry_delay_sec": 0},
            sleep_fn=lambda _: None,
            ssh_fn=lambda *a, **k: (called.__setitem__("ssh", called["ssh"] + 1) or (True, "sent")),
            host_fn=lambda *a, **k: (called.__setitem__("host", called["host"] + 1) or (True, "executed")),
        )
        assert res["state"] == "OK" and called["ssh"] == 0 and called["host"] == 0
        out = capsys.readouterr().out
        assert "127.0.0.1" not in out and "/health" not in out
    finally:
        srv.shutdown()


def test_stale_timestamp_triggers_tier1_service_recovery() -> None:
    stale_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    srv_stale, url_stale = _start_mock_server(200, {"ok": True, "ts": stale_iso})
    srv_fresh, url_fresh = _start_mock_server(200, {"ok": True, "ts": fresh_iso})
    try:
        calls = {"n": 0, "ssh": 0}

        def fake_probe(t, timeout_sec=15.0):
            calls["n"] += 1
            use_url = url_stale if calls["n"] <= 2 else url_fresh
            return probe.check_endpoint_once({**t, "url": use_url}, timeout_sec=timeout_sec)

        res = probe.evaluate_target(
            {"id": "node-2", "url": url_stale, "ok_field": "ok", "ts_field": "ts", "max_age_sec": 600, "retries": 2, "retry_delay_sec": 0, "post_restart_wait_sec": 0},
            sleep_fn=lambda _: None,
            probe_fn=fake_probe,
            ssh_fn=lambda *a, **k: (calls.__setitem__("ssh", calls["ssh"] + 1) or (True, "sent")),
        )
        assert calls["ssh"] == 1 and res["state"] == "RECOVERED_TIER1" and res["recovered"] is True
    finally:
        srv_stale.shutdown()
        srv_fresh.shutdown()


def test_unreachable_ssh_escalates_to_tier2_host_hook(monkeypatch, capsys) -> None:
    script = b"#!/bin/bash\necho \"PULSE_RECOVERY:state=RUNNING action=soft_reset\"\n"
    monkeypatch.setenv("HOST_RECOVERY_SCRIPT_B64", base64.b64encode(script).decode("ascii"))
    target = {
        "id": "node-3",
        "url": "https://example.invalid/health",
        "retries": 1,
        "retry_delay_sec": 0,
        "host_id": "opaque-secret-host-id-999",
    }
    res = probe.evaluate_target(
        target,
        sleep_fn=lambda _: None,
        probe_fn=lambda *a, **k: {"ok": False, "http": 0, "age_s": None, "reason": "http_status"},
        ssh_fn=lambda *a, **k: (False, "unreachable"),
    )
    out = capsys.readouterr().out
    assert res["state"] == "TIER2_TRIGGERED"
    assert "PULSE_RECOVERY:state=RUNNING action=soft_reset" in out
    assert "opaque-secret-host-id-999" not in out
    assert "example.invalid" not in out


def test_degraded_functional_payload_triggers_recovery() -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    srv_bad, url_bad = _start_mock_server(200, {"ok": False, "lastTickAt": now_iso})
    srv_ok, url_ok = _start_mock_server(200, {"ok": True, "lastTickAt": now_iso})
    try:
        calls = {"n": 0, "ssh": 0}

        def fake_probe(t, timeout_sec=15.0):
            calls["n"] += 1
            use_url = url_bad if calls["n"] <= 2 else url_ok
            return probe.check_endpoint_once({**t, "url": use_url}, timeout_sec=timeout_sec)

        res = probe.evaluate_target(
            {"id": "node-c", "url": url_bad, "ok_field": "ok", "ts_field": "lastTickAt", "max_age_sec": 900, "retries": 2, "retry_delay_sec": 0, "post_restart_wait_sec": 0},
            sleep_fn=lambda _: None,
            probe_fn=fake_probe,
            ssh_fn=lambda *a, **k: (calls.__setitem__("ssh", calls["ssh"] + 1) or (True, "sent")),
        )
        assert calls["ssh"] == 1 and res["state"] == "RECOVERED_TIER1" and res["recovered"] is True
    finally:
        srv_bad.shutdown()
        srv_ok.shutdown()


def test_http_200_stale_never_triggers_tier2_host_reboot() -> None:
    called = {"host": 0}
    res = probe.evaluate_target(
        {"id": "node-b", "url": "https://example.invalid/health", "retries": 1, "retry_delay_sec": 0, "host_id": "secret-id"},
        sleep_fn=lambda _: None,
        probe_fn=lambda *a, **k: {"ok": False, "http": 200, "age_s": 4000.0, "reason": "stale_ts"},
        ssh_fn=lambda *a, **k: (False, "unreachable"),
        host_fn=lambda *a, **k: (called.__setitem__("host", called["host"] + 1) or (True, "executed")),
    )
    assert res["state"] == "DOWN" and called["host"] == 0


def test_repo_contains_no_hardcoded_endpoints_or_keys() -> None:
    ip_pat = re.compile(r"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b")
    key_pat = re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")
    for path in REPO_ROOT.rglob("*"):
        if ".git" in path.parts or "__pycache__" in path.parts or not path.is_file():
            continue
        txt = path.read_text(encoding="utf-8", errors="ignore")
        assert not ip_pat.search(txt), f"IP literal leaked in {path}"
        assert not key_pat.search(txt), f"Private key leaked in {path}"
