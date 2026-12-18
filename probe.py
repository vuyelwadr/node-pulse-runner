#!/usr/bin/env python3
"""Generic HTTP endpoint liveness probe and two-tier recovery runner.

Reads target definitions and credentials strictly from environment variables.
Logs only sanitized node identifiers, status codes, ages, and generic action states.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def _get_nested(obj: Any, dotted_path: str) -> Any:
    cur = obj
    for part in dotted_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _parse_iso_age_sec(raw_ts: Any, now_epoch: Optional[float] = None) -> Optional[float]:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    text = raw_ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ref = time.time() if now_epoch is None else float(now_epoch)
    return max(0.0, ref - dt.timestamp())


def check_endpoint_once(target: Dict[str, Any], timeout_sec: float = 15.0) -> Dict[str, Any]:
    """Perform a single HTTP GET probe without exposing URL or response body."""
    url = str(target.get("url") or "").strip()
    req = urllib.request.Request(url, headers={"User-Agent": "node-pulse-runner/1.0", "Cache-Control": "no-store"})
    http_code = 0
    raw_body = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            http_code = int(getattr(resp, "status", 200))
            raw_body = resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        http_code = int(exc.code)
    except Exception:
        http_code = 0

    if http_code != 200:
        return {"ok": False, "http": http_code, "age_s": None, "reason": "http_status"}

    ok_field = str(target.get("ok_field") or "").strip()
    ts_field = str(target.get("ts_field") or "").strip()
    max_age = target.get("max_age_sec")
    if not ok_field and not ts_field:
        return {"ok": True, "http": 200, "age_s": None, "reason": "ok"}

    try:
        payload = json.loads(raw_body)
    except Exception:
        return {"ok": False, "http": 200, "age_s": None, "reason": "invalid_json"}

    if ok_field and not bool(_get_nested(payload, ok_field)):
        return {"ok": False, "http": 200, "age_s": None, "reason": "ok_field_false"}

    age_s: Optional[float] = None
    if ts_field:
        age_s = _parse_iso_age_sec(_get_nested(payload, ts_field))
        if age_s is None:
            return {"ok": False, "http": 200, "age_s": None, "reason": "missing_ts"}
        if max_age is not None and age_s > float(max_age):
            return {"ok": False, "http": 200, "age_s": round(age_s, 1), "reason": "stale_ts"}

    return {"ok": True, "http": 200, "age_s": None if age_s is None else round(age_s, 1), "reason": "ok"}


def probe_with_retries(
    target: Dict[str, Any],
    sleep_fn: Any = time.sleep,
    probe_fn: Any = check_endpoint_once,
) -> Dict[str, Any]:
    """Retry an endpoint probe up to `retries` times with backoff."""
    node_id = str(target.get("id") or "node")
    retries = max(1, int(target.get("retries", 3)))
    delay = max(0.0, float(target.get("retry_delay_sec", 15)))
    timeout_sec = max(1.0, float(target.get("timeout_sec", 15)))
    last: Dict[str, Any] = {"ok": False, "http": 0, "age_s": None, "reason": "unprobed"}
    for idx in range(1, retries + 1):
        last = probe_fn(target, timeout_sec=timeout_sec)
        age_txt = "-" if last["age_s"] is None else f"{last['age_s']}s"
        print(f"[{node_id}] attempt={idx}/{retries} ok={last['ok']} http={last['http']} age={age_txt} reason={last['reason']}")
        if last["ok"]:
            return last
        if idx < retries and delay > 0:
            sleep_fn(delay)
    return last


def run_tier1_ssh_restart(target: Dict[str, Any], dry_run: bool = False) -> Tuple[bool, str]:
    """Attempt service recovery over SSH using secret-injected host, user, key, and command."""
    node_id = str(target.get("id") or "node")
    host = str(target.get("ssh_host") or "").strip()
    user = str(target.get("ssh_user") or "").strip()
    cmd = str(target.get("restart_cmd") or "").strip()
    key_env = str(target.get("ssh_key_env") or "").strip()
    key_data = os.environ.get(key_env, "") if key_env else ""
    if not (host and user and cmd and key_data.strip()):
        print(f"[{node_id}] tier1_ssh=skipped reason=unconfigured")
        return False, "unconfigured"
    if dry_run:
        print(f"[{node_id}] tier1_ssh=dry_run")
        return True, "dry_run"

    key_path = ""
    try:
        with tempfile.NamedTemporaryFile("w", delete=False, prefix="pulse_k_") as fh:
            fh.write(key_data if key_data.endswith("\n") else key_data + "\n")
            key_path = fh.name
        os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
        proc = subprocess.run(
            [
                "ssh", "-i", key_path,
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=30",
                f"{user}@{host}", cmd,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=75,
            check=False,
        )
        if proc.returncode == 0:
            print(f"[{node_id}] tier1_ssh=sent rc=0")
            return True, "sent"
        if proc.returncode == 255:
            print(f"[{node_id}] tier1_ssh=unreachable rc=255")
            return False, "unreachable"
        print(f"[{node_id}] tier1_ssh=cmd_failed rc={proc.returncode}")
        return False, "cmd_failed"
    except subprocess.TimeoutExpired:
        print(f"[{node_id}] tier1_ssh=unreachable rc=timeout")
        return False, "unreachable"
    finally:
        if key_path and os.path.exists(key_path):
            try:
                os.remove(key_path)
            except OSError:
                pass


def run_tier2_host_recovery(target: Dict[str, Any], dry_run: bool = False) -> Tuple[bool, str]:
    """Invoke secret-injected host-level recovery hook when SSH is unreachable."""
    node_id = str(target.get("id") or "node")
    host_id = str(target.get("host_id") or "").strip()
    hook_env = str(target.get("host_recover_env") or "HOST_RECOVERY_SCRIPT_B64").strip()
    hook_b64 = os.environ.get(hook_env, "").strip()
    if not (host_id and hook_b64):
        print(f"[{node_id}] tier2_host=skipped reason=unconfigured")
        return False, "unconfigured"
    if dry_run:
        print(f"[{node_id}] tier2_host=dry_run")
        return True, "dry_run"

    script_path = ""
    try:
        raw_script = base64.b64decode(hook_b64)
        with tempfile.NamedTemporaryFile("wb", delete=False, prefix="pulse_h_") as fh:
            fh.write(raw_script)
            script_path = fh.name
        os.chmod(script_path, stat.S_IRWXU)
        env = dict(os.environ)
        env["HOST_ID"] = host_id
        env["NODE_LABEL"] = node_id
        proc = subprocess.run(
            ["/bin/bash", script_path],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=180,
            check=False,
        )
        safe_line = ""
        for ln in (proc.stdout or "").splitlines():
            if ln.startswith("PULSE_RECOVERY:"):
                safe_line = ln.strip()
        print(f"[{node_id}] tier2_host=executed rc={proc.returncode} {safe_line}".strip())
        return proc.returncode == 0, "executed" if proc.returncode == 0 else "failed"
    except Exception:
        print(f"[{node_id}] tier2_host=error")
        return False, "error"
    finally:
        if script_path and os.path.exists(script_path):
            try:
                os.remove(script_path)
            except OSError:
                pass


def send_alert(node_id: str, state: str, http_code: int, dry_run: bool = False) -> None:
    """Optionally notify a generic webhook with sanitized payload only."""
    hook = os.environ.get("ALERT_WEBHOOK_URL", "").strip()
    if not hook or dry_run:
        return
    body = json.dumps({"node": node_id, "state": state, "http": http_code}).encode("utf-8")
    req = urllib.request.Request(hook, data=body, headers={"Content-Type": "application/json", "User-Agent": "node-pulse-runner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10):
            print(f"[{node_id}] alert=sent state={state}")
    except Exception:
        print(f"[{node_id}] alert=failed state={state}")


def evaluate_target(
    target: Dict[str, Any],
    dry_run: bool = False,
    sleep_fn: Any = time.sleep,
    probe_fn: Any = check_endpoint_once,
    ssh_fn: Any = run_tier1_ssh_restart,
    host_fn: Any = run_tier2_host_recovery,
) -> Dict[str, Any]:
    """Probe one target and escalate through Tier-1 service restart and Tier-2 host recovery."""
    node_id = str(target.get("id") or "node")
    res = probe_with_retries(target, sleep_fn=sleep_fn, probe_fn=probe_fn)
    if res["ok"]:
        return {"id": node_id, "state": "OK", "http": res["http"], "recovered": False}

    t1_ok, t1_state = ssh_fn(target, dry_run=dry_run)
    if t1_ok and not dry_run:
        wait_s = max(0.0, float(target.get("post_restart_wait_sec", 25)))
        if wait_s > 0:
            sleep_fn(wait_s)
        recheck = probe_fn(target, timeout_sec=max(1.0, float(target.get("timeout_sec", 15))))
        print(f"[{node_id}] post_tier1_recheck ok={recheck['ok']} http={recheck['http']} reason={recheck['reason']}")
        if recheck["ok"]:
            return {"id": node_id, "state": "RECOVERED_TIER1", "http": recheck["http"], "recovered": True}
    elif t1_state == "unreachable" and int(res.get("http", 0)) == 0:
        t2_ok, _ = host_fn(target, dry_run=dry_run)
        if t2_ok:
            send_alert(node_id, "TIER2_TRIGGERED", res["http"], dry_run=dry_run)
            return {"id": node_id, "state": "TIER2_TRIGGERED", "http": res["http"], "recovered": False}

    send_alert(node_id, "DOWN", res["http"], dry_run=dry_run)
    return {"id": node_id, "state": "DOWN", "http": res["http"], "recovered": False}


def load_targets_from_env(env_var: str = "TARGETS_JSON") -> List[Dict[str, Any]]:
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        raise RuntimeError(f"Missing required environment variable: {env_var}")
    data = json.loads(raw)
    if not isinstance(data, list) or not data:
        raise RuntimeError(f"{env_var} must be a non-empty JSON list")
    return [dict(item) for item in data]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generic endpoint liveness probe and recovery runner")
    parser.add_argument("--dry-run", action="store_true", help="Do not execute SSH or host recovery actions")
    args = parser.parse_args(argv)

    targets = load_targets_from_env()
    results = [evaluate_target(t, dry_run=args.dry_run) for t in targets]
    down = [r for r in results if r["state"] in ("DOWN", "TIER2_TRIGGERED")]
    print(f"[summary] total={len(results)} ok={len(results) - len(down)} unhealthy={len(down)}")
    return 0 if not down else 1


if __name__ == "__main__":
    raise SystemExit(main())
