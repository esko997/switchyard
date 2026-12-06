"""Unit, HTTP, auth, CLI and MCP tests for Switchyard fleet-wide AI quota telemetry."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from switchyard.ai_quota import AiQuotaStore
from switchyard.auth import bearer_sha256
from switchyard.core import Service
from switchyard.web import create_server

REPO = Path(__file__).resolve().parent.parent
EXAMPLE_CATALOG = REPO / "catalogs" / "example.json"


def _sample_claude(captured_at: float, used_pct: float = 40.0, resets_at: float | None = None) -> dict:
    return {
        "id": "claude",
        "name": "Claude",
        "short": "C",
        "subtitle": "Model A",
        "model": "Model A",
        "captured_at": captured_at,
        "quota_captured_at": captured_at,
        "items": [
            {
                "key": "seven_day",
                "label": "Claude 7d",
                "kind": "percent",
                "available": True,
                "primary": True,
                "raw_remaining_pct": 100.0 - used_pct,
                "resets_at": resets_at if resets_at is not None else captured_at + 86400,
                "display_value": f"{round(100.0 - used_pct):.0f}%",
                "note": "",
            }
        ],
    }


def _sample_codex(captured_at: float, used_pct: float = 69.0, resets_at: float | None = None) -> dict:
    return {
        "id": "codex",
        "name": "Codex",
        "short": "X",
        "subtitle": "PRO",
        "plan": "pro",
        "credits_compact": "1.7k",
        "captured_at": captured_at,
        "quota_captured_at": captured_at,
        "items": [
            {
                "key": "codex_primary",
                "label": "Codex 7d",
                "kind": "percent",
                "available": True,
                "primary": True,
                "raw_remaining_pct": 100.0 - used_pct,
                "resets_at": resets_at if resets_at is not None else captured_at + 172800,
                "display_value": f"{round(100.0 - used_pct):.0f}%",
                "note": "",
            },
            {
                "key": "codex_credits",
                "label": "Codex Credits",
                "kind": "credits",
                "available": True,
                "primary": False,
                "display_value": "1,679.54",
                "note": "Available credit balance",
            },
        ],
    }


class AiQuotaStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = AiQuotaStore(self.tmp.name)

    def test_monotonic_merge_and_source_host_attribution(self) -> None:
        now = 1_800_000_000.0
        r1 = self.store.report([_sample_codex(now - 3600, used_pct=2.0)], source_host="host-a", now=now - 3500)
        self.assertEqual(r1["results"][0]["status"], "accepted")

        # Newer report from host-b wins
        r2 = self.store.report([_sample_codex(now - 120, used_pct=69.0)], source_host="host-b", now=now - 60)
        self.assertEqual(r2["results"][0]["status"], "accepted")

        # Stale report from host-a must NOT overwrite host-b
        r3 = self.store.report([_sample_codex(now - 1800, used_pct=10.0)], source_host="host-a", now=now)
        self.assertEqual(r3["results"][0]["status"], "kept_newer")
        self.assertEqual(r3["results"][0]["stored_source_host"], "host-b")

        snap = self.store.snapshot(now=now)
        self.assertEqual(len(snap["providers"]), 1)
        codex = snap["providers"][0]
        self.assertEqual(codex["id"], "codex")
        self.assertEqual(codex["bar_pct"], 31.0)
        self.assertEqual(codex["source_host"], "host-b")
        self.assertEqual(codex["state"], "live")
        self.assertFalse(codex["is_stale"])
        self.assertEqual({h["host_id"] for h in snap["hosts"]}, {"host-a", "host-b"})

    def test_live_rollover_reset_ready_and_epoch_zero(self) -> None:
        now = 1_800_000_000.0
        # Claude stale > 2h and reset window passed -> 100%, is_stale=True, reset_ready=True
        self.store.report(
            [
                _sample_claude(now - 90000, used_pct=92.0, resets_at=now - 600),
                {
                    "id": "agy",
                    "name": "Antigravity",
                    "short": "A",
                    "captured_at": now - 14400,
                    "quota_captured_at": now - 14400,
                    "items": [
                        {
                            "key": "gemini-5h",
                            "label": "Agy Gemini 5h",
                            "kind": "percent",
                            "available": True,
                            "primary": True,
                            "raw_remaining_pct": 90.0,
                            "resets_at": now - 600,
                        },
                        {
                            "key": "gemini-weekly",
                            "label": "Agy Gemini 7d",
                            "kind": "percent",
                            "available": True,
                            "primary": True,
                            "raw_remaining_pct": 25.0,
                            "resets_at": now + 86400,
                        },
                        {
                            "key": "3p-5h",
                            "label": "Agy 3p 5h",
                            "kind": "percent",
                            "available": True,
                            "primary": False,
                            "raw_remaining_pct": 100.0,
                            "resets_at": 0,
                        },
                    ],
                },
            ],
            source_host="workstation-a",
            now=now - 14000,
        )
        snap = self.store.snapshot(now=now)
        by_id = {p["id"]: p for p in snap["providers"]}

        self.assertTrue(by_id["claude"]["is_stale"])
        self.assertTrue(by_id["claude"]["reset_ready"])
        self.assertEqual(by_id["claude"]["bar_pct"], 100.0)

        # Agy 7d (25%) is still the limiting window, so reset_ready must remain False
        self.assertTrue(by_id["agy"]["is_stale"])
        self.assertFalse(by_id["agy"]["reset_ready"])
        self.assertEqual(by_id["agy"]["bar_pct"], 25.0)
        agy_items = {it["key"]: it for it in by_id["agy"]["items"]}
        self.assertFalse(agy_items["3p-5h"]["reset_passed"])
        self.assertEqual(agy_items["3p-5h"]["note"], "Unused (no active window)")

    def test_rejects_forbidden_secret_and_path_keys(self) -> None:
        now = 1_800_000_000.0
        bad = _sample_claude(now)
        bad["cwd"] = "/home/user/private"
        with self.assertRaises(ValueError):
            self.store.report([bad], source_host="host-a", now=now)

        bad2 = _sample_claude(now)
        bad2["items"][0]["token"] = "secret-value"
        with self.assertRaises(ValueError):
            self.store.report([bad2], source_host="host-a", now=now)

    def test_account_groups_isolated_and_clear(self) -> None:
        now = 1_800_000_000.0
        self.store.report([_sample_claude(now, used_pct=10.0)], source_host="host-a", account_group="personal", now=now)
        self.store.report([_sample_claude(now, used_pct=80.0)], source_host="host-b", account_group="bot-pool", now=now)
        self.assertEqual(self.store.snapshot(account_group="personal", now=now)["providers"][0]["bar_pct"], 90.0)
        self.assertEqual(self.store.snapshot(account_group="bot-pool", now=now)["providers"][0]["bar_pct"], 20.0)
        self.store.clear("claude", account_group="bot-pool")
        self.assertEqual(self.store.snapshot(account_group="bot-pool", now=now)["providers"], [])

    def test_rejects_cross_host_stale_window_lagging_usage_and_clamps_future_clock(self) -> None:
        now = 1_800_000_000.0
        # Host A reports fresh window (resets_at = now + 500k, 84% remaining)
        r1 = self.store.report(
            [_sample_claude(now - 60, used_pct=16.0, resets_at=now + 500_000)],
            source_host="host-a",
            now=now,
        )
        self.assertEqual(r1["results"][0]["status"], "accepted")

        # Host B wakes up with an old idle terminal from a previous reset cycle (resets_at = now + 100k, 25% remaining)
        # even with a newer local wall-clock captured_at -> MUST be rejected!
        r2 = self.store.report(
            [_sample_claude(now, used_pct=75.0, resets_at=now + 100_000)],
            source_host="host-b",
            now=now + 5,
        )
        self.assertEqual(r2["results"][0]["status"], "rejected_stale_window")

        # Host B reports lagging usage (88% remaining vs stored 84%) in the EXACT same active window -> MUST be rejected!
        r3 = self.store.report(
            [_sample_claude(now + 10, used_pct=12.0, resets_at=now + 500_000)],
            source_host="host-b",
            now=now + 10,
        )
        self.assertEqual(r3["results"][0]["status"], "rejected_stale_usage")

        # Host C with a wildly skewed future clock (+10 days) is clamped to now + 60s
        r4 = self.store.report(
            [_sample_claude(now + 864_000, used_pct=20.0, resets_at=now + 500_000)],
            source_host="host-c",
            now=now + 15,
        )
        self.assertEqual(r4["results"][0]["status"], "accepted")
        self.assertLessEqual(r4["results"][0]["quota_captured_at"], now + 15 + 60.0)
        self.assertEqual(self.store.snapshot(now=now + 20)["providers"][0]["bar_pct"], 80.0)


class AiQuotaHTTPAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server = create_server(EXAMPLE_CATALOG, port=0, state_dir=self.tmp.name)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"

    def _stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
                hdrs.setdefault("Origin", self.origin)
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
        finally:
            conn.close()

    def _mint_key(self, scope: str, *, host_id: str | None = None, hosts: list[str] | None = None) -> str:
        bearer = "sy1_" + secrets.token_urlsafe(32)[:43]
        store = self.server.auth.store
        now = self.server.auth.clock()
        req_id = secrets.token_hex(16)
        store.create_enrollment(
            {
                "id": req_id,
                "name": f"test-{scope}",
                "user": "tester",
                "host_id": host_id,
                "agent_id": None,
                "scope": scope,
                "hosts": hosts or [],
                "key_sha256": bearer_sha256(bearer),
                "code": "AAAA-BBBB",
                "client": "test",
                "source_address": "127.0.0.1",
                "created": now,
                "expires": now + 600,
            },
            max_pending=16,
        )
        store.approve(
            req_id,
            decided_by="operator:test",
            key={
                "id": secrets.token_hex(8),
                "label": f"test-{scope}",
                "name": f"test-{scope}",
                "user": "tester",
                "host_id": host_id,
                "agent_id": None,
                "scope": scope,
                "hosts": hosts or [],
                "expires": now + 86400,
                "enrollment_id": req_id,
                "approved_by": "operator:test",
            },
        )
        return bearer

    def test_http_get_post_clear_and_key_scopes(self) -> None:
        now = 1_800_000_000.0
        # Empty initial read
        status, data = self._req("GET", "/api/ai-quota")
        self.assertEqual(status, 200)
        self.assertEqual(data["providers"], [])

        # Loopback POST succeeds
        status, rep = self._req(
            "POST",
            "/api/ai-quota",
            {"source_host": "source", "providers": [_sample_claude(now, used_pct=25.0)]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(rep["results"][0]["status"], "accepted")

        # Read key can GET, cannot POST
        read_key = self._mint_key("read")
        status, got = self._req("GET", "/api/ai-quota", headers={"Authorization": f"Bearer {read_key}"})
        self.assertEqual(status, 200)
        self.assertEqual(got["providers"][0]["id"], "claude")

        status, _ = self._req(
            "POST",
            "/api/ai-quota",
            {"source_host": "source", "providers": [_sample_codex(now)]},
            headers={"Authorization": f"Bearer {read_key}"},
        )
        self.assertEqual(status, 403)

        # Lease key bound to host 'source' can POST for 'source', rejected for 'destination'
        lease_key = self._mint_key("lease", host_id="source", hosts=["source"])
        status, rep2 = self._req(
            "POST",
            "/api/ai-quota",
            {"source_host": "source", "providers": [_sample_codex(now, used_pct=60.0)]},
            headers={"Authorization": f"Bearer {lease_key}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(rep2["results"][0]["status"], "accepted")

        status, _ = self._req(
            "POST",
            "/api/ai-quota",
            {"source_host": "destination", "providers": [_sample_codex(now + 10)]},
            headers={"Authorization": f"Bearer {lease_key}"},
        )
        self.assertEqual(status, 403)

        # Clear works from loopback desk
        status, cleared = self._req("POST", "/api/ai-quota/codex/clear", {})
        self.assertEqual(status, 200)
        self.assertTrue(cleared["deleted"])

    def test_cli_report_and_show(self) -> None:
        now = 1_800_000_000.0
        payload = json.dumps({"source_host": "workstation-1", "providers": [_sample_codex(now, used_pct=50.0)]})
        proc = subprocess.run(
            [sys.executable, "-m", "switchyard.cli", "--state-dir", self.tmp.name, "ai-quota", "report", "-"],
            input=payload,
            text=True,
            capture_output=True,
            cwd=str(REPO),
            check=True,
        )
        res = json.loads(proc.stdout)
        self.assertEqual(res["results"][0]["status"], "accepted")

        show = subprocess.run(
            [sys.executable, "-m", "switchyard.cli", "--state-dir", self.tmp.name, "ai-quota", "show"],
            text=True,
            capture_output=True,
            cwd=str(REPO),
            check=True,
        )
        snap = json.loads(show.stdout)
        self.assertEqual(snap["providers"][0]["id"], "codex")
        self.assertEqual(snap["providers"][0]["source_host"], "workstation-1")


if __name__ == "__main__":
    unittest.main()
