"""Tests for Switchyard Android Companion Node telemetry, APK Deploy Inbox, file jobs, and auth."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from switchyard.android_nodes import AndroidNodeStore
from switchyard.core import Service


EXAMPLE_CATALOG = Path(__file__).resolve().parents[1] / "catalogs" / "example.json"


class AndroidNodeStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.now = 1_800_000_000.0
        self.store = AndroidNodeStore(self.root / "state", clock=lambda: self.now)

    def tearDown(self):
        self.tmp.cleanup()

    def test_heartbeat_tracks_freshness_and_returns_pending_inbox(self):
        res = self.store.heartbeat(
            "handheld-a",
            {
                "model": "Handheld A",
                "manufacturer": "Acme",
                "android_release": "14",
                "sdk_int": 34,
                "abi": "arm64-v8a",
                "app_version": "0.2.0",
                "battery_level": 82,
                "battery_status": "charging",
                "battery_temp_c": 29.4,
                "storage_total_bytes": 128_000_000_000,
                "storage_free_bytes": 42_000_000_000,
                "network_route": "tailscale",
                "capabilities": ["telemetry", "apk_inbox", "config_files"],
                "sync_roots": ["/sdcard/RetroArch/config"],
                "packages": {"dev.switchyard.android": "0.2.0"},
            },
            source_ip="100.64.0.10",
            key_id="abc123",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["node"]["status"], "online")
        self.assertEqual(res["node"]["battery"]["level"], 82)
        self.assertEqual(res["node"]["network_route"], "tailscale")
        self.assertEqual(res["pending_apks"], [])

        # Advance clock past 5 minutes -> aging; past 30 minutes -> offline
        self.now += 400
        self.assertEqual(self.store.list_nodes()["nodes"][0]["status"], "aging")
        self.now += 2000
        self.assertEqual(self.store.list_nodes()["nodes"][0]["status"], "offline")

    def test_stage_apk_wildcard_ack_only_marks_that_device(self):
        apk_bytes = b"PK\x03\x04switchyard-v020"
        staged = self.store.stage_apk(
            apk_bytes,
            filename="switchyard-0.2.0.apk",
            target_devices=["*"],
            label="Switchyard 0.2.0",
            package_name="dev.switchyard.android",
            version_name="0.2.0",
            version_code=5,
            notes="Phase 2 node mode",
        )
        apk_id = staged["apk"]["id"]
        self.assertEqual(staged["apk"]["sha256"], hashlib.sha256(apk_bytes).hexdigest())

        # Both dev-a and dev-b see the wildcard APK pending
        box_a = self.store.inbox("dev-a")
        box_b = self.store.inbox("dev-b")
        self.assertEqual(len(box_a["apks"]), 1)
        self.assertEqual(len(box_b["apks"]), 1)

        # Blob downloads cleanly
        rec, blob_path = self.store.get_apk_blob(apk_id)
        self.assertEqual(blob_path.read_bytes(), apk_bytes)
        self.assertEqual(rec["filename"], "switchyard-0.2.0.apk")

        # dev-a acks installed -> disappears from dev-a inbox, stays pending on dev-b
        self.store.ack_apk("dev-a", box_a["apks"][0]["assignment_id"], status="installed")
        self.assertEqual(self.store.inbox("dev-a")["apks"], [])
        self.assertEqual(len(self.store.inbox("dev-b")["apks"]), 1)

        # Delete removes blob and assignments
        self.store.delete_apk(apk_id)
        self.assertFalse(blob_path.exists())
        self.assertEqual(self.store.inbox("dev-b")["apks"], [])

    def test_file_job_push_and_pull_lifecycle(self):
        payload = b"video_vsync = true\n"
        pushed = self.store.queue_file_push(
            "handheld-a",
            payload,
            "/sdcard/RetroArch/config/retroarch.cfg",
            backup=True,
            origin_host="workstation-a",
        )
        jid = pushed["job"]["id"]
        box = self.store.inbox("handheld-a")
        self.assertEqual(len(box["file_jobs"]), 1)
        self.assertEqual(box["file_jobs"][0]["id"], jid)
        job_meta, blob = self.store.get_file_job_blob(jid)
        self.assertEqual(blob.read_bytes(), payload)
        self.assertEqual(job_meta["sha256"], hashlib.sha256(payload).hexdigest())

        done = self.store.complete_file_job(
            "handheld-a",
            jid,
            status="completed",
            backup_path="/sdcard/RetroArch/config/retroarch.cfg.bak.1",
        )
        self.assertEqual(done["job"]["status"], "completed")
        self.assertEqual(self.store.inbox("handheld-a")["file_jobs"], [])

        # Pull job stores returned bytes
        pulled = self.store.queue_file_pull("handheld-a", "/sdcard/RetroArch/config/retroarch.cfg")
        pjid = pulled["job"]["id"]
        self.store.complete_file_job("handheld-a", pjid, status="completed", pulled_bytes=b"pulled=1\n")
        _, pblob = self.store.get_file_job_blob(pjid)
        self.assertEqual(pblob.read_bytes(), b"pulled=1\n")

    def test_rejects_path_traversal_and_invalid_caps(self):
        with self.assertRaises(ValueError):
            self.store.queue_file_push("handheld-a", b"x", "/sdcard/../etc/passwd")
        with self.assertRaises(ValueError):
            self.store.heartbeat("handheld-a", {"capabilities": ["root_shell"]})

    def test_operator_approval_can_register_new_android_host(self):
        from switchyard.auth import Auth, AuthError, Identity, bearer_sha256, registry_hosts_of

        svc = Service(EXAMPLE_CATALOG, state_dir=self.root / "svc-state")
        auth = Auth(
            svc.state_dir,
            registry_hosts=registry_hosts_of(svc),
            register_android_host=svc.ensure_android_host,
        )
        bearer = "sy1_" + "A" * 43
        enr = auth.create_enrollment(
            {
                "name": "My Phone [node:my-phone]",
                "user": "android",
                "scope": "lease",
                "hosts": ["my-phone"],
                "key_sha256": bearer_sha256(bearer),
                "client": "switchyard-android/0.2.0",
            },
            source_address="192.0.2.5",
            leaf_sha256="a" * 64,
            base_url="https://switchyard.example.lan:8712",
        )
        # Without register_android, unknown host fails
        with self.assertRaises(ValueError):
            auth.approve(enr["id"], Identity("operator", username="op"))
        # Non-operator cannot register hosts
        with self.assertRaises(AuthError):
            auth.approve(enr["id"], Identity("local"), register_android=True)
        # Operator with register_android=True registers the host cleanly and issues the key
        key = auth.approve(enr["id"], Identity("operator", username="op"), register_android=True)
        self.assertEqual(key["scope"], "lease")
        self.assertEqual(key["hosts"], ["my-phone"])
        registered = next((h for h in svc.hosts()["hosts"] if h["id"] == "my-phone"), None)
        self.assertIsNotNone(registered)
        self.assertEqual(registered["platform"], "android")
        self.assertEqual(registered["name"], "My Phone")


if __name__ == "__main__":
    unittest.main()
