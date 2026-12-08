"""Tests for Switchyard's unified USB + Wireless ADB bridge, fleet coordinator, leases, HTTP/MCP/CLI."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from switchyard import android_bridge, android_fleet
from switchyard.android_bridge import AdbRunner, BridgeError
from switchyard.android_fleet import AndroidFleetManager, AndroidLeaseError, load_config
from switchyard.core import Service
from switchyard.leases import LeaseBusy


EXAMPLE_CATALOG = Path(__file__).resolve().parents[1] / "catalogs" / "example.json"
EXAMPLE_ANDROID = Path(__file__).resolve().parents[1] / "catalogs" / "example.android.json"


class BridgeParserAndResolverTests(unittest.TestCase):
    def test_parse_devices_handles_non_utf8_and_wireless_and_question_serial(self):
        raw = (
            b"List of devices attached\n"
            b"SERUSB01               device usb:1-4.2.2 product:kalama model:Handheld_A device:kalama transport_id:6\n"
            b"BADBYTES01             device usb:1-4.4.4 product:\xffB model:__B device:\xffB transport_id:3\n"
            b"?                      device usb:1-4.1.1 transport_id:9\n"
            b"192.0.2.50:36359       device product:sun model:Duo_A device:sun transport_id:12\n"
        )
        rows = android_bridge.parse_devices_output(raw)
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["kind"], "usb")
        self.assertEqual(rows[0]["inferred_serial"], "SERUSB01")
        self.assertEqual(rows[1]["inferred_serial"], "BADBYTES01")
        self.assertEqual(rows[2]["target"], "?")
        self.assertEqual(rows[2]["transport_id"], "9")
        self.assertIsNone(rows[2]["inferred_serial"])
        self.assertEqual(rows[3]["kind"], "wireless")

    def test_parse_mdns_extracts_serial_and_handles_duplicate_suffix(self):
        raw = (
            "List of discovered mdns services\n"
            "adb-DUOSER01-wT8Wmj (2)\t_adb-tls-connect._tcp\t192.0.2.50:40821\n"
            "adb-DUOSER01-wT8Wmj\t_adb-tls-connect._tcp\t192.0.2.50:36359\n"
            "studio-pair\t_adb-tls-pairing._tcp\t192.0.2.50:39001\n"
        )
        svcs = android_bridge.parse_mdns_output(raw)
        self.assertEqual(len(svcs), 3)
        self.assertEqual(svcs[0]["inferred_serial"], "DUOSER01")
        self.assertEqual(svcs[1]["endpoint"], "192.0.2.50:36359")
        self.assertEqual(svcs[2]["service_type"], "_adb-tls-pairing._tcp")

    def test_resolve_prefers_usb_and_verifies_serialno(self):
        calls = []

        def fake_exec(argv, *, timeout, stdin_bytes=None):
            calls.append(argv)
            if argv[1:] == ["devices", "-l"]:
                return 0, (
                    b"List of devices attached\n"
                    b"SERUSB01 device usb:1-2 model:TestA transport_id:2\n"
                    b"192.0.2.10:5555 device model:TestA transport_id:5\n"
                ), b""
            if argv[1:] == ["-s", "SERUSB01", "shell", "getprop", "ro.serialno"]:
                return 0, b"SERUSB01\n", b""
            raise AssertionError(f"Unexpected adb call: {argv}")

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        resolved = runner.resolve_transport("SERUSB01", allow_wireless=True)
        self.assertEqual(resolved["kind"], "usb")
        self.assertEqual(resolved["target"], "SERUSB01")
        self.assertEqual(resolved["verified_serial"], "SERUSB01")

    def test_resolve_fails_closed_on_identity_mismatch(self):
        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["devices", "-l"]:
                return 0, b"List of devices attached\nSERUSB01 device usb:1-2 transport_id:2\n", b""
            if argv[1:] == ["-s", "SERUSB01", "shell", "getprop", "ro.serialno"]:
                return 0, b"WRONG_SERIAL\n", b""
            raise AssertionError(f"Unexpected adb call: {argv}")

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        with self.assertRaises(BridgeError) as ctx:
            runner.resolve_transport("SERUSB01")
        self.assertEqual(ctx.exception.code, "identity_mismatch")

    def test_resolve_auto_connects_mdns_wireless_device(self):
        connected = {"done": False}

        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["devices", "-l"]:
                if not connected["done"]:
                    return 0, b"List of devices attached\n", b""
                return 0, b"List of devices attached\n192.0.2.50:36359 device transport_id:8\n", b""
            if argv[1:] == ["mdns", "services"]:
                return 0, b"adb-DUOSER01-abc123\t_adb-tls-connect._tcp\t192.0.2.50:36359\n", b""
            if argv[1:] == ["connect", "192.0.2.50:36359"]:
                connected["done"] = True
                return 0, b"connected to 192.0.2.50:36359\n", b""
            if argv[1:] == ["-s", "192.0.2.50:36359", "shell", "getprop", "ro.serialno"]:
                return 0, b"DUOSER01\n", b""
            raise AssertionError(f"Unexpected adb call: {argv}")

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        resolved = runner.resolve_transport("DUOSER01", allow_wireless=True)
        self.assertEqual(resolved["kind"], "wireless")
        self.assertEqual(resolved["target"], "192.0.2.50:36359")

    def test_resolve_question_serial_uses_transport_id(self):
        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["devices", "-l"]:
                return 0, b"List of devices attached\n? device usb:1-3 transport_id:9\n", b""
            if argv[1:] == ["-t", "9", "shell", "getprop", "ro.serialno"]:
                return 0, b"CLASSIC99\n", b""
            raise AssertionError(f"Unexpected adb call: {argv}")

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        resolved = runner.resolve_transport("CLASSIC99", allow_wireless=False)
        self.assertEqual(resolved["target"], "?")
        self.assertEqual(resolved["transport_id"], "9")

    def test_op_install_streams_verifies_sha256_and_cleans_tempfile(self):
        seen_tmp = []
        apk_data = b"PK\x03\x04fake-apk-bytes"
        apk_sha = hashlib.sha256(apk_data).hexdigest()

        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["devices", "-l"]:
                return 0, b"List of devices attached\nSER01 device usb:1-1 transport_id:1\n", b""
            if argv[1:] == ["-s", "SER01", "shell", "getprop", "ro.serialno"]:
                return 0, b"SER01\n", b""
            if argv[1:4] == ["-s", "SER01", "install"]:
                tmp = Path(argv[-1])
                seen_tmp.append(tmp)
                self.assertTrue(tmp.is_file())
                self.assertEqual(tmp.read_bytes(), apk_data)
                return 0, b"Performing Streamed Install\nSuccess\n", b""
            raise AssertionError(f"Unexpected adb call: {argv}")

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        res, binary = android_bridge.dispatch(
            {
                "op": "install",
                "serial": "SER01",
                "payload_bytes": len(apk_data),
                "expected_sha256": apk_sha,
                "replace": True,
                "grant": True,
            },
            stdin_stream=io.BytesIO(apk_data),
            runner=runner,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["sha256"], apk_sha)
        self.assertEqual(binary, b"")
        self.assertEqual(len(seen_tmp), 1)
        self.assertFalse(seen_tmp[0].exists(), "Temp APK file must be deleted after install")

    def test_op_pair_validates_inputs(self):
        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["pair", "192.0.2.50:39001", "123456"]:
                return 0, b"Successfully paired to 192.0.2.50:39001\n", b""
            if argv[1:] == ["mdns", "services"]:
                return 0, b"", b""
            raise AssertionError(f"Unexpected adb call: {argv}")

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        res, _ = android_bridge.dispatch(
            {"op": "pair", "address": "192.0.2.50:39001", "code": "123456"},
            runner=runner,
        )
        self.assertTrue(res["ok"])
        with self.assertRaises(BridgeError):
            android_bridge.dispatch({"op": "pair", "address": "192.0.2.50:39001", "code": "abc"}, runner=runner)


class AndroidFleetCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.catalog_path = self.root / "lab.json"
        catalog = json.loads(EXAMPLE_CATALOG.read_text(encoding="utf-8"))
        # Add an android handheld device to the temporary catalog
        catalog["devices"].append({
            "id": "handheld-a",
            "name": "Handheld A",
            "platform": "android",
            "architecture": "aarch64",
            "capabilities": ["android"],
            "provenance": "Test catalog",
            "notes": "Test Android handheld",
            "access": "declared-only",
            "observed_at": None,
        })
        self.catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
        self.android_cfg_path = self.root / "lab.android.json"
        self.android_cfg_path.write_text(json.dumps({
            "schema_version": 1,
            "bridges": [{"host_id": "workstation-a", "adb_path": "/fake/adb", "default": True}],
            "devices": [{
                "device_id": "handheld-a",
                "serial": "SERHAND01",
                "bridge_host": "workstation-a",
                "allow_wireless": True,
                "tags": ["handheld", "daily"],
                "sync_roots": ["/sdcard/RetroArch/config"],
            }],
        }), encoding="utf-8")
        self.state_dir = self.root / "state"
        self.service = Service(self.catalog_path, state_dir=self.state_dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_example_android_config_validates(self):
        cfg = load_config(EXAMPLE_ANDROID)
        self.assertEqual(cfg["schema_version"], 1)
        self.assertEqual(cfg["default_bridge"], "workstation-1")
        self.assertEqual(len(cfg["devices"]), 1)

    def test_device_lease_enforced_without_locking_bridge_host(self):
        observed_locks = []

        def fake_bridge(bridge, req, payload=b"", *, timeout=60.0):
            # Capture lock states mid-operation to prove handheld-a is locked and bridge host is NOT
            locks = {row["device"]: row["state"] for row in self.service.device_locks()["ledgers"]}
            observed_locks.append(locks)
            return {
                "ok": True,
                "exit_code": 0,
                "stdout": "hello\n",
                "stderr": "",
                "truncated": False,
                "elapsed_seconds": 0.01,
                "transport": "SERHAND01",
                "transport_kind": "usb",
                "serial": "SERHAND01",
            }, b""

        mgr = AndroidFleetManager(self.service, load_config(self.android_cfg_path), bridge_exec=fake_bridge)
        res = mgr.shell("handheld-a", argv=["echo", "hello"], owner="test-agent")
        self.assertEqual(res["stdout"], "hello\n")
        self.assertEqual(observed_locks[0].get("HANDHELDA"), "held")
        self.assertNotEqual(observed_locks[0].get("WORKSTATIONA"), "held")
        # After shell returns, handheld-a lease must be released
        after = {row["device"]: row["state"] for row in self.service.device_locks()["ledgers"]}
        self.assertEqual(after.get("HANDHELDA"), "free")

    def test_busy_device_blocks_without_matching_lease_id(self):
        held = self.service.agent_leases().hold("handheld-a", owner="other-agent", scope="busy work", ttl=120, detached=True, strict=False)
        mgr = AndroidFleetManager(self.service, load_config(self.android_cfg_path), bridge_exec=lambda *a, **k: ({"ok": True}, b""))
        try:
            with self.assertRaises(LeaseBusy):
                mgr.shell("handheld-a", argv=["id"], owner="second-agent")
            with self.assertRaises(AndroidLeaseError):
                mgr.shell("handheld-a", argv=["id"], lease_id="deadbeef12345678")
            # Matching active lease_id succeeds
            res = mgr.shell("handheld-a", argv=["id"], lease_id=held["lease_id"])
            self.assertTrue(res["ok"])
        finally:
            self.service.agent_leases().release(held["lease_id"])

    def test_sync_transfers_only_changed_and_new_files_with_backup(self):
        local_dir = self.root / "cfg"
        local_dir.mkdir()
        (local_dir / "same.cfg").write_text("unchanged=1\n", encoding="utf-8")
        (local_dir / "changed.cfg").write_text("new_val=2\n", encoding="utf-8")
        (local_dir / "added.cfg").write_text("added=3\n", encoding="utf-8")
        same_hash = hashlib.sha256(b"unchanged=1\n").hexdigest()
        old_hash = hashlib.sha256(b"old_val=0\n").hexdigest()

        pushed = []
        deleted = []

        def fake_bridge(bridge, req, payload=b"", *, timeout=60.0):
            op = req["op"]
            if op == "sync_stat":
                return {
                    "ok": True,
                    "serial": "SERHAND01",
                    "transport": "SERHAND01",
                    "transport_kind": "usb",
                    "exists": True,
                    "files": {
                        "/sdcard/RetroArch/config/same.cfg": {"sha256": same_hash, "size_bytes": 12},
                        "/sdcard/RetroArch/config/changed.cfg": {"sha256": old_hash, "size_bytes": 10},
                        "/sdcard/RetroArch/config/extra.cfg": {"sha256": old_hash, "size_bytes": 10},
                    },
                }, b""
            if op == "push":
                pushed.append((req["remote_path"], req["backup"], payload))
                bak = f"{req['remote_path']}.bak.test" if req["backup"] else None
                return {"ok": True, "backup_path": bak, "remote_path": req["remote_path"]}, b""
            if op == "delete_remote":
                deleted.extend(req["remote_paths"])
                return {"ok": True, "deleted": req["remote_paths"]}, b""
            raise AssertionError(f"Unexpected op: {op}")

        mgr = AndroidFleetManager(self.service, load_config(self.android_cfg_path), bridge_exec=fake_bridge)
        dry = mgr.sync("handheld-a", local_dir, "/sdcard/RetroArch/config", dry_run=True, backup=True, delete=True)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["unchanged_count"], 1)
        self.assertEqual(dry["created"], ["/sdcard/RetroArch/config/added.cfg"])
        self.assertEqual(dry["updated"], ["/sdcard/RetroArch/config/changed.cfg"])
        self.assertEqual(dry["deleted"], ["/sdcard/RetroArch/config/extra.cfg"])
        self.assertEqual(pushed, [])

        applied = mgr.sync("handheld-a", local_dir, "/sdcard/RetroArch/config", dry_run=False, backup=True, delete=True)
        self.assertFalse(applied["dry_run"])
        self.assertEqual([p[0] for p in pushed], [
            "/sdcard/RetroArch/config/added.cfg",
            "/sdcard/RetroArch/config/changed.cfg",
        ])
        # Backup only requested for updated file, not brand-new created file
        self.assertEqual(pushed[0][1], False)
        self.assertEqual(pushed[1][1], True)
        self.assertEqual(applied["backups"], ["/sdcard/RetroArch/config/changed.cfg.bak.test"])
        self.assertEqual(deleted, ["/sdcard/RetroArch/config/extra.cfg"])

    def test_screenshot_publishes_directly_to_artifacts(self):
        fake_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

        def fake_bridge(bridge, req, payload=b"", *, timeout=60.0):
            self.assertEqual(req["op"], "screenshot")
            return {
                "ok": True,
                "serial": "SERHAND01",
                "transport": "SERHAND01",
                "transport_kind": "usb",
                "content_type": "image/png",
                "sha256": hashlib.sha256(fake_png).hexdigest(),
                "size_bytes": len(fake_png),
                "elapsed_seconds": 0.2,
            }, fake_png

        mgr = AndroidFleetManager(self.service, load_config(self.android_cfg_path), bridge_exec=fake_bridge)
        meta, png = mgr.screenshot("handheld-a", publish_artifact=True, project="test-shots", slug="snap-1")
        self.assertEqual(png, fake_png)
        self.assertEqual(meta["artifact"]["id"], "test-shots--snap-1")
        fetched = self.service.artifacts().get("test-shots--snap-1")
        self.assertEqual(fetched["size_bytes"], len(fake_png))

    def test_mcp_exposes_all_android_tools(self):
        from switchyard.mcp_server import REMOTE_TOOLS, create_mcp
        for tool in ("android_devices", "android_pair", "android_install", "android_push",
                     "android_pull", "android_sync", "android_shell", "android_screenshot"):
            self.assertIn(tool, REMOTE_TOOLS)
        mcp = create_mcp(self.catalog_path, state_dir=self.state_dir, origin_host="handheld-a")
        names = set(mcp._tool_manager._tools.keys())
        self.assertIn("android_devices", names)
        self.assertIn("android_install", names)
        self.assertIn("android_sync", names)


if __name__ == "__main__":
    unittest.main()
