"""Unit tests for Phase 3 Android Workbench: bridge ops, scoped ADB proxy, and Web Desk API routes."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch

from switchyard import android_bridge
from switchyard.android_bridge import AdbRunner, BridgeError
from switchyard.android_fleet import AndroidFleetManager, load_config
from switchyard.android_proxy import (
    ScopedAdbProxy,
    read_adb_packet,
    read_adb_status,
    write_adb_fail,
    write_adb_okay,
    write_adb_packet,
)
from switchyard.core import Service
from switchyard.web import create_server


def _minimal_png(width: int = 1920, height: int = 1080) -> bytes:
    """Minimal PNG header with valid IHDR dimensions for tests."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"


SAMPLE_DUAL_DISPLAYS = """Displays:
  Display id 0: DisplayInfo{"Built-in Screen", displayId 0", real 1920 x 1080, rotation 1, state ON, uniqueId "local:1000000000000000001"}
  Display id 4: DisplayInfo{"Screen-2", displayId 4", real 1240 x 1080, rotation 1, state ON, uniqueId "local:1000000000000000002"}
"""


class BridgeWorkbenchTests(unittest.TestCase):
    def test_parse_dual_displays_and_screenshot_display_resolution(self):
        parsed = android_bridge.parse_displays_output(SAMPLE_DUAL_DISPLAYS)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["display_id"], 0)
        self.assertEqual(parsed[0]["physical_id"], "1000000000000000001")
        self.assertEqual((parsed[0]["width"], parsed[0]["height"]), (1920, 1080))
        self.assertEqual(parsed[1]["display_id"], 4)
        self.assertEqual(parsed[1]["physical_id"], "1000000000000000002")
        self.assertEqual(parsed[1]["name"], "Screen-2")

        calls: list[list[str]] = []

        def fake_exec(argv, *, timeout, stdin_bytes=None):
            calls.append(argv)
            if argv[1:] == ["devices", "-l"]:
                return 0, b"List of devices attached\nTESTSER1 device usb:1-1 model:Handheld transport_id:7\n", b""
            if argv[-2:] == ["getprop", "ro.serialno"]:
                return 0, b"TESTSER1\n", b""
            if argv[-1] == "cmd display get-displays":
                return 0, SAMPLE_DUAL_DISPLAYS.encode("utf-8"), b""
            if argv[-1] == "dumpsys SurfaceFlinger --display-id":
                return 0, b"", b""
            if "screencap" in argv:
                return 0, _minimal_png(1240, 1080), b""
            return 1, b"", b"unexpected"

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        res, png = android_bridge.op_screenshot(runner, {"serial": "TESTSER1", "display_id": 4})
        self.assertEqual(res["width"], 1240)
        self.assertEqual(res["height"], 1080)
        self.assertEqual(res["physical_id"], "1000000000000000002")
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        screencap_call = [c for c in calls if "screencap" in c][0]
        self.assertEqual(screencap_call[-4:], ["screencap", "-d", "1000000000000000002", "-p"])

    def test_mdns_connect_skips_stale_refused_port(self):
        connected = {"live": False}

        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["devices", "-l"]:
                if connected["live"]:
                    return 0, b"List of devices attached\n10.0.0.50:40821 device model:Duo transport_id:9\n", b""
                return 0, b"List of devices attached\n", b""
            if argv[1:] == ["mdns", "services"]:
                return 0, (
                    b"List of discovered mdns services\n"
                    b"adb-WIFISER1-abc\t_adb-tls-connect._tcp\t10.0.0.50:36359\n"
                    b"adb-WIFISER1-abc\t_adb-tls-connect._tcp\t10.0.0.50:40821\n"
                ), b""
            if argv[1:] == ["connect", "10.0.0.50:36359"]:
                # Real adb returns exit code 0 even on refused connect!
                return 0, b"failed to connect to '10.0.0.50:36359': Connection refused\n", b""
            if argv[1:] == ["connect", "10.0.0.50:40821"]:
                connected["live"] = True
                return 0, b"connected to 10.0.0.50:40821\n", b""
            if argv[-2:] == ["getprop", "ro.serialno"]:
                return 0, b"WIFISER1\n", b""
            return 1, b"", b"unexpected"

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        transport = runner.resolve_transport("WIFISER1", allow_wireless=True)
        self.assertEqual(transport["target"], "10.0.0.50:40821")
        self.assertEqual(transport["verified_serial"], "WIFISER1")

    def test_op_input_validation_and_commands(self):
        cmds: list[str] = []

        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["devices", "-l"]:
                return 0, b"List of devices attached\nTESTSER1 device usb:1-1 transport_id:2\n", b""
            if argv[-2:] == ["getprop", "ro.serialno"]:
                return 0, b"TESTSER1\n", b""
            if "shell" in argv:
                cmds.append(argv[-1])
                return 0, b"", b""
            return 1, b"", b"unexpected"

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        android_bridge.op_input(runner, {"serial": "TESTSER1", "action": "tap", "x": 100, "y": 200, "display_id": 4})
        android_bridge.op_input(runner, {"serial": "TESTSER1", "action": "swipe", "x1": 10, "y1": 20, "x2": 300, "y2": 400, "duration_ms": 300})
        android_bridge.op_input(runner, {"serial": "TESTSER1", "action": "keyevent", "keycode": "back"})
        android_bridge.op_input(runner, {"serial": "TESTSER1", "action": "text", "text": "hello world"})
        self.assertEqual(cmds[0], "input -d 4 tap 100 200")
        self.assertEqual(cmds[1], "input swipe 10 20 300 400 300")
        self.assertEqual(cmds[2], "input keyevent KEYCODE_BACK")
        self.assertEqual(cmds[3], "input text hello%sworld")

        with self.assertRaises(BridgeError):
            android_bridge.op_input(runner, {"serial": "TESTSER1", "action": "keyevent", "keycode": "EVIL_CMD;rm"})
        with self.assertRaises(BridgeError):
            android_bridge.op_input(runner, {"serial": "TESTSER1", "action": "text", "text": "bad\nline"})

    def test_op_ls_and_file_op_safety_guards(self):
        shell_cmds: list[str] = []

        def fake_exec(argv, *, timeout, stdin_bytes=None):
            if argv[1:] == ["devices", "-l"]:
                return 0, b"List of devices attached\nTESTSER1 device usb:1-1 transport_id:2\n", b""
            if argv[-2:] == ["getprop", "ro.serialno"]:
                return 0, b"TESTSER1\n", b""
            if "shell" in argv:
                shell_cmds.append(argv[-1])
                if "printf 'REAL" in argv[-1]:
                    return 0, (
                        b"REAL\t/storage/emulated/0\n"
                        b"ENTRY\tfile\t2048\t1700000000\t-rw-rw----\tnotes.txt\n"
                        b"ENTRY\tdir\t4096\t1700000100\tdrwxrwx---\tDownload\n"
                    ), b""
                return 0, b"", b""
            return 1, b"", b"unexpected"

        runner = AdbRunner("/fake/adb", exec_fn=fake_exec)
        res, _ = android_bridge.op_ls(runner, {"serial": "TESTSER1", "remote_path": "/sdcard"})
        self.assertEqual(res["resolved_path"], "/storage/emulated/0")
        self.assertEqual([e["name"] for e in res["entries"]], ["Download", "notes.txt"])
        self.assertTrue(res["entries"][0]["is_dir"])

        android_bridge.op_file_op(runner, {"serial": "TESTSER1", "action": "mkdir", "remote_path": "/sdcard/TestDir"})
        android_bridge.op_file_op(runner, {"serial": "TESTSER1", "action": "copy", "src_path": "/sdcard/a.cfg", "dst_path": "/sdcard/b.cfg"})
        android_bridge.op_file_op(runner, {"serial": "TESTSER1", "action": "move", "src_path": "/sdcard/b.cfg", "dst_path": "/sdcard/c.cfg"})
        android_bridge.op_file_op(runner, {"serial": "TESTSER1", "action": "delete", "remote_path": "/sdcard/c.cfg"})
        self.assertIn("mkdir -p -- /sdcard/TestDir", shell_cmds[-4])
        self.assertIn("cp -r -- /sdcard/a.cfg /sdcard/b.cfg", shell_cmds[-3])
        self.assertIn("mv -- /sdcard/b.cfg /sdcard/c.cfg", shell_cmds[-2])
        self.assertIn("rm -f -- /sdcard/c.cfg", shell_cmds[-1])

        for protected in ("/", "/sdcard", "/storage/emulated/0", "/system"):
            with self.assertRaises(BridgeError):
                android_bridge.op_file_op(runner, {"serial": "TESTSER1", "action": "delete", "remote_path": protected, "recursive": True})


class _MockUpstreamAdbServer:
    """Minimal mock upstream ADB smart-socket server with two attached devices."""

    def __init__(self):
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.seen_cmds: list[str] = []
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            cmd = read_adb_packet(conn)
            self.seen_cmds.append(cmd)
            if cmd == "host:version":
                write_adb_okay(conn, "0029")
            elif cmd == "host:devices":
                write_adb_okay(conn, "DEV_ALLOWED\tdevice\nDEV_OTHER\tdevice\n")
            elif cmd in {"host:transport-id:42", "host:transport:DEV_ALLOWED"}:
                write_adb_okay(conn)
                sub = read_adb_packet(conn)
                self.seen_cmds.append(sub)
                if sub == "shell:echo hi":
                    write_adb_okay(conn)
                    conn.sendall(b"hi\n")
                elif sub == "localabstract:scrcpy_test":
                    write_adb_okay(conn)
                    data = conn.recv(64)
                    conn.sendall(b"ECHO:" + data)
                else:
                    write_adb_fail(conn, f"unknown sub {sub}")
            else:
                write_adb_fail(conn, f"unexpected {cmd}")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


class ScopedAdbProxyTests(unittest.TestCase):
    def setUp(self):
        self.upstream = _MockUpstreamAdbServer()
        self.addCleanup(self.upstream.close)
        self.proxy = ScopedAdbProxy(
            verified_serial="DEV_ALLOWED",
            upstream_target="DEV_ALLOWED",
            upstream_transport_id="42",
            connect_upstream=lambda: socket.create_connection(("127.0.0.1", self.upstream.port), timeout=5.0),
            bind_port=0,
            remote_bridge=True,
            device_meta={"model": "TestHandheld"},
        )
        self.proxy.start()
        self.addCleanup(self.proxy.close)

    def _query(self, cmd: str) -> tuple[bool, str]:
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as s:
            write_adb_packet(s, cmd)
            ok, err = read_adb_status(s)
            if not ok:
                return False, err
            return True, read_adb_packet(s)

    def test_isolates_devices_and_blocks_dangerous_commands(self):
        self.assertEqual(self._query("host:version"), (True, "0029"))
        ok, listing = self._query("host:devices")
        self.assertTrue(ok)
        self.assertIn("DEV_ALLOWED", listing)
        self.assertNotIn("DEV_OTHER", listing)

        ok, listing_l = self._query("host:devices-l")
        self.assertTrue(ok)
        self.assertIn("DEV_ALLOWED", listing_l)
        self.assertIn("transport_id:42", listing_l)
        self.assertNotIn("DEV_OTHER", listing_l)

        for blocked in (
            "host:transport:DEV_OTHER",
            "host:tport:serial:DEV_OTHER",
            "host:transport-id:99",
            "host-serial:DEV_OTHER:get-state",
            "host:kill",
            "host:connect:10.0.0.99:5555",
            "host:disconnect:DEV_OTHER",
        ):
            with self.subTest(cmd=blocked):
                with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as s:
                    write_adb_packet(s, blocked)
                    ok, _ = read_adb_status(s)
                    self.assertFalse(ok)

    def test_allows_scoped_shell_rejects_remote_reverse_and_tunnels_local_forward(self):
        # 1. Scoped shell works
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as s:
            write_adb_packet(s, "host:transport:DEV_ALLOWED")
            self.assertEqual(read_adb_status(s), (True, ""))
            write_adb_packet(s, "shell:echo hi")
            self.assertEqual(read_adb_status(s), (True, ""))
            self.assertEqual(s.recv(16), b"hi\n")

        # 2. Remote reverse is cleanly rejected so scrcpy falls back to forward
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as s:
            write_adb_packet(s, "host:transport:DEV_ALLOWED")
            self.assertEqual(read_adb_status(s), (True, ""))
            write_adb_packet(s, "reverse:forward:localabstract:scrcpy;tcp:27183")
            ok, msg = read_adb_status(s)
            self.assertFalse(ok)
            self.assertIn("reverse", msg.lower())

        # 3. Local forward binds on 127.0.0.1 and tunnels through scoped upstream transport
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as s:
            write_adb_packet(s, "host-serial:DEV_ALLOWED:forward:tcp:0;localabstract:scrcpy_test")
            self.assertEqual(read_adb_status(s), (True, ""))
            self.assertEqual(read_adb_status(s), (True, ""))
            fwd_port = int(read_adb_packet(s))
            self.assertGreater(fwd_port, 0)

        with socket.create_connection(("127.0.0.1", fwd_port), timeout=5.0) as tunnel:
            tunnel.sendall(b"FRAME")
            self.assertEqual(tunnel.recv(16), b"ECHO:FRAME")

        # 4. Killforward tears it down cleanly
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5.0) as s:
            write_adb_packet(s, f"host-serial:DEV_ALLOWED:killforward:tcp:{fwd_port}")
            self.assertEqual(read_adb_status(s), (True, ""))
            self.assertEqual(read_adb_status(s), (True, ""))


class WorkbenchHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        example = Path(__file__).resolve().parents[1] / "catalogs" / "example.json"
        catalog_data = json.loads(example.read_text(encoding="utf-8"))
        bridge_id = catalog_data["devices"][0]["id"]
        catalog_data["devices"].append({
            "id": "handheld1",
            "name": "Test Dual Handheld",
            "platform": "android",
            "architecture": "aarch64",
            "capabilities": ["android"],
            "provenance": "Test catalog",
            "notes": "Dual screen test handheld",
            "access": "declared-only",
            "observed_at": None,
        })
        catalog = root / "fleet.json"
        catalog.write_text(json.dumps(catalog_data), encoding="utf-8")
        android_cfg = root / "fleet.android.json"
        android_cfg.write_text(json.dumps({
            "schema_version": 1,
            "bridges": [{"host_id": bridge_id, "local": True, "default": True}],
            "devices": [{
                "device_id": "handheld1",
                "name": "Test Dual Handheld",
                "serial": "SER123",
                "bridge_host": bridge_id,
                "sync_roots": ["/sdcard/RetroArch"],
            }],
        }), encoding="utf-8")

        self.bridge_calls: list[tuple[dict, bytes]] = []

        def fake_bridge_exec(mgr_self, bridge, req, payload=b"", *, timeout=180.0):
            self.bridge_calls.append((req, payload))
            op = req["op"]
            if op == "devices":
                return {
                    "ok": True, "adb_bin": "/fake/adb",
                    "transports": [{"target": "SER123", "state": "device", "kind": "usb", "transport_id": "3", "verified_serial": "SER123"}],
                    "mdns_services": [],
                }, b""
            if op == "displays":
                return {
                    "ok": True, "serial": "SER123", "transport": "SER123", "transport_kind": "usb",
                    "displays": [
                        {"display_id": 0, "physical_id": "111", "name": "Top", "width": 1920, "height": 1080},
                        {"display_id": 4, "physical_id": "222", "name": "Bottom", "width": 1240, "height": 1080},
                    ],
                }, b""
            if op == "screenshot":
                png = _minimal_png(1240, 1080)
                return {
                    "ok": True, "serial": "SER123", "transport": "SER123", "transport_kind": "usb",
                    "content_type": "image/png", "width": 1240, "height": 1080,
                    "display_id": req.get("display_id", 0), "physical_id": req.get("physical_id"),
                    "sha256": "0" * 64, "size_bytes": len(png), "elapsed_seconds": 0.12,
                }, png
            if op == "input":
                if req.get("keycode") == "BADKEY":
                    raise BridgeError("Unsupported keyevent", code="invalid_argument")
                return {"ok": True, "action": req["action"], "serial": "SER123"}, b""
            if op == "ls":
                return {
                    "ok": True, "serial": "SER123", "path": req["remote_path"], "resolved_path": req["remote_path"],
                    "entries": [{"name": "cfg.ini", "path": "/sdcard/cfg.ini", "is_dir": False, "size_bytes": 12, "mtime": 1700000000, "permissions": "-rw-rw----"}],
                    "truncated": False,
                }, b""
            if op == "pull":
                return {"ok": True, "serial": "SER123", "sha256": "a" * 64, "size_bytes": 5}, b"hello"
            if op == "push":
                return {"ok": True, "serial": "SER123", "remote_path": req["remote_path"], "size_bytes": len(payload), "sha256": req["expected_sha256"]}, b""
            if op == "file_op":
                return {"ok": True, "action": req["action"], "serial": "SER123"}, b""
            if op == "install":
                return {"ok": True, "serial": "SER123", "size_bytes": len(payload), "sha256": req["expected_sha256"], "elapsed_seconds": 0.5}, b""
            raise BridgeError(f"unexpected op {op}")

        patcher = patch.object(AndroidFleetManager, "_default_bridge_exec", fake_bridge_exec)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = create_server(catalog, port=0, state_dir=root / "state")
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.port = self.server.server_address[1]

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()

    def _req(self, method: str, path: str, body: bytes | str | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}", **(headers or {})}
        if isinstance(body, str):
            body = body.encode("utf-8")
        if body is not None:
            hdrs.setdefault("Content-Length", str(len(body)))
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, raw, resp_hdrs

    def test_end_to_end_workbench_http_routes(self):
        # 1. Devices with ?probe=1
        st, raw, _ = self._req("GET", "/api/android/devices?probe=1")
        self.assertEqual(st, 200)
        devs = json.loads(raw)["devices"]
        self.assertEqual(devs[0]["name"], "Test Dual Handheld")

        # 2. Hold, renew, use, and release workbench lease
        st, raw, _ = self._req("POST", "/api/android/devices/handheld1/lease",
                               json.dumps({"action": "hold", "ttl_seconds": 120}),
                               {"Content-Type": "application/json"})
        self.assertEqual(st, 200)
        lease_id = json.loads(raw)["lease_id"]

        st, _, _ = self._req("POST", "/api/android/devices/handheld1/lease",
                             json.dumps({"action": "renew", "lease_id": lease_id, "ttl_seconds": 180}),
                             {"Content-Type": "application/json"})
        self.assertEqual(st, 200)

        # 3. Displays & Frame PNG
        st, raw, _ = self._req("GET", f"/api/android/devices/handheld1/displays?lease_id={lease_id}")
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(raw)["displays"]), 2)

        st, raw, hdrs = self._req("GET", f"/api/android/devices/handheld1/frame?display=4&physical_id=222&lease_id={lease_id}")
        self.assertEqual(st, 200)
        self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(hdrs.get("X-Screen-Width"), "1240")
        self.assertEqual(hdrs.get("X-Screen-Height"), "1080")

        # 4. Input tap + bad keyevent rejection
        st, _, _ = self._req("POST", "/api/android/devices/handheld1/input",
                             json.dumps({"action": "tap", "x": 50, "y": 60, "display_id": 4, "lease_id": lease_id}),
                             {"Content-Type": "application/json"})
        self.assertEqual(st, 200)
        st, _, _ = self._req("POST", "/api/android/devices/handheld1/input",
                             json.dumps({"action": "keyevent", "keycode": "BADKEY", "lease_id": lease_id}),
                             {"Content-Type": "application/json"})
        self.assertEqual(st, 400)

        # 5. File browse, download, raw binary upload, and copy/mkdir
        st, raw, _ = self._req("GET", f"/api/android/devices/handheld1/files?path=/sdcard&lease_id={lease_id}")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["entries"][0]["name"], "cfg.ini")

        st, raw, hdrs = self._req("GET", f"/api/android/devices/handheld1/files/download?path=/sdcard/cfg.ini&lease_id={lease_id}")
        self.assertEqual(st, 200)
        self.assertEqual(raw, b"hello")
        self.assertIn('filename="cfg.ini"', hdrs.get("Content-Disposition", ""))

        # Wrong content-type rejected with 415
        st, _, _ = self._req("POST", f"/api/android/devices/handheld1/files/upload?path=/sdcard/new.ini&lease_id={lease_id}",
                             b"abc", {"Content-Type": "application/json"})
        self.assertEqual(st, 415)

        st, raw, _ = self._req("POST", f"/api/android/devices/handheld1/files/upload?path=/sdcard/new.ini&backup=1&lease_id={lease_id}",
                             b"hello-upload", {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["size_bytes"], 12)

        st, _, _ = self._req("POST", "/api/android/devices/handheld1/files/op",
                             json.dumps({"action": "copy", "src_path": "/sdcard/new.ini", "dst_path": "/sdcard/new2.ini", "lease_id": lease_id}),
                             {"Content-Type": "application/json"})
        self.assertEqual(st, 200)

        # 6. Direct ADB APK install (raw binary)
        st, raw, _ = self._req("POST", f"/api/android/devices/handheld1/install?replace=1&lease_id={lease_id}",
                             b"PK\x03\x04fakeapk", {"Content-Type": "application/vnd.android.package-archive"})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["size_bytes"], 11)

        # 7. Stage APK to Deploy Inbox + list + delete
        st, raw, _ = self._req("POST", "/api/android/apks/stage?filename=demo.apk&targets=handheld1&label=Demo&version=1.0",
                             b"PK\x03\x04stagedapk", {"Content-Type": "application/vnd.android.package-archive"})
        self.assertEqual(st, 201)
        apk_id = json.loads(raw)["apk"]["id"]

        st, raw, _ = self._req("GET", "/api/android/apks")
        self.assertEqual(st, 200)
        self.assertTrue(any(a["id"] == apk_id for a in json.loads(raw)["apks"]))

        st, _, _ = self._req("POST", f"/api/android/apks/{apk_id}/delete", b"", {"Content-Type": "application/json"})
        self.assertEqual(st, 200)

        # 8. Release lease
        st, _, _ = self._req("POST", "/api/android/devices/handheld1/lease",
                             json.dumps({"action": "release", "lease_id": lease_id}),
                             {"Content-Type": "application/json"})
        self.assertEqual(st, 200)


class RemoteClientAndroidTests(unittest.TestCase):
    def test_switchyard_remote_android_local_file_paths(self):
        import importlib.machinery
        import importlib.util
        import types

        remote_path = Path(__file__).resolve().parents[1] / "tools" / "switchyard-remote"
        loader = importlib.machinery.SourceFileLoader("switchyard_remote_mod", str(remote_path))
        spec = importlib.util.spec_from_loader("switchyard_remote_mod", loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        cfg = {
            "control": "operator@192.0.2.5",
            "switchyard": "/home/operator/.local/bin/switchyard",
            "mcp": "/home/operator/.local/bin/switchyard-mcp-remote",
            "host_id": "remote-a",
        }
        seen: list[tuple[list[str], bytes | None]] = []

        def fake_run(argv, *, input=None, stdout=None, stdin=None, **kwargs):
            seen.append((argv, input))
            return types.SimpleNamespace(returncode=0, stdout=b"PULLED_BYTES")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local_cfg = root / "retroarch.cfg"
            local_cfg.write_bytes(b"video_driver = vulkan\n")
            local_apk = root / "app.apk"
            local_apk.write_bytes(b"PK\x03\x04testapk")
            pulled_out = root / "sub" / "out.cfg"

            with patch.object(mod.subprocess, "run", side_effect=fake_run):
                self.assertEqual(mod.android_cmd(cfg, ["push", "handheld1", str(local_cfg), "/sdcard/retroarch.cfg", "--backup"]), 0)
                self.assertEqual(seen[-1][1], b"video_driver = vulkan\n")
                self.assertEqual(mod.android_cmd(cfg, ["install", "handheld1", str(local_apk)]), 0)
                self.assertEqual(seen[-1][1], b"PK\x03\x04testapk")
                self.assertEqual(mod.android_cmd(cfg, ["pull", "handheld1", "/sdcard/retroarch.cfg", str(pulled_out)]), 0)
                self.assertEqual(pulled_out.read_bytes(), b"PULLED_BYTES")
                self.assertEqual(mod.android_cmd(cfg, ["stage-apk", str(local_apk), "--target", "handheld1"]), 0)
                self.assertEqual(mod.android_cmd(cfg, ["node-push", "handheld1", str(local_cfg), "/sdcard/retroarch.cfg"]), 0)
                self.assertEqual(mod.android_cmd(cfg, ["displays", "handheld1"]), 0)
                self.assertEqual(mod.android_cmd(cfg, ["ls", "handheld1", "/sdcard"]), 0)


if __name__ == "__main__":
    unittest.main()
