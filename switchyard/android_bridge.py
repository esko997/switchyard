"""Switchyard ADB bridge: unified USB + Wireless ADB transport resolver and executor.

Pure Python standard library so Switchyard can run it either locally or streamed
directly over pinned SSH to any bridge host owning a USB hub / SDK ADB server.
Never falls back to `/usr/bin/adb`; always targets the configured SDK `adb`
binary so different ADB client versions never restart the shared server.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MDNS_INSTANCE_RE = re.compile(r"^adb-([A-Za-z0-9._-]+)-[A-Za-z0-9_-]+(?:\s*\(\d+\))?$")
PAIR_ADDR_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}:[0-9]{1,5}$")
PAIR_CODE_RE = re.compile(r"^[0-9]{6}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PHYSICAL_DISPLAY_RE = re.compile(r"^[0-9]{1,32}$")
DISPLAY_LINE_RE = re.compile(r'Display id (\d+):\s+DisplayInfo\{"([^"]*)"')
DISPLAY_REAL_RE = re.compile(r'\breal\s+(\d+)\s*x\s*(\d+)')
DISPLAY_ROT_RE = re.compile(r'\brotation\s+(\d+)')
DISPLAY_STATE_RE = re.compile(r'\bstate\s+([A-Z_]+)')
DISPLAY_UID_RE = re.compile(r'\buniqueId\s+"local:(\d+)"')
SF_DISPLAY_RE = re.compile(r'^Display\s+(\d+)\s+\(HWC display\s+(\d+)\)')
ALLOWED_KEYEVENTS = frozenset({
    "HOME", "BACK", "APP_SWITCH", "WAKEUP", "SLEEP", "POWER",
    "VOLUME_UP", "VOLUME_DOWN", "VOLUME_MUTE",
    "ENTER", "DEL", "FORWARD_DEL", "TAB", "ESCAPE", "SPACE",
    "DPAD_UP", "DPAD_DOWN", "DPAD_LEFT", "DPAD_RIGHT", "DPAD_CENTER",
    "MEDIA_PLAY_PAUSE", "MENU", "SEARCH", "PAGE_UP", "PAGE_DOWN",
})
PROTECTED_DELETE_PATHS = frozenset({
    "/", "/sdcard", "/storage", "/storage/emulated", "/storage/emulated/0",
    "/storage/self", "/storage/self/primary", "/system", "/data", "/vendor",
    "/proc", "/dev", "/sys", "/etc", "/mnt",
})

DEFAULT_ADB_REL = "Android/Sdk/platform-tools/adb"
MAX_APK_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_SHELL_OUTPUT = 256 * 1024


class BridgeError(RuntimeError):
    """Structured error raised by ADB bridge operations."""

    def __init__(self, message: str, *, code: str = "bridge_error", detail: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.detail = detail or {}


def resolve_adb_binary(adb_path: str | None = None) -> str:
    """Resolve the Android SDK adb executable without falling back to /usr/bin/adb."""
    if adb_path:
        candidate = Path(os.path.expanduser(adb_path))
    else:
        sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
        candidate = (Path(sdk) / "platform-tools/adb") if sdk else (Path.home() / DEFAULT_ADB_REL)
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise BridgeError(
            f"Android SDK adb not found or not executable at {candidate}",
            code="adb_missing",
        )
    return str(candidate)


def parse_devices_output(raw: bytes | str) -> list[dict[str, Any]]:
    """Parse `adb devices -l` output tolerating non-UTF-8 vendor metadata."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("* "):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        target, state = parts[0], parts[1]
        meta: dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                k, _, v = token.partition(":")
                meta[k] = v
        is_wireless = (
            ":" in target
            or "_adb-tls-connect._tcp" in target
            or ("usb" not in meta and target.startswith("adb-"))
        )
        kind = "wireless" if is_wireless else "usb"
        inferred_serial = None
        if target != "?" and not is_wireless:
            inferred_serial = target
        elif target.startswith("adb-"):
            m = MDNS_INSTANCE_RE.match(target.partition(".")[0])
            if m:
                inferred_serial = m.group(1)
        rows.append({
            "target": target,
            "state": state,
            "kind": kind,
            "usb": meta.get("usb"),
            "product": meta.get("product"),
            "model": meta.get("model"),
            "device": meta.get("device"),
            "transport_id": meta.get("transport_id"),
            "inferred_serial": inferred_serial,
        })
    return rows


def parse_mdns_output(raw: bytes | str) -> list[dict[str, Any]]:
    """Parse `adb mdns services` output for wireless debugging connect/pairing services."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    services: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("List of discovered") or line.startswith("* "):
            continue
        fields = [f.strip() for f in line.split("\t") if f.strip()]
        if len(fields) < 3:
            # Fallback if spaces were used instead of tabs
            parts = line.rsplit(None, 2)
            if len(parts) != 3:
                continue
            fields = parts
        instance, svc_type, endpoint = fields[0], fields[1], fields[2]
        m = MDNS_INSTANCE_RE.match(instance)
        services.append({
            "instance": instance,
            "service_type": svc_type,
            "endpoint": endpoint,
            "inferred_serial": m.group(1) if m else None,
        })
    return services


def _target_args(transport: dict[str, Any]) -> list[str]:
    """Return `-t <id>` for `?`-serial transports, otherwise `-s <target>`."""
    if transport.get("target") == "?" and transport.get("transport_id"):
        return ["-t", str(transport["transport_id"])]
    return ["-s", str(transport["target"])]


class AdbRunner:
    """Executes bounded ADB subprocesses against a single explicit SDK adb binary."""

    def __init__(self, adb_bin: str, *, exec_fn=None):
        self.adb_bin = adb_bin
        self._exec = exec_fn or self._default_exec

    @staticmethod
    def _default_exec(argv: list[str], *, timeout: float, stdin_bytes: bytes | None = None) -> tuple[int, bytes, bytes]:
        try:
            proc = subprocess.run(
                argv,
                input=stdin_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            raise BridgeError(f"ADB command timed out after {timeout:.0f}s", code="timeout") from exc
        except OSError as exc:
            raise BridgeError(f"Failed to execute adb: {exc}", code="adb_exec_failed") from exc

    def run(self, args: list[str], *, timeout: float = 15.0, stdin_bytes: bytes | None = None) -> tuple[int, bytes, bytes]:
        return self._exec([self.adb_bin, *args], timeout=timeout, stdin_bytes=stdin_bytes)

    def list_devices(self) -> list[dict[str, Any]]:
        rc, out, err = self.run(["devices", "-l"], timeout=10.0)
        if rc != 0:
            raise BridgeError(
                f"adb devices failed: {err.decode('utf-8', errors='replace').strip()}",
                code="adb_devices_failed",
            )
        return parse_devices_output(out)

    def list_mdns(self) -> list[dict[str, Any]]:
        try:
            rc, out, _ = self.run(["mdns", "services"], timeout=8.0)
        except BridgeError:
            return []
        if rc != 0:
            return []
        return parse_mdns_output(out)

    def get_serialno(self, transport: dict[str, Any], *, timeout: float = 6.0) -> str | None:
        rc, out, _ = self.run([*_target_args(transport), "shell", "getprop", "ro.serialno"], timeout=timeout)
        if rc != 0:
            return None
        val = out.decode("utf-8", errors="replace").strip()
        return val or None

    def get_device_props(self, transport: dict[str, Any], *, timeout: float = 8.0) -> dict[str, Any]:
        script = (
            "printf 'serial\\t%s\\n' \"$(getprop ro.serialno)\"; "
            "printf 'model\\t%s\\n' \"$(getprop ro.product.model)\"; "
            "printf 'release\\t%s\\n' \"$(getprop ro.build.version.release)\"; "
            "printf 'sdk\\t%s\\n' \"$(getprop ro.build.version.sdk)\"; "
            "printf 'abi\\t%s\\n' \"$(getprop ro.product.cpu.abi)\"; "
            "dumpsys battery 2>/dev/null | awk '/level:|status:|temperature:/{print \"batt\\t\" $0}'"
        )
        rc, out, _ = self.run([*_target_args(transport), "shell", script], timeout=timeout)
        if rc != 0:
            return {}
        info: dict[str, Any] = {}
        battery: dict[str, Any] = {}
        for line in out.decode("utf-8", errors="replace").splitlines():
            tag, _, rest = line.partition("\t")
            rest = rest.strip()
            if tag in {"serial", "model", "release", "sdk", "abi"} and rest:
                info[tag] = int(rest) if tag == "sdk" and rest.isdigit() else rest
            elif tag == "batt":
                k, _, v = rest.partition(":")
                k, v = k.strip().lower(), v.strip()
                if k == "level" and v.isdigit():
                    battery["level"] = int(v)
                elif k == "temperature" and v.lstrip("-").isdigit():
                    battery["temp_c"] = round(int(v) / 10.0, 1)
                elif k == "status" and v.isdigit():
                    status_map = {2: "charging", 3: "discharging", 4: "not_charging", 5: "full"}
                    battery["status"] = status_map.get(int(v), "unknown")
        if battery:
            info["battery"] = battery
        return info

    def resolve_transport(self, expected_serial: str, *, allow_wireless: bool = True) -> dict[str, Any]:
        """Resolve a live USB or Wireless ADB transport and verify `ro.serialno`."""
        if not SERIAL_RE.fullmatch(expected_serial):
            raise BridgeError(f"Invalid Android serial: {expected_serial!r}", code="invalid_serial")

        devices = self.list_devices()
        ready = [d for d in devices if d["state"] == "device"]

        # 1. Exact USB serial match (preferred)
        for item in ready:
            if item["kind"] == "usb" and item["target"] == expected_serial:
                return self._verify_identity(item, expected_serial)

        # 2. Already-connected wireless transport matching serial or inferred serial
        if allow_wireless:
            for item in ready:
                if item["kind"] == "wireless" and (
                    item["target"] == expected_serial or item.get("inferred_serial") == expected_serial
                ):
                    return self._verify_identity(item, expected_serial)
            # Check remaining wireless transports (e.g. ip:port without mdns name) by ro.serialno
            for item in ready:
                if item["kind"] == "wireless":
                    actual = self.get_serialno(item)
                    if actual == expected_serial:
                        return {**item, "verified_serial": actual}

        # 3. Unknown `?` USB serial resolved via transport_id + ro.serialno
        for item in ready:
            if item["target"] == "?" and item.get("transport_id"):
                actual = self.get_serialno(item)
                if actual == expected_serial:
                    return {**item, "verified_serial": actual}

        # 4. Auto-connect discovered mDNS `_adb-tls-connect._tcp` wireless endpoint
        if allow_wireless:
            mdns = self.list_mdns()
            candidates = [
                svc for svc in mdns
                if svc["service_type"] == "_adb-tls-connect._tcp"
                and svc.get("inferred_serial") == expected_serial
            ]
            for svc in candidates:
                endpoint = svc["endpoint"]
                rc, out, _ = self.run(["connect", endpoint], timeout=6.0)
                out_lower = out.decode("utf-8", errors="replace").lower()
                if rc == 0 and ("connected to" in out_lower or "already connected" in out_lower):
                    refreshed = [d for d in self.list_devices() if d["state"] == "device"]
                    for item in refreshed:
                        if item["target"] == endpoint or item.get("inferred_serial") == expected_serial:
                            actual = self.get_serialno(item)
                            if actual == expected_serial:
                                return {**item, "kind": "wireless", "verified_serial": actual}

        raise BridgeError(
            f"Android device {expected_serial} is offline or not attached",
            code="device_offline",
            detail={"serial": expected_serial, "allow_wireless": allow_wireless},
        )

    def _verify_identity(self, transport: dict[str, Any], expected_serial: str) -> dict[str, Any]:
        actual = self.get_serialno(transport)
        if actual != expected_serial:
            raise BridgeError(
                f"Device identity mismatch on {transport['target']}: expected {expected_serial}, got {actual!r}",
                code="identity_mismatch",
            )
        return {**transport, "verified_serial": actual}


# ---- Operations --------------------------------------------------------------------------------

def op_devices(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    probe_props = bool(req.get("probe_props", False))
    devices = runner.list_devices()
    mdns = runner.list_mdns()
    enriched = []
    for item in devices:
        entry = dict(item)
        if probe_props and item["state"] == "device":
            props = runner.get_device_props(item)
            if props.get("serial"):
                entry["verified_serial"] = props["serial"]
            entry["props"] = props
        enriched.append(entry)
    return {
        "ok": True,
        "adb_bin": runner.adb_bin,
        "transports": enriched,
        "mdns_services": mdns,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }, b""


def op_pair(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    address = str(req.get("address") or "").strip()
    code = str(req.get("code") or "").strip()
    if not PAIR_ADDR_RE.fullmatch(address):
        raise BridgeError("address must be host:port", code="invalid_argument")
    if not PAIR_CODE_RE.fullmatch(code):
        raise BridgeError("pairing code must be 6 digits", code="invalid_argument")
    rc, out, err = runner.run(["pair", address, code], timeout=20.0)
    stdout = out.decode("utf-8", errors="replace").strip()
    stderr = err.decode("utf-8", errors="replace").strip()
    if rc != 0 or "failed" in stdout.lower():
        raise BridgeError(
            f"adb pair failed: {stderr or stdout or f'exit {rc}'}",
            code="pair_failed",
        )
    return {
        "ok": True,
        "address": address,
        "message": stdout,
        "mdns_services": runner.list_mdns(),
    }, b""


def op_shell(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    timeout = float(req.get("timeout", 60.0))
    if not 1.0 <= timeout <= 300.0:
        raise BridgeError("timeout must be 1-300 seconds", code="invalid_argument")
    argv = req.get("argv")
    command_str = req.get("command")
    if isinstance(argv, list) and argv and all(isinstance(x, str) for x in argv):
        shell_cmd = " ".join(shlex.quote(x) for x in argv)
    elif isinstance(command_str, str) and command_str.strip():
        shell_cmd = command_str
    else:
        raise BridgeError("shell requires argv list or command string", code="invalid_argument")

    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    t0 = time.monotonic()
    rc, out, err = runner.run([*_target_args(transport), "shell", shell_cmd], timeout=timeout)
    elapsed = round(time.monotonic() - t0, 3)
    truncated = len(out) > MAX_SHELL_OUTPUT or len(err) > MAX_SHELL_OUTPUT
    return {
        "ok": True,
        "exit_code": rc,
        "stdout": out[:MAX_SHELL_OUTPUT].decode("utf-8", errors="replace"),
        "stderr": err[:MAX_SHELL_OUTPUT].decode("utf-8", errors="replace"),
        "truncated": truncated,
        "elapsed_seconds": elapsed,
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "serial": transport["verified_serial"],
    }, b""


def _stream_stdin_to_tempfile(stdin_stream, payload_bytes: int, *, suffix: str, max_bytes: int, expected_sha256: str | None) -> tuple[Path, str, int]:
    if type(payload_bytes) is not int or payload_bytes <= 0 or payload_bytes > max_bytes:
        raise BridgeError(f"payload_bytes must be 1-{max_bytes}", code="invalid_argument")
    if expected_sha256 is not None and not SHA256_RE.fullmatch(expected_sha256):
        raise BridgeError("expected_sha256 must be 64 lowercase hex chars", code="invalid_argument")
    hasher = hashlib.sha256()
    remaining = payload_bytes
    fd, tmp_name = tempfile.mkstemp(prefix="sy-adb-", suffix=suffix)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            while remaining > 0:
                chunk = stdin_stream.read(min(65536, remaining))
                if not chunk:
                    raise BridgeError("Unexpected EOF while reading binary payload", code="incomplete_payload")
                handle.write(chunk)
                hasher.update(chunk)
                remaining -= len(chunk)
        digest = hasher.hexdigest()
        if expected_sha256 and digest != expected_sha256:
            raise BridgeError(f"Payload SHA-256 mismatch: expected {expected_sha256}, got {digest}", code="sha256_mismatch")
        return tmp_path, digest, payload_bytes
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def op_install(runner: AdbRunner, req: dict[str, Any], stdin_stream) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    replace = bool(req.get("replace", True))
    grant = bool(req.get("grant", False))
    downgrade = bool(req.get("downgrade", False))
    timeout = float(req.get("timeout", 180.0))
    payload_bytes = req.get("payload_bytes", 0)
    expected_sha256 = req.get("expected_sha256")

    tmp_path, digest, size = _stream_stdin_to_tempfile(
        stdin_stream, payload_bytes, suffix=".apk", max_bytes=MAX_APK_BYTES, expected_sha256=expected_sha256
    )
    try:
        transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
        args = [*_target_args(transport), "install"]
        if replace:
            args.append("-r")
        if grant:
            args.append("-g")
        if downgrade:
            args.append("-d")
        args.append(str(tmp_path))
        t0 = time.monotonic()
        rc, out, err = runner.run(args, timeout=timeout)
        elapsed = round(time.monotonic() - t0, 3)
        stdout = out.decode("utf-8", errors="replace").strip()
        stderr = err.decode("utf-8", errors="replace").strip()
        if rc != 0 or "Failure" in stdout or "Failure" in stderr:
            raise BridgeError(
                f"APK install failed: {stderr or stdout or f'exit {rc}'}",
                code="install_failed",
                detail={"exit_code": rc, "stdout": stdout, "stderr": stderr},
            )
        return {
            "ok": True,
            "serial": transport["verified_serial"],
            "transport": transport["target"],
            "transport_kind": transport["kind"],
            "sha256": digest,
            "size_bytes": size,
            "stdout": stdout,
            "elapsed_seconds": elapsed,
        }, b""
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _validate_remote_path(path: Any) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or "\n" in path or "\r" in path:
        raise BridgeError("remote_path must be a clean absolute path", code="invalid_argument")
    if len(path) > 1024:
        raise BridgeError("remote_path too long", code="invalid_argument")
    return path


def op_push(runner: AdbRunner, req: dict[str, Any], stdin_stream) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    remote_path = _validate_remote_path(req.get("remote_path"))
    backup = bool(req.get("backup", False))
    timeout = float(req.get("timeout", 120.0))
    payload_bytes = req.get("payload_bytes", 0)
    expected_sha256 = req.get("expected_sha256")

    tmp_path, digest, size = _stream_stdin_to_tempfile(
        stdin_stream, payload_bytes, suffix=".bin", max_bytes=MAX_FILE_BYTES, expected_sha256=expected_sha256
    )
    try:
        transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
        parent = os.path.dirname(remote_path)
        backup_path = None
        if parent and parent != "/":
            runner.run([*_target_args(transport), "shell", f"mkdir -p {shlex.quote(parent)}"], timeout=15.0)
        if backup:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            cand_bak = f"{remote_path}.bak.{ts}"
            rc_b, out_b, _ = runner.run(
                [*_target_args(transport), "shell", f"if [ -f {shlex.quote(remote_path)} ]; then cp -p {shlex.quote(remote_path)} {shlex.quote(cand_bak)} && printf backed_up; fi"],
                timeout=15.0,
            )
            if rc_b == 0 and b"backed_up" in out_b:
                backup_path = cand_bak

        t0 = time.monotonic()
        rc, out, err = runner.run([*_target_args(transport), "push", str(tmp_path), remote_path], timeout=timeout)
        elapsed = round(time.monotonic() - t0, 3)
        if rc != 0:
            raise BridgeError(
                f"adb push failed: {err.decode('utf-8', errors='replace').strip() or out.decode('utf-8', errors='replace').strip()}",
                code="push_failed",
            )
        return {
            "ok": True,
            "serial": transport["verified_serial"],
            "transport": transport["target"],
            "transport_kind": transport["kind"],
            "remote_path": remote_path,
            "backup_path": backup_path,
            "sha256": digest,
            "size_bytes": size,
            "elapsed_seconds": elapsed,
        }, b""
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def op_pull(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    remote_path = _validate_remote_path(req.get("remote_path"))
    max_bytes = int(req.get("max_bytes", 64 * 1024 * 1024))
    timeout = float(req.get("timeout", 120.0))

    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    fd, tmp_name = tempfile.mkstemp(prefix="sy-adb-pull-")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        t0 = time.monotonic()
        rc, out, err = runner.run([*_target_args(transport), "pull", remote_path, str(tmp_path)], timeout=timeout)
        elapsed = round(time.monotonic() - t0, 3)
        if rc != 0:
            raise BridgeError(
                f"adb pull failed: {err.decode('utf-8', errors='replace').strip() or out.decode('utf-8', errors='replace').strip()}",
                code="pull_failed",
            )
        size = tmp_path.stat().st_size
        if size > max_bytes:
            raise BridgeError(f"Pulled file ({size} bytes) exceeds max_bytes ({max_bytes})", code="file_too_large")
        data = tmp_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        return {
            "ok": True,
            "serial": transport["verified_serial"],
            "transport": transport["target"],
            "transport_kind": transport["kind"],
            "remote_path": remote_path,
            "sha256": digest,
            "size_bytes": size,
            "elapsed_seconds": elapsed,
        }, data
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def op_sync_stat(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    """Inventory remote files + SHA-256 under `remote_root` in one adb shell pass."""
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    remote_root = _validate_remote_path(req.get("remote_root"))
    timeout = float(req.get("timeout", 45.0))

    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    q = shlex.quote(remote_root)
    script = (
        f"if [ -f {q} ]; then "
        f"h=$(sha256sum {q} 2>/dev/null | awk '{{print $1}}'); "
        f"s=$(wc -c < {q} 2>/dev/null | tr -d ' '); "
        f"printf 'FILE\\t%s\\t%s\\t%s\\n' \"$h\" \"$s\" {q}; "
        f"elif [ -d {q} ]; then "
        f"find {q} -type f 2>/dev/null | while IFS= read -r f; do "
        f"h=$(sha256sum \"$f\" 2>/dev/null | awk '{{print $1}}'); "
        f"s=$(wc -c < \"$f\" 2>/dev/null | tr -d ' '); "
        f"printf 'FILE\\t%s\\t%s\\t%s\\n' \"$h\" \"$s\" \"$f\"; "
        f"done; "
        f"else printf 'MISSING\\n'; fi"
    )
    rc, out, err = runner.run([*_target_args(transport), "shell", script], timeout=timeout)
    if rc != 0:
        raise BridgeError(
            f"sync_stat failed: {err.decode('utf-8', errors='replace').strip()}",
            code="sync_stat_failed",
        )
    files: dict[str, dict[str, Any]] = {}
    exists = True
    for line in out.decode("utf-8", errors="replace").splitlines():
        if line == "MISSING":
            exists = False
            break
        parts = line.split("\t", 3)
        if len(parts) == 4 and parts[0] == "FILE":
            _, digest, size_str, fpath = parts
            files[fpath] = {
                "sha256": digest if SHA256_RE.fullmatch(digest) else None,
                "size_bytes": int(size_str) if size_str.isdigit() else None,
            }
    return {
        "ok": True,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "remote_root": remote_root,
        "exists": exists,
        "files": files,
    }, b""


def op_delete_remote(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    paths = req.get("remote_paths") or []
    if not isinstance(paths, list) or not paths:
        raise BridgeError("remote_paths must be a non-empty list", code="invalid_argument")
    cleaned = [_validate_remote_path(p) for p in paths]
    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    cmd = "rm -f -- " + " ".join(shlex.quote(p) for p in cleaned)
    rc, _, err = runner.run([*_target_args(transport), "shell", cmd], timeout=30.0)
    if rc != 0:
        raise BridgeError(f"delete failed: {err.decode('utf-8', errors='replace').strip()}", code="delete_failed")
    return {
        "ok": True,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "deleted": cleaned,
    }, b""


def _png_dimensions(data: bytes) -> tuple[int | None, int | None]:
    if len(data) >= 24 and data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR":
        w, h = struct.unpack(">II", data[16:24])
        return int(w), int(h)
    return None, None


def parse_displays_output(cmd_display_text: str, sf_text: str = "") -> list[dict[str, Any]]:
    """Parse `cmd display get-displays` and optional `dumpsys SurfaceFlinger --display-id`."""
    sf_ids: list[str] = []
    for line in sf_text.splitlines():
        m = SF_DISPLAY_RE.match(line.strip())
        if m:
            sf_ids.append(m.group(1))
    displays: list[dict[str, Any]] = []
    for line in cmd_display_text.splitlines():
        m = DISPLAY_LINE_RE.search(line)
        if not m:
            continue
        logical_id = int(m.group(1))
        name = m.group(2) or f"Display {logical_id}"
        rm = DISPLAY_REAL_RE.search(line)
        rotm = DISPLAY_ROT_RE.search(line)
        stm = DISPLAY_STATE_RE.search(line)
        uidm = DISPLAY_UID_RE.search(line)
        phys = uidm.group(1) if uidm else (sf_ids[len(displays)] if len(displays) < len(sf_ids) else None)
        displays.append({
            "display_id": logical_id,
            "physical_id": phys,
            "name": name,
            "width": int(rm.group(1)) if rm else None,
            "height": int(rm.group(2)) if rm else None,
            "rotation": int(rotm.group(1)) if rotm else None,
            "state": stm.group(1) if stm else None,
        })
    if not displays and sf_ids:
        for idx, phys in enumerate(sf_ids):
            displays.append({
                "display_id": idx,
                "physical_id": phys,
                "name": "Built-in Screen" if idx == 0 else f"Display {idx}",
                "width": None,
                "height": None,
                "rotation": None,
                "state": None,
            })
    return displays


def _query_displays(runner: AdbRunner, transport: dict[str, Any], *, timeout: float = 10.0) -> list[dict[str, Any]]:
    rc1, out1, _ = runner.run([*_target_args(transport), "shell", "cmd display get-displays"], timeout=timeout)
    cmd_text = out1.decode("utf-8", errors="replace") if rc1 == 0 else ""
    rc2, out2, _ = runner.run([*_target_args(transport), "shell", "dumpsys SurfaceFlinger --display-id"], timeout=timeout)
    sf_text = out2.decode("utf-8", errors="replace") if rc2 == 0 else ""
    displays = parse_displays_output(cmd_text, sf_text)
    if not displays:
        rc3, out3, _ = runner.run([*_target_args(transport), "shell", "wm size"], timeout=timeout)
        w = h = None
        if rc3 == 0:
            m = re.search(r"(\d+)\s*x\s*(\d+)", out3.decode("utf-8", errors="replace"))
            if m:
                w, h = int(m.group(1)), int(m.group(2))
        displays = [{
            "display_id": 0,
            "physical_id": None,
            "name": "Primary Screen",
            "width": w,
            "height": h,
            "rotation": None,
            "state": None,
        }]
    return displays


def op_displays(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    displays = _query_displays(runner, transport)
    return {
        "ok": True,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "displays": displays,
    }, b""


def op_screenshot(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    timeout = float(req.get("timeout", 30.0))
    display_id = req.get("display_id")
    physical_id = req.get("physical_id")
    if physical_id is not None:
        if not isinstance(physical_id, str) or not PHYSICAL_DISPLAY_RE.fullmatch(physical_id):
            raise BridgeError("physical_id must be a numeric display identifier", code="invalid_argument")
    if display_id is not None:
        if type(display_id) is not int or not 0 <= display_id <= 64:
            raise BridgeError("display_id must be an integer 0-64", code="invalid_argument")

    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    screencap_args = ["exec-out", "screencap"]
    resolved_phys = physical_id
    if resolved_phys is None and display_id is not None and display_id != 0:
        for d in _query_displays(runner, transport, timeout=8.0):
            if d["display_id"] == display_id and d.get("physical_id"):
                resolved_phys = d["physical_id"]
                break
    if resolved_phys:
        screencap_args += ["-d", resolved_phys]
    elif display_id is not None and display_id != 0:
        screencap_args += ["-d", str(display_id)]
    screencap_args.append("-p")

    t0 = time.monotonic()
    rc, out, err = runner.run([*_target_args(transport), *screencap_args], timeout=timeout)
    elapsed = round(time.monotonic() - t0, 3)
    if rc != 0 or not out.startswith(b"\x89PNG\r\n\x1a\n"):
        raise BridgeError(
            f"screencap failed: {err.decode('utf-8', errors='replace').strip() or 'invalid PNG output'}",
            code="screenshot_failed",
        )
    width, height = _png_dimensions(out)
    return {
        "ok": True,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "content_type": "image/png",
        "width": width,
        "height": height,
        "display_id": display_id if display_id is not None else 0,
        "physical_id": resolved_phys,
        "sha256": hashlib.sha256(out).hexdigest(),
        "size_bytes": len(out),
        "elapsed_seconds": elapsed,
    }, out


def _escape_input_text(value: str) -> str:
    # Android `input text` interprets `%s` as space and passes through shell quoting.
    return value.replace(" ", "%s")


def op_input(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    """Execute one structured, safe Android input action (tap, swipe, keyevent, text)."""
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    action = str(req.get("action") or "").strip().lower()
    display_id = req.get("display_id")
    if display_id is not None and (type(display_id) is not int or not 0 <= display_id <= 64):
        raise BridgeError("display_id must be an integer 0-64", code="invalid_argument")

    d_args = ["-d", str(display_id)] if (display_id is not None and display_id != 0) else []
    if action == "tap":
        x, y = req.get("x"), req.get("y")
        if type(x) is not int or type(y) is not int or not (0 <= x <= 16384 and 0 <= y <= 16384):
            raise BridgeError("tap requires integer x, y in 0..16384", code="invalid_argument")
        argv = ["input", *d_args, "tap", str(x), str(y)]
    elif action == "swipe":
        coords = [req.get(k) for k in ("x1", "y1", "x2", "y2")]
        duration_ms = req.get("duration_ms", 250)
        if any(type(v) is not int or not 0 <= v <= 16384 for v in coords):
            raise BridgeError("swipe requires integer x1, y1, x2, y2 in 0..16384", code="invalid_argument")
        if type(duration_ms) is not int or not 50 <= duration_ms <= 5000:
            raise BridgeError("duration_ms must be an integer 50..5000", code="invalid_argument")
        argv = ["input", *d_args, "swipe", *(str(v) for v in coords), str(duration_ms)]
    elif action == "keyevent":
        raw_key = str(req.get("keycode") or "").strip().upper()
        if raw_key.startswith("KEYCODE_"):
            raw_key = raw_key[len("KEYCODE_"):]
        if raw_key not in ALLOWED_KEYEVENTS:
            raise BridgeError(f"Unsupported keyevent: {raw_key!r}", code="invalid_argument")
        argv = ["input", *d_args, "keyevent", f"KEYCODE_{raw_key}"]
    elif action == "text":
        text = req.get("text")
        if not isinstance(text, str) or not 1 <= len(text) <= 256:
            raise BridgeError("text must be 1..256 characters", code="invalid_argument")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise BridgeError("text must not contain control characters", code="invalid_argument")
        argv = ["input", *d_args, "text", _escape_input_text(text)]
    else:
        raise BridgeError("action must be tap, swipe, keyevent, or text", code="invalid_argument")

    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    shell_cmd = " ".join(shlex.quote(arg) for arg in argv)
    t0 = time.monotonic()
    rc, out, err = runner.run([*_target_args(transport), "shell", shell_cmd], timeout=15.0)
    elapsed = round(time.monotonic() - t0, 3)
    if rc != 0:
        raise BridgeError(
            f"input {action} failed: {err.decode('utf-8', errors='replace').strip() or out.decode('utf-8', errors='replace').strip()}",
            code="input_failed",
        )
    return {
        "ok": True,
        "action": action,
        "display_id": display_id if display_id is not None else 0,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "elapsed_seconds": elapsed,
    }, b""


def op_ls(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    """List one remote directory safely with entry kind, size, mtime, and permissions."""
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    remote_path = _validate_remote_path(req.get("remote_path") or "/sdcard")
    max_entries = int(req.get("max_entries", 500))
    if not 1 <= max_entries <= 2000:
        raise BridgeError("max_entries must be 1..2000", code="invalid_argument")

    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    q = shlex.quote(remote_path)
    script = (
        f"p={q}; "
        "if [ ! -e \"$p\" ] && [ ! -L \"$p\" ]; then printf 'MISSING\\n'; exit 0; fi; "
        "if [ ! -d \"$p\" ]; then printf 'NOTDIR\\n'; exit 0; fi; "
        "real=$(cd \"$p\" 2>/dev/null && pwd -P || printf '%s' \"$p\"); "
        "printf 'REAL\\t%s\\n' \"$real\"; "
        "for f in \"$p\"/* \"$p\"/.[!.]* \"$p\"/..?*; do "
        "[ -e \"$f\" ] || [ -L \"$f\" ] || continue; "
        "name=\"${f##*/}\"; "
        "if [ -d \"$f\" ]; then kind=dir; else kind=file; fi; "
        "sz=$(stat -L -c '%s' \"$f\" 2>/dev/null || printf '0'); "
        "mt=$(stat -L -c '%Y' \"$f\" 2>/dev/null || printf '0'); "
        "perm=$(stat -c '%A' \"$f\" 2>/dev/null || printf ''); "
        "printf 'ENTRY\\t%s\\t%s\\t%s\\t%s\\t%s\\n' \"$kind\" \"$sz\" \"$mt\" \"$perm\" \"$name\"; "
        "done"
    )
    rc, out, err = runner.run([*_target_args(transport), "shell", script], timeout=25.0)
    if rc != 0:
        raise BridgeError(
            f"ls failed: {err.decode('utf-8', errors='replace').strip() or f'exit {rc}'}",
            code="ls_failed",
        )
    resolved_path = remote_path
    entries: list[dict[str, Any]] = []
    truncated = False
    base = remote_path.rstrip("/")
    for line in out.decode("utf-8", errors="replace").splitlines():
        if line == "MISSING":
            raise BridgeError(f"Path not found on device: {remote_path}", code="not_found")
        if line == "NOTDIR":
            raise BridgeError(f"Path is not a directory: {remote_path}", code="not_a_directory")
        parts = line.split("\t", 5)
        if parts[0] == "REAL" and len(parts) >= 2:
            resolved_path = parts[1]
        elif parts[0] == "ENTRY" and len(parts) == 6:
            if len(entries) >= max_entries:
                truncated = True
                break
            _, kind, sz, mt, perm, name = parts
            if not name or name in {".", ".."}:
                continue
            entries.append({
                "name": name,
                "path": f"{base}/{name}" if base else f"/{name}",
                "is_dir": kind == "dir",
                "size_bytes": int(sz) if sz.isdigit() else 0,
                "mtime": int(mt) if mt.isdigit() else 0,
                "permissions": perm,
            })
    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    return {
        "ok": True,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "path": remote_path,
        "resolved_path": resolved_path,
        "entries": entries,
        "truncated": truncated,
    }, b""


def op_file_op(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    """Perform one bounded remote file/folder action: mkdir, copy, move, delete."""
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    action = str(req.get("action") or "").strip().lower()
    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)

    if action == "mkdir":
        path = _validate_remote_path(req.get("remote_path"))
        cmd = f"mkdir -p -- {shlex.quote(path)}"
        detail = {"path": path}
    elif action in {"copy", "move"}:
        src = _validate_remote_path(req.get("src_path"))
        dst = _validate_remote_path(req.get("dst_path"))
        if src == dst:
            raise BridgeError("Source and destination paths must differ", code="invalid_argument")
        if src.rstrip("/") in PROTECTED_DELETE_PATHS and action == "move":
            raise BridgeError(f"Refusing to move protected path {src}", code="protected_path")
        dst_parent = os.path.dirname(dst)
        prep = f"mkdir -p -- {shlex.quote(dst_parent)} && " if (dst_parent and dst_parent != "/") else ""
        op_cmd = f"cp -r -- {shlex.quote(src)} {shlex.quote(dst)}" if action == "copy" else f"mv -- {shlex.quote(src)} {shlex.quote(dst)}"
        cmd = prep + op_cmd
        detail = {"src_path": src, "dst_path": dst}
    elif action == "delete":
        path = _validate_remote_path(req.get("remote_path"))
        norm = path.rstrip("/") or "/"
        if norm in PROTECTED_DELETE_PATHS:
            raise BridgeError(f"Refusing to delete protected root path {path}", code="protected_path")
        recursive = bool(req.get("recursive", False))
        cmd = (f"rm -rf -- {shlex.quote(path)}" if recursive else f"rm -f -- {shlex.quote(path)}")
        detail = {"path": path, "recursive": recursive}
    else:
        raise BridgeError("action must be mkdir, copy, move, or delete", code="invalid_argument")

    rc, out, err = runner.run([*_target_args(transport), "shell", cmd], timeout=45.0)
    if rc != 0:
        raise BridgeError(
            f"{action} failed: {err.decode('utf-8', errors='replace').strip() or out.decode('utf-8', errors='replace').strip() or f'exit {rc}'}",
            code="file_op_failed",
        )
    return {
        "ok": True,
        "action": action,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        **detail,
    }, b""


def op_observe(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    """Run Switchyard's exact passive android.v1 observation script via the resolved transport."""
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    script = req.get("script")
    if not isinstance(script, str) or "switchyard-android-v1" not in script:
        raise BridgeError("observe requires the fixed android-v1 script", code="invalid_argument")
    timeout = float(req.get("timeout", 15.0))
    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    rc, out, err = runner.run([*_target_args(transport), "shell", script], timeout=timeout)
    if rc != 0:
        raise BridgeError(
            f"Android observation probe failed (exit {rc}): {err.decode('utf-8', errors='replace').strip()}",
            code="observe_failed",
        )
    return {
        "ok": True,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "raw_output": out.decode("utf-8", errors="strict"),
    }, b""


def dispatch(req: dict[str, Any], *, stdin_stream=None, runner: AdbRunner | None = None) -> tuple[dict[str, Any], bytes]:
    op = req.get("op")
    if runner is None:
        adb_bin = resolve_adb_binary(req.get("adb_path"))
        runner = AdbRunner(adb_bin)
    if op == "devices":
        return op_devices(runner, req)
    if op == "pair":
        return op_pair(runner, req)
    if op == "shell":
        return op_shell(runner, req)
    if op == "install":
        return op_install(runner, req, stdin_stream)
    if op == "push":
        return op_push(runner, req, stdin_stream)
    if op == "pull":
        return op_pull(runner, req)
    if op == "sync_stat":
        return op_sync_stat(runner, req)
    if op == "delete_remote":
        return op_delete_remote(runner, req)
    if op == "screenshot":
        return op_screenshot(runner, req)
    if op == "displays":
        return op_displays(runner, req)
    if op == "input":
        return op_input(runner, req)
    if op == "ls":
        return op_ls(runner, req)
    if op == "file_op":
        return op_file_op(runner, req)
    if op == "observe":
        return op_observe(runner, req)
    raise BridgeError(f"Unknown bridge operation: {op!r}", code="unknown_op")


def main() -> int:
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer
    header_line = stdin_buf.readline()
    if not header_line:
        resp = {"ok": False, "code": "empty_request", "error": "Empty request", "binary_bytes": 0}
        stdout_buf.write((json.dumps(resp) + "\n").encode("utf-8"))
        stdout_buf.flush()
        return 1
    try:
        req = json.loads(header_line.decode("utf-8"))
        if not isinstance(req, dict):
            raise BridgeError("Request must be a JSON object", code="invalid_request")
        result, binary = dispatch(req, stdin_stream=stdin_buf)
        result["binary_bytes"] = len(binary)
        stdout_buf.write((json.dumps(result, ensure_ascii=True) + "\n").encode("utf-8"))
        if binary:
            stdout_buf.write(binary)
        stdout_buf.flush()
        return 0
    except BridgeError as exc:
        resp = {"ok": False, "code": exc.code, "error": str(exc), "detail": exc.detail, "binary_bytes": 0}
        stdout_buf.write((json.dumps(resp, ensure_ascii=True) + "\n").encode("utf-8"))
        stdout_buf.flush()
        return 1
    except Exception as exc:
        resp = {"ok": False, "code": "internal_error", "error": str(exc), "binary_bytes": 0}
        stdout_buf.write((json.dumps(resp, ensure_ascii=True) + "\n").encode("utf-8"))
        stdout_buf.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
