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
                rc, _, _ = self.run(["connect", endpoint], timeout=6.0)
                if rc == 0:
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


def op_screenshot(runner: AdbRunner, req: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    serial = str(req.get("serial") or "")
    allow_wireless = bool(req.get("allow_wireless", True))
    timeout = float(req.get("timeout", 30.0))

    transport = runner.resolve_transport(serial, allow_wireless=allow_wireless)
    t0 = time.monotonic()
    rc, out, err = runner.run([*_target_args(transport), "exec-out", "screencap", "-p"], timeout=timeout)
    elapsed = round(time.monotonic() - t0, 3)
    if rc != 0 or not out.startswith(b"\x89PNG\r\n\x1a\n"):
        raise BridgeError(
            f"screencap failed: {err.decode('utf-8', errors='replace').strip() or 'invalid PNG output'}",
            code="screenshot_failed",
        )
    return {
        "ok": True,
        "serial": transport["verified_serial"],
        "transport": transport["target"],
        "transport_kind": transport["kind"],
        "content_type": "image/png",
        "sha256": hashlib.sha256(out).hexdigest(),
        "size_bytes": len(out),
        "elapsed_seconds": elapsed,
    }, out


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
