"""Switchyard Android fleet coordinator: unified USB + Wireless ADB front door.

Routes device operations from any host/agent through Switchyard's control plane
to configured ADB bridge hosts (e.g. a workstation owning a USB hub) over
Switchyard's pinned SSH transport, enforcing per-device Switchyard leases
without locking the bridge host itself.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

from . import android as android_collector
from . import android_bridge
from .android_bridge import BridgeError, SERIAL_RE
from .leases import LeaseBusy

HOST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
REMOTE_LOADER = (
    "python3 -I -c "
    "'import sys; n=int(sys.stdin.buffer.readline()); "
    "exec(compile(sys.stdin.buffer.read(n), \"android_bridge.py\", \"exec\"), {\"__name__\": \"__main__\"})'"
)


class AndroidLeaseError(PermissionError):
    """Raised when a caller's supplied lease_id is invalid or not held for the target device."""


def _clean_tags(raw: Any, label: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 32:
        raise ValueError(f"Invalid {label}: expected list of up to 32 tags")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not TAG_RE.fullmatch(item.lower()):
            raise ValueError(f"Invalid tag in {label}: {item!r}")
        val = item.lower()
        if val not in out:
            out.append(val)
    return out


def _clean_sync_roots(raw: Any, label: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 32:
        raise ValueError(f"Invalid {label}: expected list of paths")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.startswith("/") or "\x00" in item or "\n" in item:
            raise ValueError(f"Invalid path in {label}: {item!r}")
        cleaned = item.rstrip("/") or "/"
        if cleaned not in out:
            out.append(cleaned)
    return out


def load_config(path: str | Path) -> dict[str, Any]:
    """Load and validate an opt-in `<catalog>.android.json` hub/device configuration."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise ValueError("Expected android config schema_version 1")
    allowed_top = {"schema_version", "bridges", "devices"}
    if not {"schema_version", "bridges"} <= set(raw) <= allowed_top:
        raise ValueError("Invalid top-level keys in android config")

    bridges_raw = raw.get("bridges")
    if not isinstance(bridges_raw, list) or not bridges_raw:
        raise ValueError("android config requires at least one bridge entry")
    bridges: list[dict[str, Any]] = []
    seen_bridges: set[str] = set()
    default_bridge: str | None = None
    for idx, item in enumerate(bridges_raw):
        if not isinstance(item, dict) or not {"host_id"} <= set(item) <= {"host_id", "adb_path", "local", "default", "notes"}:
            raise ValueError(f"Invalid bridge entry at index {idx}")
        hid = item["host_id"]
        if not isinstance(hid, str) or not HOST_ID_RE.fullmatch(hid) or hid in seen_bridges:
            raise ValueError(f"Invalid or duplicate bridge host_id: {hid!r}")
        seen_bridges.add(hid)
        adb_path = item.get("adb_path")
        if adb_path is not None and (not isinstance(adb_path, str) or not adb_path.strip() or "\n" in adb_path):
            raise ValueError(f"Invalid adb_path for bridge {hid}")
        is_default = bool(item.get("default", False))
        if is_default:
            if default_bridge is not None:
                raise ValueError("Only one Android bridge may set default=true")
            default_bridge = hid
        bridges.append({
            "host_id": hid,
            "adb_path": adb_path.strip() if isinstance(adb_path, str) else None,
            "local": bool(item.get("local", False)),
            "default": is_default,
            "notes": item.get("notes") if isinstance(item.get("notes"), str) else None,
        })
    if default_bridge is None:
        default_bridge = bridges[0]["host_id"]
        bridges[0]["default"] = True

    devices_raw = raw.get("devices") or []
    if not isinstance(devices_raw, list):
        raise ValueError("devices must be a list")
    devices: list[dict[str, Any]] = []
    seen_devices: set[str] = set()
    for idx, item in enumerate(devices_raw):
        allowed_dev = {"device_id", "serial", "bridge_host", "allow_wireless", "tags", "sync_roots", "notes", "name"}
        if not isinstance(item, dict) or not {"device_id", "serial"} <= set(item) <= allowed_dev:
            raise ValueError(f"Invalid device entry at index {idx}")
        did = item["device_id"]
        serial = item["serial"]
        if not isinstance(did, str) or not HOST_ID_RE.fullmatch(did) or did in seen_devices:
            raise ValueError(f"Invalid or duplicate device_id: {did!r}")
        if not isinstance(serial, str) or not SERIAL_RE.fullmatch(serial):
            raise ValueError(f"Invalid serial for device {did}: {serial!r}")
        seen_devices.add(did)
        bhost = item.get("bridge_host") or default_bridge
        if bhost not in seen_bridges:
            raise ValueError(f"Device {did} references unknown bridge_host {bhost!r}")
        devices.append({
            "device_id": did,
            "name": item.get("name") if isinstance(item.get("name"), str) else did,
            "serial": serial,
            "bridge_host": bhost,
            "allow_wireless": bool(item.get("allow_wireless", True)),
            "tags": _clean_tags(item.get("tags"), f"tags for {did}"),
            "sync_roots": _clean_sync_roots(item.get("sync_roots"), f"sync_roots for {did}"),
            "notes": item.get("notes") if isinstance(item.get("notes"), str) else None,
        })

    return {
        "schema_version": 1,
        "default_bridge": default_bridge,
        "bridges": bridges,
        "devices": devices,
    }


def _build_pinned_ssh_cmd(host_id: str, target: str, *, port: int = 22, known_hosts: str | None = None) -> list[str]:
    cmd = [
        "ssh", "-T",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=8",
        "-o", "ConnectionAttempts=1",
        "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "PermitLocalCommand=no",
        "-o", "ProxyCommand=none",
        "-o", "ProxyJump=none",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
        "-o", "RemoteCommand=none",
        "-o", "SessionType=default",
        "-o", "ControlPersist=no",
        "-o", "ForkAfterAuthentication=no",
        "-o", "StdinNull=no",
    ]
    if known_hosts:
        cmd += [
            "-o", "UserKnownHostsFile=" + known_hosts,
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "HostKeyAlias=switchyard-" + host_id,
        ]
    if port != 22:
        cmd += ["-p", str(port)]
    return cmd + ["--", target, REMOTE_LOADER]


def _bridge_source_bytes() -> bytes:
    return Path(android_bridge.__file__).read_bytes()


def _parse_bridge_stdout(raw: bytes, stderr_bytes: bytes, returncode: int) -> tuple[dict[str, Any], bytes]:
    nl = raw.find(b"\n")
    if nl < 0:
        err_txt = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise BridgeError(
            f"Android bridge returned no response (exit {returncode}): {err_txt or 'empty output'}",
            code="bridge_transport_failed",
        )
    header_raw = raw[:nl]
    binary = raw[nl + 1:]
    try:
        header = json.loads(header_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BridgeError(f"Invalid bridge JSON header: {exc}", code="bridge_protocol_error") from exc
    if not isinstance(header, dict):
        raise BridgeError("Bridge response header must be an object", code="bridge_protocol_error")
    if not header.get("ok"):
        raise BridgeError(
            str(header.get("error") or f"Bridge failed (exit {returncode})"),
            code=str(header.get("code") or "bridge_error"),
            detail=header.get("detail") if isinstance(header.get("detail"), dict) else {},
        )
    expected_bin = int(header.get("binary_bytes") or 0)
    if len(binary) != expected_bin:
        raise BridgeError(
            f"Bridge binary length mismatch: expected {expected_bin}, got {len(binary)}",
            code="bridge_protocol_error",
        )
    return header, binary


class AndroidFleetManager:
    """Control-plane coordinator for Android devices across one or more ADB bridges."""

    def __init__(self, service, config: dict[str, Any], *, bridge_exec=None):
        self._service = service
        self._config = config
        self._bridges = {b["host_id"]: b for b in config["bridges"]}
        self._default_bridge = config["default_bridge"]
        self._bridge_exec = bridge_exec or self._default_bridge_exec

    def configured_devices(self) -> dict[str, dict[str, Any]]:
        """Merge explicit `.android.json` devices with registered `adb` collectors."""
        merged: dict[str, dict[str, Any]] = {}
        host_names = {h["id"]: h.get("name") or h["id"] for h in self._service.hosts().get("hosts", [])}
        # 1. Seed from registered ADB collectors (fallback to default bridge)
        for h in self._service.hosts().get("hosts", []):
            coll = h.get("collector") or {}
            if coll.get("transport") == "adb" and coll.get("serial"):
                did = h["id"]
                merged[did] = {
                    "device_id": did,
                    "name": h.get("name") or did,
                    "serial": coll["serial"],
                    "bridge_host": self._default_bridge,
                    "allow_wireless": True,
                    "tags": ["registered"],
                    "sync_roots": [],
                    "notes": h.get("notes"),
                }
        # 2. Overlay explicit `.android.json` device entries
        for dev in self._config.get("devices", []):
            did = dev["device_id"]
            prev = merged.get(did, {})
            merged[did] = {
                **prev,
                **dev,
                "name": dev.get("name") if dev.get("name") != did else (host_names.get(did) or did),
            }
        return merged

    def _resolve_device(self, device_id: str) -> dict[str, Any]:
        devices = self.configured_devices()
        if device_id not in devices:
            raise ValueError(f"Unknown Android device_id: {device_id!r}")
        return devices[device_id]

    def _resolve_bridge(self, bridge_host: str | None) -> dict[str, Any]:
        bid = bridge_host or self._default_bridge
        if bid not in self._bridges:
            raise ValueError(f"Unknown Android bridge host: {bid!r}")
        return self._bridges[bid]

    def _ssh_target_for_bridge(self, bridge_host_id: str) -> tuple[str, int, str | None]:
        hosts = self._service.hosts().get("hosts", [])
        record = next((h for h in hosts if h["id"] == bridge_host_id), None)
        if record is None:
            raise BridgeError(f"Bridge host {bridge_host_id!r} is not in Switchyard's host registry", code="unknown_bridge")
        coll = record.get("collector") or {}
        if coll.get("transport") != "ssh" or not coll.get("target"):
            raise BridgeError(f"Bridge host {bridge_host_id!r} does not have a verified SSH collector target", code="invalid_bridge")
        known_hosts = str(self._service.ssh_pins_path()) if record.get("host_keys") else None
        return coll["target"], int(coll.get("port", 22)), known_hosts

    def _default_bridge_exec(
        self,
        bridge: dict[str, Any],
        req: dict[str, Any],
        payload: bytes = b"",
        *,
        timeout: float = 180.0,
    ) -> tuple[dict[str, Any], bytes]:
        request = dict(req)
        if bridge.get("adb_path") and not request.get("adb_path"):
            request["adb_path"] = bridge["adb_path"]
        request["payload_bytes"] = len(payload)
        req_line = (json.dumps(request, ensure_ascii=True) + "\n").encode("utf-8")

        if bridge.get("local"):
            cmd = [sys.executable, str(Path(android_bridge.__file__).resolve())]
            stdin_data = req_line + payload
        else:
            target, port, known_hosts = self._ssh_target_for_bridge(bridge["host_id"])
            cmd = _build_pinned_ssh_cmd(bridge["host_id"], target, port=port, known_hosts=known_hosts)
            src = _bridge_source_bytes()
            stdin_data = f"{len(src)}\n".encode("ascii") + src + req_line + payload

        try:
            proc = subprocess.run(
                cmd,
                input=stdin_data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise BridgeError(f"Bridge operation timed out after {timeout:.0f}s", code="timeout") from exc
        except OSError as exc:
            raise BridgeError(f"Failed to invoke Android bridge: {exc}", code="bridge_transport_failed") from exc

        return _parse_bridge_stdout(proc.stdout, proc.stderr, proc.returncode)

    @contextmanager
    def _with_device_lease(
        self,
        device_id: str,
        *,
        lease_id: str | None = None,
        owner: str = "switchyard-android",
        scope: str = "android bridge operation",
        wait_seconds: int = 0,
        ttl_seconds: int = 300,
    ):
        """Enforce a Switchyard lease for `device_id` (never locking the bridge host)."""
        leases = self._service.agent_leases()
        if lease_id:
            status = leases.list()
            expected_label = re.sub(r"[^A-Z0-9]", "", device_id.upper())
            matched = False
            for ledger in status.get("ledgers", []):
                dev_label = re.sub(r"[^A-Z0-9]", "", str(ledger.get("device") or "").upper())
                cur = ledger.get("current") or ledger.get("switchyard_lease")
                cur_id = cur.get("lease_id") or cur.get("id") if isinstance(cur, dict) else None
                if (
                    dev_label == expected_label
                    and cur_id == lease_id
                    and ledger.get("state") == "held"
                    and ledger.get("status") in {"claimed", "active"}
                ):
                    matched = True
                    break
            if not matched:
                raise AndroidLeaseError(f"Lease {lease_id!r} is not an active Switchyard lease for device {device_id!r}")
            yield {"id": lease_id, "borrowed": True}
            return

        deadline = time.monotonic() + max(0, min(int(wait_seconds), 600))
        while True:
            try:
                held = leases.hold(
                    device_id,
                    owner=owner,
                    scope=scope[:200],
                    ttl=max(30, min(int(ttl_seconds), 1800)),
                    detached=True,
                    strict=False,
                )
                break
            except LeaseBusy:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1.5)
        try:
            yield {**held, "borrowed": False}
        finally:
            try:
                leases.release(held["lease_id"])
            except Exception:
                pass

    # ---- High-level Android Fleet API ---------------------------------------------------------

    def devices(self, *, probe_props: bool = False) -> dict[str, Any]:
        """List all configured Android devices merged with live USB/Wireless ADB & lock state."""
        configured = self.configured_devices()
        lock_status = self._service.device_locks()
        locks_by_label = {
            re.sub(r"[^A-Z0-9]", "", str(row.get("device") or "").upper()): row
            for row in lock_status.get("ledgers", [])
        }

        bridge_snapshots: dict[str, dict[str, Any]] = {}
        bridge_errors: dict[str, str] = {}
        for bid, bridge in self._bridges.items():
            try:
                data, _ = self._bridge_exec(bridge, {"op": "devices", "probe_props": probe_props}, timeout=25.0)
                bridge_snapshots[bid] = data
            except BridgeError as exc:
                bridge_errors[bid] = str(exc)

        known_serials = {dev["serial"] for dev in configured.values()}
        host_names = {h["id"]: h.get("name") or h["id"] for h in self._service.hosts().get("hosts", [])}
        nodes_data = self._service.android_nodes().list_nodes()
        nodes_by_id = {n["device_id"]: n for n in nodes_data.get("nodes", [])}
        device_rows: list[dict[str, Any]] = []
        for did, dev in sorted(configured.items()):
            bid = dev["bridge_host"]
            snap = bridge_snapshots.get(bid)
            transports = (snap or {}).get("transports") or []
            mdns = (snap or {}).get("mdns_services") or []
            serial = dev["serial"]

            usb_match = next(
                (t for t in transports if t.get("kind") == "usb" and (t.get("target") == serial or t.get("verified_serial") == serial)),
                None,
            )
            wifi_match = next(
                (t for t in transports if t.get("kind") == "wireless" and (t.get("inferred_serial") == serial or t.get("verified_serial") == serial)),
                None,
            )
            mdns_match = next(
                (s for s in mdns if s.get("service_type") == "_adb-tls-connect._tcp" and s.get("inferred_serial") == serial),
                None,
            )

            chosen = usb_match or (wifi_match if dev["allow_wireless"] else None)
            if chosen and chosen.get("state") == "device":
                online = True
                transport_kind = chosen["kind"]
                transport_target = chosen["target"]
            elif dev["allow_wireless"] and mdns_match:
                online = True
                transport_kind = "mdns-available"
                transport_target = mdns_match["endpoint"]
            elif chosen:
                online = False
                transport_kind = chosen.get("state") or "offline"
                transport_target = chosen.get("target")
            else:
                online = False
                transport_kind = "offline"
                transport_target = None

            label = re.sub(r"[^A-Z0-9]", "", did.upper())
            lock_row = locks_by_label.get(label) or {}
            cur_lease = lock_row.get("current") or lock_row.get("switchyard_lease")
            props = (chosen or {}).get("props") or {}
            node = nodes_by_id.pop(did, None)
            if not online and node and node.get("status") == "online":
                online = True
                transport_kind = f"node-{node.get('network_route') or 'https'}"

            device_rows.append({
                "device_id": did,
                "name": dev["name"],
                "serial": serial,
                "bridge_host": bid,
                "bridge_error": bridge_errors.get(bid),
                "online": online,
                "transport_kind": transport_kind,
                "transport_target": transport_target,
                "usb_attached": usb_match is not None and usb_match.get("state") == "device",
                "wireless_available": (wifi_match is not None) or (mdns_match is not None),
                "allow_wireless": dev["allow_wireless"],
                "model": props.get("model") or (chosen or {}).get("model") or (node or {}).get("model"),
                "android_release": props.get("release") or (node or {}).get("android_release"),
                "sdk_int": props.get("sdk") or (node or {}).get("sdk_int"),
                "abi": props.get("abi") or (node or {}).get("abi"),
                "battery": props.get("battery") or (node or {}).get("battery"),
                "storage": (node or {}).get("storage"),
                "node": node,
                "lock_state": "blocked" if lock_row.get("blocked") else (lock_row.get("state") or "free"),
                "lock_owner": cur_lease.get("owner") if isinstance(cur_lease, dict) else None,
                "lock_scope": cur_lease.get("scope") if isinstance(cur_lease, dict) else None,
                "tags": dev["tags"],
                "sync_roots": sorted(set(dev["sync_roots"]) | set((node or {}).get("sync_roots") or [])),
                "notes": dev.get("notes"),
            })

        # Include companion-only nodes (e.g. personal phones enrolled over LAN/Tailscale without ADB config)
        for did, node in sorted(nodes_by_id.items()):
            device_rows.append({
                "device_id": did,
                "name": host_names.get(did) or node.get("model") or did,
                "serial": None,
                "bridge_host": None,
                "bridge_error": None,
                "online": node.get("status") == "online",
                "transport_kind": f"node-{node.get('network_route') or 'https'}" if node.get("status") == "online" else "node-offline",
                "transport_target": node.get("source_ip"),
                "usb_attached": False,
                "wireless_available": False,
                "allow_wireless": False,
                "model": node.get("model"),
                "android_release": node.get("android_release"),
                "sdk_int": node.get("sdk_int"),
                "abi": node.get("abi"),
                "battery": node.get("battery"),
                "storage": node.get("storage"),
                "node": node,
                "lock_state": "free",
                "lock_owner": None,
                "lock_scope": None,
                "tags": ["companion-node"],
                "sync_roots": node.get("sync_roots") or [],
                "notes": None,
            })

        unregistered: list[dict[str, Any]] = []
        pairing_services: list[dict[str, Any]] = []
        for bid, snap in bridge_snapshots.items():
            for t in snap.get("transports") or []:
                s = t.get("verified_serial") or t.get("inferred_serial") or t.get("target")
                if s not in known_serials:
                    unregistered.append({"bridge_host": bid, **t})
            for svc in snap.get("mdns_services") or []:
                if svc.get("service_type") == "_adb-tls-pairing._tcp":
                    pairing_services.append({"bridge_host": bid, **svc})
                elif svc.get("service_type") == "_adb-tls-connect._tcp" and svc.get("inferred_serial") not in known_serials:
                    unregistered.append({"bridge_host": bid, "kind": "mdns-available", **svc})

        return {
            "configured": True,
            "bridges": [
                {
                    "host_id": bid,
                    "default": bid == self._default_bridge,
                    "local": bool(b.get("local")),
                    "reachable": bid not in bridge_errors,
                    "error": bridge_errors.get(bid),
                    "adb_bin": (bridge_snapshots.get(bid) or {}).get("adb_bin"),
                    "notes": b.get("notes"),
                }
                for bid, b in self._bridges.items()
            ],
            "devices": device_rows,
            "unregistered": unregistered,
            "pairing_services": pairing_services,
        }

    def pair(self, address: str, code: str, *, bridge_host: str | None = None) -> dict[str, Any]:
        bridge = self._resolve_bridge(bridge_host)
        res, _ = self._bridge_exec(bridge, {"op": "pair", "address": address, "code": code}, timeout=30.0)
        return {"bridge_host": bridge["host_id"], **res}

    def shell(
        self,
        device_id: str,
        *,
        argv: list[str] | None = None,
        command: str | None = None,
        timeout: float = 60.0,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android shell on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=max(60, int(timeout) + 60)):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "shell",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "argv": argv,
                    "command": command,
                    "timeout": timeout,
                },
                timeout=timeout + 20.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def install(
        self,
        device_id: str,
        apk_bytes: bytes,
        *,
        replace: bool = True,
        grant: bool = False,
        downgrade: bool = False,
        timeout: float = 180.0,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        if not apk_bytes:
            raise ValueError("APK payload is empty")
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        digest = hashlib.sha256(apk_bytes).hexdigest()
        desc = scope or f"android install APK ({len(apk_bytes)} bytes) on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=max(120, int(timeout) + 60)):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "install",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "replace": replace,
                    "grant": grant,
                    "downgrade": downgrade,
                    "expected_sha256": digest,
                    "timeout": timeout,
                },
                payload=apk_bytes,
                timeout=timeout + 45.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def push(
        self,
        device_id: str,
        data: bytes,
        remote_path: str,
        *,
        backup: bool = False,
        timeout: float = 120.0,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        digest = hashlib.sha256(data).hexdigest()
        desc = scope or f"android push {remote_path} on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=max(90, int(timeout) + 60)):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "push",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "remote_path": remote_path,
                    "backup": backup,
                    "expected_sha256": digest,
                    "timeout": timeout,
                },
                payload=data,
                timeout=timeout + 30.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def pull(
        self,
        device_id: str,
        remote_path: str,
        *,
        max_bytes: int = 64 * 1024 * 1024,
        timeout: float = 120.0,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> tuple[dict[str, Any], bytes]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android pull {remote_path} from {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=max(90, int(timeout) + 60)):
            res, raw = self._bridge_exec(
                bridge,
                {
                    "op": "pull",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "remote_path": remote_path,
                    "max_bytes": max_bytes,
                    "timeout": timeout,
                },
                timeout=timeout + 30.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}, raw

    def sync(
        self,
        device_id: str,
        local_path: str | Path,
        remote_root: str,
        *,
        dry_run: bool = False,
        backup: bool = False,
        delete: bool = False,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        """Synchronize a local config file or directory to `remote_root`, pushing only changed files."""
        src = Path(local_path)
        if not src.exists():
            raise ValueError(f"Local path does not exist: {src}")
        remote_clean = remote_root.rstrip("/") or "/"
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])

        # Build local file map: remote_target_path -> (local_file_path, sha256, size_bytes)
        local_files: dict[str, tuple[Path, str, int]] = {}
        if src.is_file():
            raw = src.read_bytes()
            local_files[remote_clean] = (src, hashlib.sha256(raw).hexdigest(), len(raw))
        elif src.is_dir():
            for child in sorted(src.rglob("*")):
                if child.is_file():
                    rel = child.relative_to(src).as_posix()
                    raw = child.read_bytes()
                    local_files[f"{remote_clean}/{rel}"] = (child, hashlib.sha256(raw).hexdigest(), len(raw))
        else:
            raise ValueError(f"Local path must be a regular file or directory: {src}")

        desc = scope or f"android sync {src.name} -> {remote_clean} on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=600):
            stat_res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "sync_stat",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "remote_root": remote_clean,
                },
                timeout=60.0,
            )
            remote_files = stat_res.get("files") or {}

            to_create: list[str] = []
            to_update: list[str] = []
            unchanged: list[str] = []
            for rpath, (_, lhash, _) in local_files.items():
                rinfo = remote_files.get(rpath)
                if rinfo is None:
                    to_create.append(rpath)
                elif rinfo.get("sha256") == lhash:
                    unchanged.append(rpath)
                else:
                    to_update.append(rpath)

            to_delete = sorted(set(remote_files) - set(local_files)) if (delete and src.is_dir()) else []
            backups: list[str] = []
            transferred_bytes = 0

            if not dry_run:
                for rpath in to_create + to_update:
                    lpath, lhash, lsize = local_files[rpath]
                    data = lpath.read_bytes()
                    push_res, _ = self._bridge_exec(
                        bridge,
                        {
                            "op": "push",
                            "serial": dev["serial"],
                            "allow_wireless": dev["allow_wireless"],
                            "remote_path": rpath,
                            "backup": backup and (rpath in to_update),
                            "expected_sha256": lhash,
                            "timeout": 120.0,
                        },
                        payload=data,
                        timeout=150.0,
                    )
                    transferred_bytes += lsize
                    if push_res.get("backup_path"):
                        backups.append(push_res["backup_path"])

                if to_delete:
                    self._bridge_exec(
                        bridge,
                        {
                            "op": "delete_remote",
                            "serial": dev["serial"],
                            "allow_wireless": dev["allow_wireless"],
                            "remote_paths": to_delete,
                        },
                        timeout=45.0,
                    )

            return {
                "ok": True,
                "device_id": device_id,
                "bridge_host": bridge["host_id"],
                "serial": stat_res.get("serial"),
                "transport": stat_res.get("transport"),
                "transport_kind": stat_res.get("transport_kind"),
                "remote_root": remote_clean,
                "dry_run": dry_run,
                "created": to_create,
                "updated": to_update,
                "unchanged_count": len(unchanged),
                "deleted": to_delete,
                "backups": backups,
                "transferred_bytes": transferred_bytes,
            }

    def screenshot(
        self,
        device_id: str,
        *,
        display_id: int | None = None,
        physical_id: str | None = None,
        publish_artifact: bool = False,
        project: str | None = None,
        slug: str | None = None,
        title: str | None = None,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> tuple[dict[str, Any], bytes]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android screenshot on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=90):
            req: dict[str, Any] = {
                "op": "screenshot",
                "serial": dev["serial"],
                "allow_wireless": dev["allow_wireless"],
                "timeout": 30.0,
            }
            if display_id is not None:
                req["display_id"] = display_id
            if physical_id is not None:
                req["physical_id"] = physical_id
            res, png = self._bridge_exec(bridge, req, timeout=45.0)
            result = {"device_id": device_id, "bridge_host": bridge["host_id"], **res}
            if publish_artifact:
                art = self._service.artifacts().publish(
                    project=project or "android-screenshots",
                    slug=slug or f"{device_id}-latest",
                    title=title or f"{dev['name']} screenshot",
                    filename=f"{device_id}.png",
                    content=png,
                    content_type="image/png",
                    tags=["android", device_id, "screenshot"],
                    origin_host=bridge["host_id"],
                    source="cli",
                )
                result["artifact"] = art
            return result, png

    def displays(
        self,
        device_id: str,
        *,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android displays on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=60):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "displays",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                },
                timeout=25.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def input(
        self,
        device_id: str,
        action: str,
        *,
        x: int | None = None,
        y: int | None = None,
        x1: int | None = None,
        y1: int | None = None,
        x2: int | None = None,
        y2: int | None = None,
        duration_ms: int = 250,
        keycode: str | None = None,
        text: str | None = None,
        display_id: int | None = None,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android input {action} on {device_id}"
        req: dict[str, Any] = {
            "op": "input",
            "serial": dev["serial"],
            "allow_wireless": dev["allow_wireless"],
            "action": action,
        }
        if display_id is not None:
            req["display_id"] = display_id
        if action == "tap":
            req.update({"x": x, "y": y})
        elif action == "swipe":
            req.update({"x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration_ms": duration_ms})
        elif action == "keyevent":
            req["keycode"] = keycode
        elif action == "text":
            req["text"] = text
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=60):
            res, _ = self._bridge_exec(bridge, req, timeout=25.0)
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def ls(
        self,
        device_id: str,
        remote_path: str = "/sdcard",
        *,
        max_entries: int = 500,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android ls {remote_path} on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=60):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "ls",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "remote_path": remote_path,
                    "max_entries": max_entries,
                },
                timeout=35.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def file_op(
        self,
        device_id: str,
        action: str,
        *,
        remote_path: str | None = None,
        src_path: str | None = None,
        dst_path: str | None = None,
        recursive: bool = False,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android file {action} on {device_id}"
        req: dict[str, Any] = {
            "op": "file_op",
            "serial": dev["serial"],
            "allow_wireless": dev["allow_wireless"],
            "action": action,
            "recursive": recursive,
        }
        if remote_path is not None:
            req["remote_path"] = remote_path
        if src_path is not None:
            req["src_path"] = src_path
        if dst_path is not None:
            req["dst_path"] = dst_path
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=90):
            res, _ = self._bridge_exec(bridge, req, timeout=55.0)
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def stat_remote(
        self,
        device_id: str,
        remote_root: str,
        *,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android stat {remote_root} on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=90):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "sync_stat",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "remote_root": remote_root,
                },
                timeout=60.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def delete_remote(
        self,
        device_id: str,
        remote_paths: list[str],
        *,
        owner: str = "switchyard-android",
        scope: str | None = None,
        lease_id: str | None = None,
        wait_seconds: int = 0,
    ) -> dict[str, Any]:
        dev = self._resolve_device(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"])
        desc = scope or f"android delete {len(remote_paths)} path(s) on {device_id}"
        with self._with_device_lease(device_id, lease_id=lease_id, owner=owner, scope=desc, wait_seconds=wait_seconds, ttl_seconds=90):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "delete_remote",
                    "serial": dev["serial"],
                    "allow_wireless": dev["allow_wireless"],
                    "remote_paths": remote_paths,
                },
                timeout=45.0,
            )
            return {"device_id": device_id, "bridge_host": bridge["host_id"], **res}

    def collect_via_bridge(self, collector_config: dict[str, Any]) -> dict[str, Any]:
        """Run Switchyard's passive android.v1 observation script via the configured ADB bridge."""
        config = android_collector.validate_config(collector_config)
        device_id = config["host_id"]
        dev = self.configured_devices().get(device_id)
        bridge = self._resolve_bridge(dev["bridge_host"] if dev else None)
        allow_wireless = dev["allow_wireless"] if dev else True
        script = android_collector._build_script(config) if hasattr(android_collector, "_build_script") else android_collector._command(config)[-1]
        with self._with_device_lease(
            device_id,
            owner="switchyard",
            scope="passive Android metadata via ADB bridge",
            wait_seconds=0,
            ttl_seconds=60,
        ):
            res, _ = self._bridge_exec(
                bridge,
                {
                    "op": "observe",
                    "serial": config["serial"],
                    "allow_wireless": allow_wireless,
                    "script": script,
                    "timeout": 15.0,
                },
                timeout=22.0,
            )
            raw = res["raw_output"].encode("utf-8")
            return android_collector._snapshot(raw, config)


# ---- CLI wiring -------------------------------------------------------------------------------

def register_cli(commands) -> None:
    android = commands.add_parser("android", help="Unified USB & Wireless ADB device management via Switchyard")
    sub = android.add_subparsers(dest="android_command", required=True)

    dev_p = sub.add_parser("devices", help="List configured Android devices, live USB/wireless transports, and lock states")
    dev_p.add_argument("--probe", action="store_true", help="Also query model, Android release, SDK, ABI, and battery")

    pair_p = sub.add_parser("pair", help="Pair a Wireless ADB device (Android 11+) on the bridge host")
    pair_p.add_argument("address", help="Pairing IP:port shown on the Android device")
    pair_p.add_argument("code", help="6-digit pairing code shown on the Android device")
    pair_p.add_argument("--bridge", default=None, help="Bridge host ID (default: configured default bridge)")

    def _add_lease_opts(p):
        p.add_argument("--lease-id", default=None, help="Existing active Switchyard lease ID for this device")
        p.add_argument("--wait", type=int, default=0, help="Seconds to wait for device lease if busy (default 0)")
        p.add_argument("--owner", default=None, help="Lease owner label")
        p.add_argument("--scope", default=None, help="Lease scope description")

    inst_p = sub.add_parser("install", help="Install an APK onto a device under a Switchyard lease")
    inst_p.add_argument("device", help="Android device ID (e.g. thor, dmg, duo)")
    inst_p.add_argument("apk", help="Path to local APK file, or '-' to read raw APK bytes from stdin")
    inst_p.add_argument("--no-replace", action="store_true", help="Do not pass -r to adb install")
    inst_p.add_argument("--grant", action="store_true", help="Pass -g to grant runtime permissions on install")
    inst_p.add_argument("--downgrade", action="store_true", help="Pass -d to allow version downgrade")
    _add_lease_opts(inst_p)

    push_p = sub.add_parser("push", help="Push a local file to a device path under a Switchyard lease")
    push_p.add_argument("device", help="Android device ID")
    push_p.add_argument("source", help="Local file path, or '-' to read raw bytes from stdin")
    push_p.add_argument("remote_path", help="Destination absolute path on the Android device")
    push_p.add_argument("--backup", action="store_true", help="Back up existing remote file before overwriting")
    _add_lease_opts(push_p)

    pull_p = sub.add_parser("pull", help="Pull a file from a device under a Switchyard lease")
    pull_p.add_argument("device", help="Android device ID")
    pull_p.add_argument("remote_path", help="Source absolute path on the Android device")
    pull_p.add_argument("destination", help="Local output file path, or '-' to stream raw bytes to stdout")
    _add_lease_opts(pull_p)

    sync_p = sub.add_parser("sync", help="Synchronize a local config file or directory to a device (changed files only)")
    sync_p.add_argument("device", help="Android device ID")
    sync_p.add_argument("source", help="Local file or directory path")
    sync_p.add_argument("remote_root", help="Remote absolute file or directory root on the Android device")
    sync_p.add_argument("--dry-run", action="store_true", help="Show planned changes without modifying the device")
    sync_p.add_argument("--backup", action="store_true", help="Back up modified remote files before overwriting")
    sync_p.add_argument("--delete", action="store_true", help="Delete extra remote files not present locally (directories only)")
    _add_lease_opts(sync_p)

    stat_p = sub.add_parser("stat", help="List remote file hashes under a path (used for diff/sync)")
    stat_p.add_argument("device", help="Android device ID")
    stat_p.add_argument("remote_root", help="Remote absolute path on the Android device")
    _add_lease_opts(stat_p)

    del_p = sub.add_parser("delete-remote", help="Delete explicit remote file paths under a Switchyard lease")
    del_p.add_argument("device", help="Android device ID")
    del_p.add_argument("remote_paths", nargs="+", help="Remote absolute file paths to remove")
    _add_lease_opts(del_p)

    shell_p = sub.add_parser("shell", help="Run a shell command on a device under a Switchyard lease (pass -- CMD...)")
    shell_p.add_argument("device", help="Android device ID")
    shell_p.add_argument("--timeout", type=float, default=60.0, help="Command timeout in seconds (1-300)")
    _add_lease_opts(shell_p)

    shot_p = sub.add_parser("screenshot", help="Capture a PNG screenshot from a device under a Switchyard lease")
    shot_p.add_argument("device", help="Android device ID")
    shot_p.add_argument("--display", type=int, default=None, help="Logical display ID (e.g. 0 or 4 on dual-screen handhelds)")
    shot_p.add_argument("--out", default=None, help="Save PNG to this local path (or '-' for raw stdout)")
    shot_p.add_argument("--publish-artifact", action="store_true", help="Publish screenshot directly into Switchyard Artifacts")
    shot_p.add_argument("--project", default=None, help="Artifact project slug (with --publish-artifact)")
    shot_p.add_argument("--slug", default=None, help="Artifact slug (with --publish-artifact)")
    shot_p.add_argument("--title", default=None, help="Artifact title (with --publish-artifact)")
    _add_lease_opts(shot_p)

    disp_p = sub.add_parser("displays", help="List available displays (logical + physical IDs and resolutions)")
    disp_p.add_argument("device", help="Android device ID")
    _add_lease_opts(disp_p)

    ls_p = sub.add_parser("ls", help="List files in a remote directory on an Android device")
    ls_p.add_argument("device", help="Android device ID")
    ls_p.add_argument("remote_path", nargs="?", default="/sdcard", help="Remote directory path (default /sdcard)")
    _add_lease_opts(ls_p)

    proxy_p = sub.add_parser("proxy", help="Run a scoped, leased loopback ADB proxy for 60 fps scrcpy or adb")
    proxy_p.add_argument("device", help="Android device ID")
    proxy_p.add_argument("--port", type=int, default=0, help="Local TCP port on 127.0.0.1 (default: ephemeral)")
    proxy_p.add_argument("--ttl", type=int, default=300, help="Lease TTL in seconds (auto-renewed while running)")
    _add_lease_opts(proxy_p)

    # Companion node management (works unplugged & over Tailscale)
    sub.add_parser("nodes", help="List enrolled Android companion nodes, staged APKs, and pending file jobs")

    stage_p = sub.add_parser("stage-apk", help="Stage an APK in Switchyard's Deploy Inbox for companion Android devices")
    stage_p.add_argument("apk", help="Path to local APK file, or '-' to read raw bytes from stdin")
    stage_p.add_argument("--target", action="append", required=True, help="Target device ID or '*' for all nodes (repeatable)")
    stage_p.add_argument("--filename", default=None, help="APK filename (required when reading from stdin)")
    stage_p.add_argument("--label", default=None, help="Display label for the APK update")
    stage_p.add_argument("--package", default=None, help="Android applicationId / package name")
    stage_p.add_argument("--version", default=None, help="Version name (e.g. 0.2.0)")
    stage_p.add_argument("--version-code", type=int, default=None, help="Integer versionCode")
    stage_p.add_argument("--notes", default=None, help="Release notes shown on the Android device")
    stage_p.add_argument("--origin-host", default=None, help="Originating host ID")

    apks_p = sub.add_parser("apks", help="List staged APKs in Switchyard's Deploy Inbox")
    apks_p.add_argument("--device", default=None, help="Filter by device ID")

    del_apk_p = sub.add_parser("delete-apk", help="Remove a staged APK and its inbox assignments")
    del_apk_p.add_argument("apk_id")

    npush_p = sub.add_parser("node-push", help="Queue a config file push for an unplugged/Tailscale Android companion node")
    npush_p.add_argument("device", help="Android companion device ID")
    npush_p.add_argument("source", help="Local file path, or '-' to read raw bytes from stdin")
    npush_p.add_argument("remote_path", help="Destination path inside the device's allowlisted sync roots")
    npush_p.add_argument("--no-backup", action="store_true", help="Do not back up an existing file on the device")
    npush_p.add_argument("--origin-host", default=None, help="Originating host ID")

    npull_p = sub.add_parser("node-pull", help="Queue a config file pull from an unplugged/Tailscale Android companion node")
    npull_p.add_argument("device", help="Android companion device ID")
    npull_p.add_argument("remote_path", help="Source path inside the device's allowlisted sync roots")
    npull_p.add_argument("--origin-host", default=None, help="Originating host ID")

    jobs_p = sub.add_parser("file-jobs", help="List queued and completed companion node file jobs")
    jobs_p.add_argument("--device", default=None, help="Filter by device ID")


def run_cli(args, service, command_argv: list[str] | None = None) -> dict[str, Any] | None:
    cmd = args.android_command
    nodes = service.android_nodes()
    if cmd == "nodes":
        return nodes.list_nodes()
    if cmd == "stage-apk":
        raw = sys.stdin.buffer.read() if args.apk == "-" else Path(args.apk).read_bytes()
        fname = args.filename or ("app.apk" if args.apk == "-" else Path(args.apk).name)
        return nodes.stage_apk(
            raw,
            filename=fname,
            target_devices=list(args.target),
            label=args.label,
            package_name=args.package,
            version_name=args.version,
            version_code=args.version_code,
            notes=args.notes,
            origin_host=args.origin_host,
        )
    if cmd == "apks":
        return nodes.list_apks(device_id=args.device)
    if cmd == "delete-apk":
        return nodes.delete_apk(args.apk_id)
    if cmd == "node-push":
        raw = sys.stdin.buffer.read() if args.source == "-" else Path(args.source).read_bytes()
        return nodes.queue_file_push(
            args.device,
            raw,
            args.remote_path,
            backup=not args.no_backup,
            origin_host=args.origin_host,
        )
    if cmd == "node-pull":
        return nodes.queue_file_pull(args.device, args.remote_path, origin_host=args.origin_host)
    if cmd == "file-jobs":
        return nodes.list_file_jobs(device_id=args.device)

    manager = service.android()
    if manager is None:
        raise ValueError("No Android hub is configured (create a sibling <catalog>.android.json file)")
    if cmd == "devices":
        return manager.devices(probe_props=bool(args.probe))
    if cmd == "pair":
        return manager.pair(args.address, args.code, bridge_host=args.bridge)

    lease_kw = {
        "lease_id": args.lease_id or os.environ.get("SWITCHYARD_LEASE_ID"),
        "wait_seconds": int(args.wait or 0),
        "owner": args.owner or f"{os.environ.get('USER', 'cli')}:android",
        "scope": args.scope,
    }
    if cmd == "install":
        apk_bytes = sys.stdin.buffer.read() if args.apk == "-" else Path(args.apk).read_bytes()
        return manager.install(
            args.device,
            apk_bytes,
            replace=not args.no_replace,
            grant=bool(args.grant),
            downgrade=bool(args.downgrade),
            **lease_kw,
        )
    if cmd == "push":
        data = sys.stdin.buffer.read() if args.source == "-" else Path(args.source).read_bytes()
        return manager.push(args.device, data, args.remote_path, backup=bool(args.backup), **lease_kw)
    if cmd == "pull":
        meta, data = manager.pull(args.device, args.remote_path, **lease_kw)
        if args.destination == "-":
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            return None
        dest = Path(args.destination)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return {**meta, "saved_to": str(dest)}
    if cmd == "sync":
        return manager.sync(
            args.device,
            args.source,
            args.remote_root,
            dry_run=bool(args.dry_run),
            backup=bool(args.backup),
            delete=bool(args.delete),
            **lease_kw,
        )
    if cmd == "stat":
        return manager.stat_remote(args.device, args.remote_root, **lease_kw)
    if cmd == "delete-remote":
        return manager.delete_remote(args.device, list(args.remote_paths), **lease_kw)
    if cmd == "shell":
        if not command_argv:
            raise ValueError("android shell requires a command after '--'")
        return manager.shell(args.device, argv=list(command_argv), timeout=float(args.timeout), **lease_kw)
    if cmd == "screenshot":
        meta, png = manager.screenshot(
            args.device,
            display_id=args.display,
            publish_artifact=bool(args.publish_artifact),
            project=args.project,
            slug=args.slug,
            title=args.title,
            **lease_kw,
        )
        if args.out == "-":
            sys.stdout.buffer.write(png)
            sys.stdout.buffer.flush()
            return None
        if args.out:
            dest = Path(args.out)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(png)
            meta["saved_to"] = str(dest)
        return meta
    if cmd == "displays":
        return manager.displays(args.device, **lease_kw)
    if cmd == "ls":
        return manager.ls(args.device, args.remote_path, **lease_kw)
    if cmd == "proxy":
        from .android_proxy import run_leased_proxy
        run_leased_proxy(
            manager,
            args.device,
            port=int(args.port or 0),
            ttl_seconds=max(60, min(int(args.ttl or 300), 1800)),
            **lease_kw,
        )
        return None
    raise ValueError(f"Unknown android command: {cmd!r}")
