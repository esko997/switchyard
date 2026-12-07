"""Opt-in compute pool recommendation, atomic host leasing, and bounded FIFO queue.

Reads cached host telemetry (CPU, RAM, disk, GPU VRAM, auto-detected utilities, declared capabilities)
and Switchyard's authoritative lease state (`leases.sqlite3`) without contacting hosts.

Configuration is an explicit opt-in sibling file `<catalog>.compute.json` (`schema_version: 1`).
Discovery alone never enrolls a host into the compute pool.

Queue state lives in `<state_dir>/compute/queue.sqlite3` (SQLite WAL, mode 0600 in a 0700 directory):
- Queue tickets express resource requirements (never wedged onto a single blocked/stale host).
- Tickets expire after a configurable wait cap (`queue_timeout_seconds`, default 15 min) so callers
  cannot accumulate indefinitely.
- When an eligible pool host becomes free, the oldest matching ticket transitions to `offered` with
  a short claim window (`offer_window_seconds`, default 120 s). Claiming converts the offer into a
  normal cooperative Switchyard host lease (default 60 min, up to 120 min, renewable). If an agent
  dies or moves on without claiming, the offer expires quickly and advances to the next ticket.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import stat
import sys
import threading
import time
from typing import Any

from .agent_leases import _read_input, ttl_seconds
from .leases import LeaseBusy

DEFAULT_QUEUE_TIMEOUT_SECONDS = 900       # 15 minutes max wait in queue by default
MAX_QUEUE_TIMEOUT_SECONDS = 3600          # 60 minutes absolute ceiling
DEFAULT_OFFER_WINDOW_SECONDS = 120        # 2 minutes to convert an offered host into a real lease
MAX_OFFER_WINDOW_SECONDS = 300            # 5 minutes ceiling
DEFAULT_RESERVE_RAM_MIB = 2048            # Keep 2 GiB headroom on compute hosts by default
DEFAULT_RESERVE_DISK_MIB = 2048           # Keep 2 GiB free disk by default
DEFAULT_MAX_QUEUE_TICKETS = 32
DEFAULT_LEASE_TTL_MINUTES = 60
MAX_LEASE_TTL_MINUTES = 120
MAX_WAIT_SECONDS = 1800                   # 30 minutes max blocking CLI --wait

HOST_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
TICKET_ID = re.compile(r"[0-9a-f]{32}\Z")
CAPABILITY = re.compile(r"[a-z0-9][a-z0-9._+-]{0,63}\Z")
ARCH = re.compile(r"[a-z0-9_-]{1,32}\Z")
CONFIG_LIMIT = 65536
MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024

_CONFIG_KEYS = {"schema_version", "hosts"}
_CONFIG_OPTIONAL = {
    "default_queue_timeout_seconds",
    "max_queue_timeout_seconds",
    "default_offer_window_seconds",
    "max_offer_window_seconds",
    "max_queue_tickets",
}
_HOST_KEYS = {"host_id"}
_HOST_OPTIONAL = {"priority", "reserve_ram_mib", "reserve_disk_mib", "capabilities", "notes"}


def _iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _clean_cap(value: Any, label: str = "capability") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    cleaned = value.strip().lower()
    if not CAPABILITY.fullmatch(cleaned):
        raise ValueError(f"invalid {label} {value!r}")
    return cleaned


def _clean_caps(values: Any, label: str = "capabilities", limit: int = 64) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > limit:
        raise ValueError(f"{label} must be a list of at most {limit} items")
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        c = _clean_cap(item, label)
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _clean_host_ids(values: Any, label: str) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > 32:
        raise ValueError(f"{label} must be a list of at most 32 host IDs")
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        if not isinstance(item, str) or not HOST_ID.fullmatch(item):
            raise ValueError(f"invalid host ID in {label}: {item!r}")
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _clean_scope(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("scope must be nonempty single-line text (max 512 chars)")
    return value.strip()


def parse_size_mib(value: str | int | float | None, label: str = "size") -> int:
    """Parse sizes like '8G', '4096M', '8GiB', or numeric GiB into integer MiB."""
    if value is None or value == "" or value == 0:
        return 0
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a size (e.g. 8G, 4096M) or number")
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or value < 0 or value > 4096:
            raise ValueError(f"{label} GiB must be between 0 and 4096")
        return int(round(value * 1024))
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a size string like 8G or 4096M")
    raw = value.strip().lower()
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*(m|mb|mib|g|gb|gib)?", raw)
    if not match:
        raise ValueError(f"invalid {label} {value!r}: use e.g. 8G, 4096M, or 4.5G")
    amount = float(match.group(1))
    unit = match.group(2) or "g"
    if not math.isfinite(amount) or amount < 0:
        raise ValueError(f"invalid {label}")
    mib = amount if unit.startswith("m") else amount * 1024.0
    if mib > 4096 * 1024:
        raise ValueError(f"{label} exceeds limit")
    return int(round(mib))


def load_config(path: str | Path) -> dict[str, Any]:
    """Load and validate an opt-in compute pool configuration JSON."""
    with Path(path).open("rb") as stream:
        raw = stream.read(CONFIG_LIMIT + 1)
    if len(raw) > CONFIG_LIMIT:
        raise ValueError("Compute configuration too large")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not _CONFIG_KEYS <= set(data) <= _CONFIG_KEYS | _CONFIG_OPTIONAL:
        raise ValueError("Invalid compute configuration fields")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("Unsupported compute configuration schema_version (expected 1)")

    def _int_opt(key: str, default: int, lo: int, hi: int) -> int:
        val = data.get(key, default)
        if type(val) is not int or not lo <= val <= hi:
            raise ValueError(f"{key} must be an integer between {lo} and {hi}")
        return val

    max_q = _int_opt("max_queue_timeout_seconds", MAX_QUEUE_TIMEOUT_SECONDS, 60, 7200)
    def_q = _int_opt("default_queue_timeout_seconds", min(DEFAULT_QUEUE_TIMEOUT_SECONDS, max_q), 30, max_q)
    max_o = _int_opt("max_offer_window_seconds", MAX_OFFER_WINDOW_SECONDS, 30, 600)
    def_o = _int_opt("default_offer_window_seconds", min(DEFAULT_OFFER_WINDOW_SECONDS, max_o), 30, max_o)
    max_tickets = _int_opt("max_queue_tickets", DEFAULT_MAX_QUEUE_TICKETS, 1, 128)

    hosts_raw = data["hosts"]
    if not isinstance(hosts_raw, list) or not hosts_raw or len(hosts_raw) > 64:
        raise ValueError("Compute configuration must declare 1-64 hosts")
    hosts: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(hosts_raw):
        if not isinstance(item, dict) or not _HOST_KEYS <= set(item) <= _HOST_KEYS | _HOST_OPTIONAL:
            raise ValueError(f"Invalid compute host entry at index {index}")
        host_id = item["host_id"]
        if not isinstance(host_id, str) or not HOST_ID.fullmatch(host_id) or host_id in seen:
            raise ValueError(f"Invalid or duplicate compute host_id: {host_id!r}")
        seen.add(host_id)
        priority = item.get("priority", (index + 1) * 10)
        if type(priority) is not int or not 0 <= priority <= 10000:
            raise ValueError(f"Invalid priority for {host_id}")
        reserve_ram = item.get("reserve_ram_mib", DEFAULT_RESERVE_RAM_MIB)
        if type(reserve_ram) is not int or not 0 <= reserve_ram <= 512 * 1024:
            raise ValueError(f"Invalid reserve_ram_mib for {host_id}")
        reserve_disk = item.get("reserve_disk_mib", DEFAULT_RESERVE_DISK_MIB)
        if type(reserve_disk) is not int or not 0 <= reserve_disk <= 10 * 1024 * 1024:
            raise ValueError(f"Invalid reserve_disk_mib for {host_id}")
        caps = _clean_caps(item.get("capabilities"), f"capabilities for {host_id}")
        notes = item.get("notes")
        if notes is not None and (not isinstance(notes, str) or len(notes) > 512):
            raise ValueError(f"Invalid notes for {host_id}")
        hosts.append({
            "host_id": host_id,
            "priority": priority,
            "reserve_ram_mib": reserve_ram,
            "reserve_disk_mib": reserve_disk,
            "capabilities": caps,
            "notes": notes.strip() if isinstance(notes, str) and notes.strip() else None,
        })
    return {
        "schema_version": 1,
        "default_queue_timeout_seconds": def_q,
        "max_queue_timeout_seconds": max_q,
        "default_offer_window_seconds": def_o,
        "max_offer_window_seconds": max_o,
        "max_queue_tickets": max_tickets,
        "hosts": hosts,
    }


def _best_disk_avail_mib(snapshot: dict[str, Any] | None) -> int | None:
    if not snapshot:
        return None
    filesystems = (snapshot.get("storage") or {}).get("filesystems") or []
    preferred_mounts = ("/home", "/var/tmp", "/tmp", "/")
    best_pref: int | None = None
    best_any: int | None = None
    for fs in filesystems:
        if fs.get("kind") != "persistent" or fs.get("read_only") is True:
            continue
        avail = fs.get("available_bytes")
        if not isinstance(avail, int) or avail < 0:
            continue
        mib = avail // MIB
        mounts = fs.get("mounts") or []
        if any(m in preferred_mounts or any(m.startswith(p + "/") for p in ("/home",)) for m in mounts):
            if best_pref is None or mib > best_pref:
                best_pref = mib
        if best_any is None or mib > best_any:
            best_any = mib
    return best_pref if best_pref is not None else best_any


def _gpu_summary(snapshot: dict[str, Any] | None) -> tuple[list[dict[str, Any]], int | None, set[str]]:
    if not snapshot:
        return [], None, set()
    gpus = snapshot.get("gpus") or []
    result: list[dict[str, Any]] = []
    max_free_vram: int | None = None
    tags: set[str] = set()
    if gpus:
        tags.add("gpu")
    for gpu in gpus:
        driver = (gpu.get("driver") or "").lower()
        if "amd" in driver or "radeon" in driver:
            tags.add("amd-gpu")
        elif "nvidia" in driver or "nouveau" in driver:
            tags.add("nvidia-gpu")
        elif "i915" in driver or "xe" in driver:
            tags.add("intel-gpu")
        tot = gpu.get("vram_total_bytes")
        used = gpu.get("vram_used_bytes")
        free_mib: int | None = None
        if isinstance(tot, int) and isinstance(used, int) and tot >= used:
            free_mib = (tot - used) // MIB
            if max_free_vram is None or free_mib > max_free_vram:
                max_free_vram = free_mib
        result.append({
            "name": gpu.get("name"),
            "driver": gpu.get("driver"),
            "busy_percent": gpu.get("busy_percent"),
            "vram_total_mib": (tot // MIB) if isinstance(tot, int) else None,
            "vram_free_mib": free_mib,
        })
    return result, max_free_vram, tags


class QueueStore:
    """Durable SQLite WAL queue for compute host reservations."""

    def __init__(self, state_dir: str | Path, *, clock=time.time):
        self.clock = clock
        self.directory = Path(state_dir) / "compute"
        self.directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("Compute queue state must be an owned private directory")
        self.directory.chmod(0o700)
        self.path = self.directory / "queue.sqlite3"
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise ValueError("Compute queue database must be an owned private regular file")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        db = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tickets (
                    ticket_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    requirements TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    owner TEXT,
                    origin_host TEXT,
                    origin_user TEXT,
                    agent_id TEXT,
                    worktree TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    offered_host TEXT,
                    offered_at REAL,
                    offer_expires_at REAL,
                    claimed_host TEXT,
                    claimed_lease_id TEXT,
                    updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS tickets_active ON tickets(status, created_at);
            """)
        finally:
            db.close()

    @contextmanager
    def transaction(self, *, write: bool = False):
        db = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA synchronous=NORMAL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        except BaseException:
            if write and db.in_transaction:
                db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def format_row(row: sqlite3.Row, *, position: int | None = None, now: float | None = None) -> dict[str, Any]:
        req = json.loads(row["requirements"])
        now_val = time.time() if now is None else now
        item: dict[str, Any] = {
            "ticket_id": row["ticket_id"],
            "status": row["status"],
            "scope": row["scope"],
            "requirements": req,
            "owner": row["owner"],
            "origin_host": row["origin_host"],
            "origin_user": row["origin_user"],
            "agent_id": row["agent_id"],
            "created_at": _iso(row["created_at"]),
            "expires_at": _iso(row["expires_at"]),
            "offered_host": row["offered_host"],
            "offered_at": _iso(row["offered_at"]),
            "offer_expires_at": _iso(row["offer_expires_at"]),
            "claimed_host": row["claimed_host"],
            "claimed_lease_id": row["claimed_lease_id"],
            "updated_at": _iso(row["updated_at"]),
        }
        if position is not None:
            item["position"] = position
        if row["status"] == "queued":
            item["wait_remaining_seconds"] = max(0, int(row["expires_at"] - now_val))
        elif row["status"] == "offered" and row["offer_expires_at"] is not None:
            item["offer_remaining_seconds"] = max(0, int(row["offer_expires_at"] - now_val))
        return item


def validate_requirements(
    *,
    min_ram_mib: int = 0,
    min_cpus: int = 0,
    min_disk_mib: int = 0,
    min_vram_mib: int = 0,
    arch: str | None = None,
    tools: list[str] | None = None,
    preferred_hosts: list[str] | None = None,
    exclude_hosts: list[str] | None = None,
    ttl_minutes: int = DEFAULT_LEASE_TTL_MINUTES,
    offer_window_seconds: int = DEFAULT_OFFER_WINDOW_SECONDS,
    max_offer_window: int = MAX_OFFER_WINDOW_SECONDS,
) -> dict[str, Any]:
    for name, val, limit in (
        ("min_ram_mib", min_ram_mib, 4096 * 1024),
        ("min_cpus", min_cpus, 1024),
        ("min_disk_mib", min_disk_mib, 64 * 1024 * 1024),
        ("min_vram_mib", min_vram_mib, 1024 * 1024),
    ):
        if type(val) is not int or not 0 <= val <= limit:
            raise ValueError(f"{name} must be an integer between 0 and {limit}")
    clean_arch: str | None = None
    if arch is not None and arch != "":
        if not isinstance(arch, str) or not ARCH.fullmatch(arch.strip().lower()):
            raise ValueError(f"invalid architecture: {arch!r}")
        clean_arch = arch.strip().lower()
    if type(ttl_minutes) is not int or not 1 <= ttl_minutes <= MAX_LEASE_TTL_MINUTES:
        raise ValueError(f"ttl_minutes must be between 1 and {MAX_LEASE_TTL_MINUTES}")
    if type(offer_window_seconds) is not int or not 30 <= offer_window_seconds <= max_offer_window:
        raise ValueError(f"offer_window_seconds must be between 30 and {max_offer_window}")
    return {
        "min_ram_mib": min_ram_mib,
        "min_cpus": min_cpus,
        "min_disk_mib": min_disk_mib,
        "min_vram_mib": min_vram_mib,
        "arch": clean_arch,
        "tools": _clean_caps(tools, "tools", limit=32),
        "preferred_hosts": _clean_host_ids(preferred_hosts, "preferred_hosts"),
        "exclude_hosts": _clean_host_ids(exclude_hosts, "exclude_hosts"),
        "ttl_minutes": ttl_minutes,
        "offer_window_seconds": offer_window_seconds,
    }


class ComputeManager:
    """Recommends, leases, and queues opt-in compute pool hosts."""

    def __init__(self, service: Any, config: dict[str, Any], *, clock=time.time):
        self.service = service
        self.config = config
        self.clock = clock
        self.store = QueueStore(service.state_dir, clock=clock)

    def _pool_snapshot(self) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        """Build per-pool-host telemetry & lock view from Switchyard's cache (no host contact)."""
        fleet = self.service.fleet()
        locks_data = self.service.device_locks()
        registry_hosts = {h["id"]: h for h in self.service.hosts()["hosts"]}
        fleet_hosts = {h["id"]: h for h in fleet.get("hosts", [])}
        lock_by_host: dict[str, dict[str, Any]] = {}
        for row in locks_data.get("ledgers", []):
            for hid in row.get("host_ids") or []:
                lock_by_host[hid] = row

        entries: list[dict[str, Any]] = []
        by_id: dict[str, dict[str, Any]] = {}
        for cfg in sorted(self.config["hosts"], key=lambda item: (item["priority"], item["host_id"])):
            hid = cfg["host_id"]
            fhost = fleet_hosts.get(hid)
            rhost = registry_hosts.get(hid) or {}
            obs = (fhost or {}).get("observation") or {}
            snap = obs.get("snapshot") or {}
            cpu = snap.get("cpu") or {}
            mem = snap.get("memory") or {}
            gpus, max_free_vram_mib, gpu_tags = _gpu_summary(snap)
            disk_avail_mib = _best_disk_avail_mib(snap)
            total_ram_mib = (mem["total_bytes"] // MIB) if isinstance(mem.get("total_bytes"), int) else None
            avail_ram_mib = (mem["available_bytes"] // MIB) if isinstance(mem.get("available_bytes"), int) else None
            usable_ram_mib = max(0, avail_ram_mib - cfg["reserve_ram_mib"]) if avail_ram_mib is not None else None
            usable_disk_mib = max(0, disk_avail_mib - cfg["reserve_disk_mib"]) if disk_avail_mib is not None else None

            detected_utilities = sorted({u.lower() for u in (snap.get("utilities") or []) if isinstance(u, str)})
            declared = {c.lower() for c in ((fhost or {}).get("declared_capabilities") or []) if isinstance(c, str)}
            pool_caps = {c.lower() for c in cfg["capabilities"]}
            all_caps = sorted(declared | pool_caps | set(detected_utilities) | gpu_tags)

            lock_row = lock_by_host.get(hid) or {}
            lock_state = lock_row.get("state") or "free"
            sw_lease = lock_row.get("switchyard_lease") or {}
            blocked = bool(lock_row.get("blocked"))
            suspect = bool(sw_lease.get("suspect"))
            collector = rhost.get("collector") or {}
            entry = {
                "host_id": hid,
                "hostname": (fhost or {}).get("hostname") or hid,
                "priority": cfg["priority"],
                "notes": cfg["notes"],
                "registered": fhost is not None,
                "architecture": ((snap.get("host") or {}).get("architecture") or (fhost or {}).get("architecture") or "unknown").lower(),
                "freshness": obs.get("freshness") or "never",
                "observed_at": obs.get("snapshot", {}).get("observed_at") if snap else None,
                "lock_state": "blocked" if blocked else ("suspect" if suspect else lock_state),
                "lock_owner": sw_lease.get("owner"),
                "lock_scope": sw_lease.get("scope"),
                "lock_expires_at": sw_lease.get("expires_at"),
                "ssh_target": collector.get("target") if collector.get("transport") == "ssh" else None,
                "ssh_port": collector.get("port", 22) if collector.get("transport") == "ssh" else None,
                "logical_cpus": cpu.get("logical_count"),
                "load_1m": cpu.get("load_1m"),
                "cpu_utilization_percent": cpu.get("utilization_percent"),
                "ram_total_mib": total_ram_mib,
                "ram_available_mib": avail_ram_mib,
                "reserve_ram_mib": cfg["reserve_ram_mib"],
                "usable_ram_mib": usable_ram_mib,
                "disk_available_mib": disk_avail_mib,
                "reserve_disk_mib": cfg["reserve_disk_mib"],
                "usable_disk_mib": usable_disk_mib,
                "gpus": gpus,
                "free_vram_mib": max_free_vram_mib,
                "utilities": detected_utilities,
                "capabilities": all_caps,
            }
            entries.append(entry)
            by_id[hid] = entry
        return entries, by_id

    @staticmethod
    def _match_host(
        entry: dict[str, Any],
        req: dict[str, Any],
        *,
        reserved_hosts: set[str],
        check_availability: bool = True,
    ) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        hid = entry["host_id"]
        if not entry["registered"]:
            reasons.append("not found in host registry")
            return False, reasons
        if hid in req["exclude_hosts"]:
            reasons.append("excluded by caller")
        if entry["freshness"] != "fresh":
            reasons.append(f"telemetry is {entry['freshness']} (host may be offline)")
        if check_availability:
            if entry["lock_state"] == "blocked":
                reasons.append("blocked by operator lease break")
            elif entry["lock_state"] == "suspect":
                reasons.append("quarantined as suspect lease")
            elif entry["lock_state"] != "free":
                owner = entry["lock_owner"] or "another holder"
                reasons.append(f"busy: leased by {owner}")
            elif hid in reserved_hosts:
                reasons.append("offered to an earlier queued ticket")
        if req["arch"] and entry["architecture"] != req["arch"]:
            reasons.append(f"architecture {entry['architecture']} != {req['arch']}")
        if req["min_ram_mib"] > 0:
            usable = entry["usable_ram_mib"]
            if usable is None:
                reasons.append("RAM availability unknown")
            elif usable < req["min_ram_mib"]:
                reasons.append(f"usable RAM {usable / 1024:.1f} GiB < {req['min_ram_mib'] / 1024:.1f} GiB required")
        if req["min_cpus"] > 0:
            cpus = entry["logical_cpus"]
            if cpus is None:
                reasons.append("CPU count unknown")
            elif cpus < req["min_cpus"]:
                reasons.append(f"{cpus} CPUs < {req['min_cpus']} required")
        if req["min_disk_mib"] > 0:
            usable_disk = entry["usable_disk_mib"]
            if usable_disk is None:
                reasons.append("disk space unknown")
            elif usable_disk < req["min_disk_mib"]:
                reasons.append(f"usable disk {usable_disk / 1024:.1f} GiB < {req['min_disk_mib'] / 1024:.1f} GiB required")
        if req["min_vram_mib"] > 0:
            vram = entry["free_vram_mib"]
            if vram is None:
                reasons.append("GPU VRAM availability unknown")
            elif vram < req["min_vram_mib"]:
                reasons.append(f"free VRAM {vram / 1024:.1f} GiB < {req['min_vram_mib'] / 1024:.1f} GiB required")
        if req["tools"]:
            have = set(entry["capabilities"])
            missing = [t for t in req["tools"] if t not in have]
            if missing:
                reasons.append("missing tools/capabilities: " + ", ".join(missing))
        return len(reasons) == 0, reasons

    @staticmethod
    def _rank_key(entry: dict[str, Any], req: dict[str, Any]) -> tuple:
        preferred = 0 if entry["host_id"] in req["preferred_hosts"] else 1
        usable_ram = entry["usable_ram_mib"] or 0
        cpus = entry["logical_cpus"] or 1
        load_ratio = (entry["load_1m"] or 0.0) / max(1, cpus)
        return (preferred, entry["priority"], -usable_ram, round(load_ratio, 3), entry["host_id"])

    def _reconcile_tx(self, db: sqlite3.Connection, entries: list[dict[str, Any]], by_id: dict[str, dict[str, Any]], now: float) -> set[str]:
        """Expire stale tickets/offers, release offers on wedged/busy hosts, and advance FIFO offers."""
        # 1. Expire queued tickets past wait deadline.
        db.execute(
            "UPDATE tickets SET status='expired', offered_host=NULL, offered_at=NULL, offer_expires_at=NULL, updated_at=? "
            "WHERE status='queued' AND expires_at <= ?",
            (now, now),
        )
        # 2. Expire offered tickets whose short claim window elapsed.
        db.execute(
            "UPDATE tickets SET status='expired', offered_host=NULL, offered_at=NULL, offer_expires_at=NULL, updated_at=? "
            "WHERE status='offered' AND (offer_expires_at <= ? OR expires_at <= ?)",
            (now, now, now),
        )
        # 3. Validate existing offers: if the offered host became busy/blocked/stale/insufficient, requeue cleanly.
        reserved: set[str] = set()
        offered_rows = db.execute("SELECT * FROM tickets WHERE status='offered' ORDER BY created_at ASC, rowid ASC").fetchall()
        for row in offered_rows:
            hid = row["offered_host"]
            req = json.loads(row["requirements"])
            entry = by_id.get(hid) if hid else None
            ok = entry is not None and self._match_host(entry, req, reserved_hosts=reserved, check_availability=True)[0]
            if ok:
                reserved.add(hid)
            else:
                db.execute(
                    "UPDATE tickets SET status='queued', offered_host=NULL, offered_at=NULL, offer_expires_at=NULL, updated_at=? "
                    "WHERE ticket_id=?",
                    (now, row["ticket_id"]),
                )
        # 4. Advance oldest queued tickets onto any free matching hosts not yet reserved.
        queued_rows = db.execute("SELECT * FROM tickets WHERE status='queued' ORDER BY created_at ASC, rowid ASC").fetchall()
        for row in queued_rows:
            req = json.loads(row["requirements"])
            candidates = [e for e in entries if self._match_host(e, req, reserved_hosts=reserved, check_availability=True)[0]]
            if not candidates:
                continue
            candidates.sort(key=lambda e: self._rank_key(e, req))
            chosen = candidates[0]["host_id"]
            offer_window = int(req.get("offer_window_seconds") or self.config["default_offer_window_seconds"])
            offer_exp = min(float(row["expires_at"]), now + offer_window)
            db.execute(
                "UPDATE tickets SET status='offered', offered_host=?, offered_at=?, offer_expires_at=?, updated_at=? "
                "WHERE ticket_id=?",
                (chosen, now, offer_exp, now, row["ticket_id"]),
            )
            reserved.add(chosen)
        return reserved

    def _active_tickets_tx(self, db: sqlite3.Connection, now: float) -> list[dict[str, Any]]:
        rows = db.execute(
            "SELECT * FROM tickets WHERE status IN ('queued', 'offered') ORDER BY created_at ASC, rowid ASC"
        ).fetchall()
        result: list[dict[str, Any]] = []
        qpos = 0
        for row in rows:
            pos: int | None = None
            if row["status"] == "queued":
                qpos += 1
                pos = qpos
            result.append(self.store.format_row(row, position=pos, now=now))
        return result

    def hosts(
        self,
        *,
        min_ram_mib: int = 0,
        min_cpus: int = 0,
        min_disk_mib: int = 0,
        min_vram_mib: int = 0,
        arch: str | None = None,
        tools: list[str] | None = None,
    ) -> dict[str, Any]:
        req = validate_requirements(
            min_ram_mib=min_ram_mib, min_cpus=min_cpus, min_disk_mib=min_disk_mib,
            min_vram_mib=min_vram_mib, arch=arch, tools=tools,
            max_offer_window=self.config["max_offer_window_seconds"],
        )
        entries, by_id = self._pool_snapshot()
        now = self.clock()
        with self.store.transaction(write=True) as db:
            reserved = self._reconcile_tx(db, entries, by_id, now)
            active = self._active_tickets_tx(db, now)
        offered_by_host = {t["offered_host"]: t["ticket_id"] for t in active if t["status"] == "offered" and t["offered_host"]}
        annotated: list[dict[str, Any]] = []
        for entry in entries:
            ok, reasons = self._match_host(entry, req, reserved_hosts=reserved, check_availability=True)
            annotated.append({
                **entry,
                "eligible_now": ok,
                "ineligible_reasons": reasons,
                "offered_ticket_id": offered_by_host.get(entry["host_id"]),
            })
        return {
            "configured": True,
            "hosts": annotated,
            "queue": active,
            "policy": {
                "default_queue_timeout_seconds": self.config["default_queue_timeout_seconds"],
                "max_queue_timeout_seconds": self.config["max_queue_timeout_seconds"],
                "default_offer_window_seconds": self.config["default_offer_window_seconds"],
                "max_offer_window_seconds": self.config["max_offer_window_seconds"],
                "max_queue_tickets": self.config["max_queue_tickets"],
            },
        }

    def queue(self) -> dict[str, Any]:
        entries, by_id = self._pool_snapshot()
        now = self.clock()
        with self.store.transaction(write=True) as db:
            self._reconcile_tx(db, entries, by_id, now)
            active = self._active_tickets_tx(db, now)
        return {"configured": True, "tickets": active, "count": len(active)}

    def cancel(self, ticket_id: str) -> dict[str, Any]:
        if not isinstance(ticket_id, str) or not TICKET_ID.fullmatch(ticket_id):
            raise ValueError("Invalid compute ticket ID")
        entries, by_id = self._pool_snapshot()
        now = self.clock()
        with self.store.transaction(write=True) as db:
            self._reconcile_tx(db, entries, by_id, now)
            row = db.execute("SELECT * FROM tickets WHERE ticket_id=?", (ticket_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown compute ticket: {ticket_id}")
            if row["status"] in {"queued", "offered"}:
                db.execute(
                    "UPDATE tickets SET status='cancelled', offered_host=NULL, offered_at=NULL, offer_expires_at=NULL, updated_at=? "
                    "WHERE ticket_id=?",
                    (now, ticket_id),
                )
                # Re-reconcile so a freed offer immediately passes to the next waiter.
                self._reconcile_tx(db, entries, by_id, now)
            updated = db.execute("SELECT * FROM tickets WHERE ticket_id=?", (ticket_id,)).fetchone()
        return self.store.format_row(updated, now=now)

    def _acquire_lease(
        self,
        entry: dict[str, Any],
        *,
        scope: str,
        ttl_minutes: int,
        owner: str | None,
        detached: bool,
        worktree: str | None,
        origin_host: str | None,
        origin_user: str | None,
        agent_id: str | None,
    ) -> dict[str, Any]:
        leases = self.service.agent_leases()
        hold = leases.hold(
            entry["host_id"],
            scope=scope,
            ttl=ttl_minutes * 60,
            owner=owner,
            detached=detached,
            worktree=worktree,
            origin_host=origin_host,
            origin_user=origin_user,
            agent_id=agent_id,
        )
        return {
            "status": "granted",
            "host_id": entry["host_id"],
            "hostname": entry["hostname"],
            "lease_id": hold["lease_id"],
            "device": hold["device"],
            "expires_at": hold["expires_at"],
            "ssh_target": hold.get("env", {}).get("SWITCHYARD_SSH_TARGET") or entry["ssh_target"],
            "ssh_port": hold.get("env", {}).get("SWITCHYARD_SSH_PORT") or (str(entry["ssh_port"]) if entry["ssh_port"] else None),
            "headroom": {
                "usable_ram_mib": entry["usable_ram_mib"],
                "ram_available_mib": entry["ram_available_mib"],
                "reserve_ram_mib": entry["reserve_ram_mib"],
                "logical_cpus": entry["logical_cpus"],
                "load_1m": entry["load_1m"],
                "usable_disk_mib": entry["usable_disk_mib"],
                "free_vram_mib": entry["free_vram_mib"],
            },
            "utilities": entry["utilities"],
            "capabilities": entry["capabilities"],
        }

    def claim(
        self,
        *,
        scope: str | None = None,
        min_ram_mib: int = 0,
        min_cpus: int = 0,
        min_disk_mib: int = 0,
        min_vram_mib: int = 0,
        arch: str | None = None,
        tools: list[str] | None = None,
        preferred_hosts: list[str] | None = None,
        exclude_hosts: list[str] | None = None,
        ttl_minutes: int = DEFAULT_LEASE_TTL_MINUTES,
        queue: bool = True,
        queue_timeout_seconds: int | None = None,
        offer_window_seconds: int | None = None,
        ticket_id: str | None = None,
        owner: str | None = None,
        detached: bool = False,
        worktree: str | None = None,
        origin_host: str | None = None,
        origin_user: str | None = None,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        entries, by_id = self._pool_snapshot()
        now = self.clock()

        # Mode A: Check or convert an existing async queue ticket.
        if ticket_id is not None:
            if not isinstance(ticket_id, str) or not TICKET_ID.fullmatch(ticket_id):
                raise ValueError("Invalid compute ticket ID")
            with self.store.transaction(write=True) as db:
                self._reconcile_tx(db, entries, by_id, now)
                row = db.execute("SELECT * FROM tickets WHERE ticket_id=?", (ticket_id,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown compute ticket: {ticket_id}")
                status = row["status"]
                req = json.loads(row["requirements"])
                if status in {"claimed", "expired", "cancelled"}:
                    return self.store.format_row(row, now=now)
                if status == "queued":
                    active = self._active_tickets_tx(db, now)
                    mine = next((t for t in active if t["ticket_id"] == ticket_id), None)
                    host_reasons = {
                        e["host_id"]: self._match_host(e, req, reserved_hosts=set(), check_availability=True)[1]
                        for e in entries
                    }
                    return {**(mine or self.store.format_row(row, now=now)), "host_reasons": host_reasons}
                # status == 'offered': attempt to convert offered host into a real cooperative lease.
                offered_host = row["offered_host"]
                entry = by_id.get(offered_host) if offered_host else None
                if entry is not None:
                    try:
                        granted = self._acquire_lease(
                            entry,
                            scope=row["scope"],
                            ttl_minutes=int(req.get("ttl_minutes") or DEFAULT_LEASE_TTL_MINUTES),
                            owner=row["owner"],
                            detached=detached or bool(row["origin_host"]),
                            worktree=row["worktree"] or worktree,
                            origin_host=row["origin_host"],
                            origin_user=row["origin_user"],
                            agent_id=row["agent_id"],
                        )
                    except LeaseBusy:
                        # Race with a direct lease: requeue cleanly and reconcile once.
                        db.execute(
                            "UPDATE tickets SET status='queued', offered_host=NULL, offered_at=NULL, offer_expires_at=NULL, updated_at=? "
                            "WHERE ticket_id=?",
                            (now, ticket_id),
                        )
                        entries2, by_id2 = self._pool_snapshot()
                        self._reconcile_tx(db, entries2, by_id2, now)
                        active = self._active_tickets_tx(db, now)
                        mine = next((t for t in active if t["ticket_id"] == ticket_id), None)
                        host_reasons = {
                            e["host_id"]: self._match_host(e, req, reserved_hosts=set(), check_availability=True)[1]
                            for e in entries2
                        }
                        return {**(mine or self.store.format_row(row, now=now)), "host_reasons": host_reasons}
                    db.execute(
                        "UPDATE tickets SET status='claimed', claimed_host=?, claimed_lease_id=?, "
                        "offered_host=NULL, offered_at=NULL, offer_expires_at=NULL, updated_at=? WHERE ticket_id=?",
                        (entry["host_id"], granted["lease_id"], now, ticket_id),
                    )
                    return {**granted, "ticket_id": ticket_id}

        # Mode B: Fresh claim request.
        clean_scope = _clean_scope(scope)
        q_timeout = self.config["default_queue_timeout_seconds"] if queue_timeout_seconds is None else queue_timeout_seconds
        if type(q_timeout) is not int or not 30 <= q_timeout <= self.config["max_queue_timeout_seconds"]:
            raise ValueError(f"queue_timeout_seconds must be between 30 and {self.config['max_queue_timeout_seconds']}")
        o_window = self.config["default_offer_window_seconds"] if offer_window_seconds is None else offer_window_seconds
        req = validate_requirements(
            min_ram_mib=min_ram_mib, min_cpus=min_cpus, min_disk_mib=min_disk_mib,
            min_vram_mib=min_vram_mib, arch=arch, tools=tools,
            preferred_hosts=preferred_hosts, exclude_hosts=exclude_hosts,
            ttl_minutes=ttl_minutes, offer_window_seconds=o_window,
            max_offer_window=self.config["max_offer_window_seconds"],
        )

        with self.store.transaction(write=True) as db:
            reserved = self._reconcile_tx(db, entries, by_id, now)
            candidates: list[dict[str, Any]] = []
            host_reasons: dict[str, list[str]] = {}
            for entry in entries:
                ok, reasons = self._match_host(entry, req, reserved_hosts=reserved, check_availability=True)
                if ok:
                    candidates.append(entry)
                else:
                    host_reasons[entry["host_id"]] = reasons
            candidates.sort(key=lambda e: self._rank_key(e, req))

            for entry in candidates:
                try:
                    return self._acquire_lease(
                        entry,
                        scope=clean_scope,
                        ttl_minutes=ttl_minutes,
                        owner=owner,
                        detached=detached,
                        worktree=worktree,
                        origin_host=origin_host,
                        origin_user=origin_user,
                        agent_id=agent_id,
                    )
                except LeaseBusy as busy:
                    host_reasons[entry["host_id"]] = [str(busy)]

            if not queue:
                return {"status": "unavailable", "host_reasons": host_reasons}

            active_count = db.execute("SELECT COUNT(*) FROM tickets WHERE status IN ('queued', 'offered')").fetchone()[0]
            if active_count >= self.config["max_queue_tickets"]:
                raise ValueError(f"compute queue is full ({self.config['max_queue_tickets']} active tickets)")

            new_id = secrets.token_hex(16)
            exp = now + q_timeout
            db.execute(
                """INSERT INTO tickets
                   (ticket_id, status, requirements, scope, owner, origin_host, origin_user, agent_id, worktree,
                    created_at, expires_at, updated_at)
                   VALUES (?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (new_id, json.dumps(req, sort_keys=True), clean_scope, owner, origin_host, origin_user,
                 agent_id, worktree, now, exp, now),
            )
            active = self._active_tickets_tx(db, now)
            mine = next(t for t in active if t["ticket_id"] == new_id)
            return {
                **mine,
                "queue_timeout_seconds": q_timeout,
                "offer_window_seconds": o_window,
                "host_reasons": host_reasons,
            }

    def _wait_for_host(
        self,
        *,
        scope: str,
        req: dict[str, Any],
        wait_seconds: float,
        owner: str | None,
        worktree: str | None,
        origin_host: str | None,
        origin_user: str | None,
        agent_id: str | None,
        input_fd: int | None = None,
    ) -> tuple[str, str]:
        """Enqueue a live ticket and block up to `wait_seconds` until offered a matching host.
        Returns `(host_id, ticket_id)` with the ticket still active (caller marks claimed or cancels)."""
        clean_scope = _clean_scope(scope)
        if isinstance(wait_seconds, bool) or not isinstance(wait_seconds, (int, float)) or not math.isfinite(wait_seconds) or not 0 <= wait_seconds <= MAX_WAIT_SECONDS:
            raise ValueError(f"--wait must be between 0 and {MAX_WAIT_SECONDS} seconds")
        now = self.clock()
        deadline = now + wait_seconds
        ticket_id = secrets.token_hex(16)
        received: list[int] = []
        previous: dict[int, Any] = {}
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous[signum] = signal.signal(signum, lambda sig, frame: received.append(sig))
        try:
            with self.store.transaction(write=True) as db:
                entries, by_id = self._pool_snapshot()
                self._reconcile_tx(db, entries, by_id, now)
                active_count = db.execute("SELECT COUNT(*) FROM tickets WHERE status IN ('queued', 'offered')").fetchone()[0]
                if active_count >= self.config["max_queue_tickets"]:
                    raise LeaseBusy(f"compute queue is full ({self.config['max_queue_tickets']} active tickets)")
                db.execute(
                    """INSERT INTO tickets
                       (ticket_id, status, requirements, scope, owner, origin_host, origin_user, agent_id, worktree,
                        created_at, expires_at, updated_at)
                       VALUES (?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (ticket_id, json.dumps(req, sort_keys=True), clean_scope, owner, origin_host, origin_user,
                     agent_id, worktree, now, max(deadline + 30.0, now + 60.0), now),
                )
            while True:
                now = self.clock()
                entries, by_id = self._pool_snapshot()
                with self.store.transaction(write=True) as db:
                    self._reconcile_tx(db, entries, by_id, now)
                    row = db.execute("SELECT * FROM tickets WHERE ticket_id=?", (ticket_id,)).fetchone()
                    if row is None or row["status"] in {"cancelled", "expired"}:
                        raise LeaseBusy("compute queue ticket was cancelled or expired")
                    if row["status"] == "offered" and row["offered_host"]:
                        return row["offered_host"], ticket_id
                if received:
                    self.cancel(ticket_id)
                    raise LeaseBusy("interrupted while waiting for a compute host")
                if input_fd is not None and _read_input(input_fd, 0)[0]:
                    self.cancel(ticket_id)
                    raise LeaseBusy("client disconnected while waiting for a compute host")
                if now >= deadline:
                    reasons = {
                        e["host_id"]: self._match_host(e, req, reserved_hosts=set(), check_availability=True)[1]
                        for e in entries
                    }
                    self.cancel(ticket_id)
                    summary = "; ".join(f"{h}: {', '.join(r) or 'unavailable'}" for h, r in reasons.items())
                    raise LeaseBusy(f"no eligible compute host available within {wait_seconds:g}s ({summary})")
                time.sleep(min(0.5, max(0.05, deadline - now)))
        except BaseException:
            try:
                self.cancel(ticket_id)
            except Exception:
                pass
            raise
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)

    def _mark_claimed(self, ticket_id: str, host_id: str, lease_id: str | None = None) -> None:
        now = self.clock()
        with self.store.transaction(write=True) as db:
            db.execute(
                "UPDATE tickets SET status='claimed', claimed_host=?, claimed_lease_id=?, "
                "offered_host=NULL, offered_at=NULL, offer_expires_at=NULL, updated_at=? WHERE ticket_id=?",
                (host_id, lease_id, now, ticket_id),
            )

    def attach(
        self,
        *,
        scope: str,
        min_ram_mib: int = 0,
        min_cpus: int = 0,
        min_disk_mib: int = 0,
        min_vram_mib: int = 0,
        arch: str | None = None,
        tools: list[str] | None = None,
        preferred_hosts: list[str] | None = None,
        exclude_hosts: list[str] | None = None,
        wait: float = 0,
        owner: str | None = None,
        worktree: str | None = None,
        origin_host: str | None = None,
        origin_user: str | None = None,
        agent_id: str | None = None,
        heartbeat: float | None = None,
        completion_proof: bool = False,
        strict: bool = False,
        input_fd: int = 0,
        output: Any = None,
    ) -> int:
        """Queue/wait for a matching compute host, then attach a command-bound cooperative lease."""
        req = validate_requirements(
            min_ram_mib=min_ram_mib, min_cpus=min_cpus, min_disk_mib=min_disk_mib,
            min_vram_mib=min_vram_mib, arch=arch, tools=tools,
            preferred_hosts=preferred_hosts, exclude_hosts=exclude_hosts,
            max_offer_window=self.config["max_offer_window_seconds"],
        )
        deadline = self.clock() + wait
        while True:
            remaining = max(0.0, deadline - self.clock())
            host_id, ticket_id = self._wait_for_host(
                scope=scope, req=req, wait_seconds=remaining,
                owner=owner, worktree=worktree,
                origin_host=origin_host, origin_user=origin_user, agent_id=agent_id,
                input_fd=input_fd,
            )
            self._mark_claimed(ticket_id, host_id)
            target_out = sys.stdout if output is None else output

            class _ComputeOutput:
                def write(self, text: str) -> int:
                    try:
                        payload = json.loads(text)
                        if isinstance(payload, dict) and payload.get("status") == "claimed" and isinstance(payload.get("env"), dict):
                            payload["host_id"] = host_id
                            payload["env"] = {**payload["env"], "SWITCHYARD_COMPUTE_HOST": host_id}
                            text = json.dumps(payload) + "\n"
                    except ValueError:
                        pass
                    return target_out.write(text)

                def flush(self) -> None:
                    target_out.flush()

            try:
                return self.service.agent_leases().attach(
                    host_id,
                    scope=scope,
                    owner=owner,
                    worktree=worktree,
                    wait=0,
                    agent_id=agent_id,
                    origin_host=origin_host,
                    origin_user=origin_user,
                    heartbeat=heartbeat,
                    input_fd=input_fd,
                    output=_ComputeOutput(),
                    completion_proof=completion_proof,
                    strict=strict,
                )
            except LeaseBusy:
                if self.clock() >= deadline:
                    raise

    def run_command(
        self,
        command: list[str],
        *,
        scope: str,
        min_ram_mib: int = 0,
        min_cpus: int = 0,
        min_disk_mib: int = 0,
        min_vram_mib: int = 0,
        arch: str | None = None,
        tools: list[str] | None = None,
        preferred_hosts: list[str] | None = None,
        exclude_hosts: list[str] | None = None,
        wait: float = 0,
        owner: str | None = None,
        worktree: str | None = None,
        strict: bool = False,
    ) -> int:
        """Local `switchyard compute run`: wait for an eligible compute host, then run `command` under its lease."""
        if not command:
            raise ValueError("Provide a command after --")
        req = validate_requirements(
            min_ram_mib=min_ram_mib, min_cpus=min_cpus, min_disk_mib=min_disk_mib,
            min_vram_mib=min_vram_mib, arch=arch, tools=tools,
            preferred_hosts=preferred_hosts, exclude_hosts=exclude_hosts,
            max_offer_window=self.config["max_offer_window_seconds"],
        )
        deadline = self.clock() + wait
        while True:
            remaining = max(0.0, deadline - self.clock())
            host_id, ticket_id = self._wait_for_host(
                scope=scope, req=req, wait_seconds=remaining,
                owner=owner, worktree=worktree,
                origin_host=None, origin_user=None, agent_id=None,
            )
            self._mark_claimed(ticket_id, host_id)
            try:
                old = os.environ.get("SWITCHYARD_COMPUTE_HOST")
                os.environ["SWITCHYARD_COMPUTE_HOST"] = host_id
                try:
                    return self.service.agent_leases().run(
                        host_id, command, scope=scope, owner=owner, worktree=worktree, wait=0, strict=strict,
                    )
                finally:
                    if old is None:
                        os.environ.pop("SWITCHYARD_COMPUTE_HOST", None)
                    else:
                        os.environ["SWITCHYARD_COMPUTE_HOST"] = old
            except LeaseBusy:
                if self.clock() >= deadline:
                    raise


def _add_req_flags(parser: Any, *, include_claim_opts: bool = False) -> None:
    parser.add_argument("--ram", default="0", help="Minimum usable RAM (e.g. 8G, 4096M)")
    parser.add_argument("--cpus", type=int, default=0, help="Minimum logical CPUs")
    parser.add_argument("--disk", default="0", help="Minimum usable persistent disk space (e.g. 10G)")
    parser.add_argument("--vram", default="0", help="Minimum free GPU VRAM (e.g. 8G)")
    parser.add_argument("--arch", help="Required architecture (e.g. x86_64)")
    parser.add_argument("--tool", action="append", default=[], dest="tools",
                        help="Required utility or capability (repeatable, e.g. --tool podman --tool cargo)")
    if include_claim_opts:
        parser.add_argument("--prefer", action="append", default=[], dest="preferred_hosts",
                            help="Preferred pool host ID (repeatable)")
        parser.add_argument("--exclude", action="append", default=[], dest="exclude_hosts",
                            help="Pool host ID to exclude (repeatable)")


def register_cli(commands: Any) -> None:
    comp = commands.add_parser("compute", help="Recommend, lease, or queue opt-in compute pool hosts for heavy builds")
    sub = comp.add_subparsers(dest="compute_command", required=True)

    hosts_p = sub.add_parser("hosts", help="List compute pool hosts, live headroom, utilities, and queue")
    _add_req_flags(hosts_p)

    claim_p = sub.add_parser("claim", help="Recommend and atomically lease a compute host, or enqueue/check an async ticket")
    claim_p.add_argument("--scope", help="What build/computation this lease is for (required for new claims)")
    _add_req_flags(claim_p, include_claim_opts=True)
    claim_p.add_argument("--ttl", default="60m", help="Cooperative lease duration once granted (default 60m, max 120m)")
    claim_p.add_argument("--no-queue", action="store_true", help="Return unavailable immediately instead of enqueueing")
    claim_p.add_argument("--queue-timeout", help="Max time to stay queued (e.g. 15m, 900s)")
    claim_p.add_argument("--offer-window", type=int, help="Seconds to claim an offered host before it passes on (30-300)")
    claim_p.add_argument("--ticket", dest="ticket_id", help="Check or claim an existing async queue ticket ID")
    claim_p.add_argument("--owner")
    claim_p.add_argument("--worktree")
    claim_p.add_argument("--detached", action="store_true")
    claim_p.add_argument("--origin-host")
    claim_p.add_argument("--origin-user")
    claim_p.add_argument("--agent-id")

    for action in ("run", "attach"):
        rp = sub.add_parser(action, help=("Wait for a matching compute host and run a command under its lease"
                                          if action == "run" else "Internal remote compute attach"))
        rp.add_argument("--scope", required=True)
        _add_req_flags(rp, include_claim_opts=True)
        rp.add_argument("--wait", type=float, default=300, help="Seconds to wait in queue for a matching host (default 300)")
        rp.add_argument("--owner")
        rp.add_argument("--worktree")
        rp.add_argument("--strict", action="store_true")
        if action == "attach":
            rp.add_argument("--heartbeat", type=float)
            rp.add_argument("--completion-proof", action="store_true")
            rp.add_argument("--origin-host")
            rp.add_argument("--origin-user")
            rp.add_argument("--agent-id")

    sub.add_parser("queue", help="List active queued and offered compute tickets")

    cancel_p = sub.add_parser("cancel", help="Cancel a queued or offered compute ticket")
    cancel_p.add_argument("ticket_id")


def run_cli(args: Any, service: Any, command_argv: list[str]) -> Any:
    manager = service.compute()
    if manager is None:
        raise ValueError("No compute pool is configured (create a sibling <catalog>.compute.json file)")
    action = args.compute_command
    if action == "hosts":
        return manager.hosts(
            min_ram_mib=parse_size_mib(args.ram, "ram"),
            min_cpus=args.cpus,
            min_disk_mib=parse_size_mib(args.disk, "disk"),
            min_vram_mib=parse_size_mib(args.vram, "vram"),
            arch=args.arch,
            tools=args.tools,
        )
    if action == "queue":
        return manager.queue()
    if action == "cancel":
        try:
            return manager.cancel(args.ticket_id)
        except KeyError as error:
            raise ValueError(str(error)) from None
    if action == "claim":
        ttl_secs = ttl_seconds(args.ttl)
        ttl_minutes = max(1, (ttl_secs + 59) // 60)
        q_timeout = ttl_seconds(args.queue_timeout) if args.queue_timeout else None
        try:
            return manager.claim(
                scope=args.scope,
                min_ram_mib=parse_size_mib(args.ram, "ram"),
                min_cpus=args.cpus,
                min_disk_mib=parse_size_mib(args.disk, "disk"),
                min_vram_mib=parse_size_mib(args.vram, "vram"),
                arch=args.arch,
                tools=args.tools,
                preferred_hosts=args.preferred_hosts,
                exclude_hosts=args.exclude_hosts,
                ttl_minutes=ttl_minutes,
                queue=not args.no_queue,
                queue_timeout_seconds=q_timeout,
                offer_window_seconds=args.offer_window,
                ticket_id=args.ticket_id,
                owner=args.owner,
                detached=args.detached or bool(args.origin_host),
                worktree=args.worktree,
                origin_host=args.origin_host,
                origin_user=args.origin_user,
                agent_id=args.agent_id,
            )
        except KeyError as error:
            raise ValueError(str(error)) from None
    if action == "run":
        code = manager.run_command(
            command_argv,
            scope=args.scope,
            min_ram_mib=parse_size_mib(args.ram, "ram"),
            min_cpus=args.cpus,
            min_disk_mib=parse_size_mib(args.disk, "disk"),
            min_vram_mib=parse_size_mib(args.vram, "vram"),
            arch=args.arch,
            tools=args.tools,
            preferred_hosts=args.preferred_hosts,
            exclude_hosts=args.exclude_hosts,
            wait=args.wait,
            owner=args.owner,
            worktree=args.worktree,
            strict=args.strict,
        )
        raise SystemExit(code)
    if action == "attach":
        code = manager.attach(
            scope=args.scope,
            min_ram_mib=parse_size_mib(args.ram, "ram"),
            min_cpus=args.cpus,
            min_disk_mib=parse_size_mib(args.disk, "disk"),
            min_vram_mib=parse_size_mib(args.vram, "vram"),
            arch=args.arch,
            tools=args.tools,
            preferred_hosts=args.preferred_hosts,
            exclude_hosts=args.exclude_hosts,
            wait=args.wait,
            owner=args.owner,
            worktree=args.worktree,
            origin_host=args.origin_host,
            origin_user=args.origin_user,
            agent_id=args.agent_id,
            heartbeat=args.heartbeat,
            completion_proof=args.completion_proof,
            strict=args.strict,
        )
        raise SystemExit(code)
    raise ValueError(f"Unknown compute command: {action}")
