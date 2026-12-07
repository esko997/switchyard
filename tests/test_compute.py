"""Compute pool recommendation, atomic host leasing, bounded FIFO queue, utility probing, MCP and CLI tests."""

import http.client
import importlib.machinery
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import anyio
from mcp import ClientSession, StdioServerParameters, stdio_client

from switchyard import compute, probe
from switchyard.agent_leases import AgentLeases
from switchyard.compute import ComputeManager, load_config, parse_size_mib
from switchyard.mcp_server import REMOTE_TOOLS
from switchyard.observations import merge_snapshot
from switchyard.web import create_server

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CATALOG = ROOT / "catalogs" / "example.json"
GIB = 1024 * 1024 * 1024


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeComputeService:
    """In-memory fleet telemetry backed by a real SQLite WAL AgentLeases store."""

    def __init__(self, state_dir: Path, clock: FakeClock, hosts_spec: dict[str, dict]):
        self.state_dir = state_dir
        self._clock = clock
        self._hosts_spec = hosts_spec
        self._leases = AgentLeases(
            hosts=tuple(hosts_spec.keys()),
            state_dir=state_dir,
            ledger_dir=state_dir / "meta",
            clock=clock,
        )

    def agent_leases(self) -> AgentLeases:
        return self._leases

    def device_locks(self) -> dict:
        return self._leases.list()

    def hosts(self) -> dict:
        return {
            "hosts": [
                {
                    "id": hid,
                    "hostname": spec.get("hostname", hid),
                    "architecture": spec.get("architecture", "x86_64"),
                    "collector": {
                        "transport": "ssh",
                        "target": f"op@192.0.2.{idx + 10}",
                        "port": 22,
                    },
                }
                for idx, (hid, spec) in enumerate(self._hosts_spec.items())
            ]
        }

    def fleet(self) -> dict:
        hosts_out = []
        for hid, spec in self._hosts_spec.items():
            snap = {
                "observed_at": "2026-12-06T00:00:00+00:00",
                "host": {"hostname": spec.get("hostname", hid), "architecture": spec.get("architecture", "x86_64")},
                "cpu": {
                    "logical_count": spec.get("cpus", 8),
                    "load_1m": spec.get("load_1m", 0.5),
                    "utilization_percent": spec.get("cpu_pct", 5.0),
                },
                "memory": {
                    "total_bytes": int(spec.get("ram_total_gib", 16) * GIB),
                    "available_bytes": int(spec.get("ram_avail_gib", 12) * GIB),
                },
                "gpus": spec.get("gpus", []),
                "storage": {
                    "filesystems": [
                        {
                            "kind": "persistent",
                            "read_only": False,
                            "mounts": ["/"],
                            "available_bytes": int(spec.get("disk_avail_gib", 100) * GIB),
                        }
                    ]
                },
                "utilities": list(spec.get("utilities", [])),
            }
            hosts_out.append({
                "id": hid,
                "hostname": spec.get("hostname", hid),
                "architecture": spec.get("architecture", "x86_64"),
                "declared_capabilities": list(spec.get("declared_capabilities", ["linux", "ssh"])),
                "observation": {"freshness": spec.get("freshness", "fresh"), "snapshot": snap},
            })
        return {"hosts": hosts_out}


class UtilityProbeAndMergeTests(unittest.TestCase):
    def test_probe_utilities_and_snapshot_merge_preserves_utilities(self):
        detected = probe.utilities()
        self.assertIsInstance(detected, list)
        self.assertIn("python3", detected)

        base = {
            "schema_version": 1,
            "host_id": "worker-a",
            "observed_at": "2026-12-06T00:00:00+00:00",
            "collector": "linux-v1",
            "host": {"hostname": "worker-a", "os": "Linux", "distribution": "Test", "architecture": "x86_64"},
            "cpu": {"model": "x", "logical_count": 8, "utilization_percent": 10.0, "sample_seconds": 0.1, "load_1m": 0.2},
            "memory": {"total_bytes": 16 * GIB, "available_bytes": 12 * GIB, "swap_total_bytes": 0, "swap_free_bytes": 0},
            "gpus": [],
            "storage": {"devices": [], "filesystems": []},
            "workloads": [],
            "coverage": [
                {"scope": "cpu", "status": "complete", "message": "ok"},
                {"scope": "memory", "status": "complete", "message": "ok"},
                {"scope": "utilities", "status": "complete", "message": "ok"},
            ],
            "warnings": [],
            "utilities": ["cargo", "podman", "python3"],
        }
        fast_update = {
            **base,
            "observed_at": "2026-12-06T00:00:10+00:00",
            "memory": {"total_bytes": 16 * GIB, "available_bytes": 11 * GIB, "swap_total_bytes": 0, "swap_free_bytes": 0},
            "coverage": [
                {"scope": "cpu", "status": "complete", "message": "ok"},
                {"scope": "memory", "status": "complete", "message": "ok"},
            ],
            "utilities": [],
        }
        merged = merge_snapshot(base, fast_update)
        self.assertEqual(merged["utilities"], ["cargo", "podman", "python3"])
        self.assertEqual(merged["memory"]["available_bytes"], 11 * GIB)


class ComputeRecommendationAndQueueTests(unittest.TestCase):
    def _make_manager(self, directory: str, hosts_spec: dict[str, dict], *, pool_hosts: list[dict] | None = None):
        clock = FakeClock()
        service = FakeComputeService(Path(directory), clock, hosts_spec)
        config = {
            "schema_version": 1,
            "default_queue_timeout_seconds": 900,
            "max_queue_timeout_seconds": 3600,
            "default_offer_window_seconds": 120,
            "max_offer_window_seconds": 300,
            "max_queue_tickets": 16,
            "hosts": pool_hosts or [
                {"host_id": "box-a", "priority": 10, "reserve_ram_mib": 2048, "reserve_disk_mib": 2048, "capabilities": ["podman"], "notes": "first"},
                {"host_id": "box-b", "priority": 20, "reserve_ram_mib": 2048, "reserve_disk_mib": 2048, "capabilities": ["podman"], "notes": "second"},
                {"host_id": "box-gpu", "priority": 30, "reserve_ram_mib": 4096, "reserve_disk_mib": 2048, "capabilities": ["podman"], "notes": "gpu"},
            ],
        }
        return clock, service, ComputeManager(service, config, clock=clock)

    def test_parse_size_and_config_validation(self):
        self.assertEqual(parse_size_mib("8G"), 8192)
        self.assertEqual(parse_size_mib("4096M"), 4096)
        self.assertEqual(parse_size_mib(2.5), 2560)
        with self.assertRaises(ValueError):
            parse_size_mib("invalid")
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "bad.compute.json"
            cfg.write_text(json.dumps({"schema_version": 1, "hosts": [{"host_id": "a"}, {"host_id": "a"}]}))
            with self.assertRaises(ValueError):
                load_config(cfg)
            loaded = load_config(ROOT / "catalogs" / "example.compute.json")
            self.assertEqual([h["host_id"] for h in loaded["hosts"]], ["source", "destination"])

    def test_recommend_respects_priority_headroom_tools_vram_and_leases(self):
        with tempfile.TemporaryDirectory() as directory:
            _, service, mgr = self._make_manager(directory, {
                "box-a": {"ram_avail_gib": 8, "cpus": 8, "utilities": ["podman", "git"]},
                "box-b": {"ram_avail_gib": 14, "cpus": 16, "utilities": ["podman", "cargo", "rustc"]},
                "box-gpu": {
                    "ram_avail_gib": 20, "cpus": 24, "utilities": ["podman", "rocm-smi"],
                    "gpus": [{"name": "GPU", "driver": "amdgpu", "busy_percent": 5, "vram_total_bytes": 24 * GIB, "vram_used_bytes": 4 * GIB}],
                },
            })
            # 5 GiB usable fits box-a (8-2=6 GiB usable) and wins on priority 10.
            g1 = mgr.claim(scope="small build", min_ram_mib=5 * 1024, detached=True, owner="agent-1")
            self.assertEqual(g1["status"], "granted")
            self.assertEqual(g1["host_id"], "box-a")
            self.assertIn("lease_id", g1)

            # Request requiring cargo picks box-b (and skips busy box-a).
            g2 = mgr.claim(scope="rust build", min_ram_mib=8 * 1024, tools=["cargo"], detached=True, owner="agent-2")
            self.assertEqual(g2["status"], "granted")
            self.assertEqual(g2["host_id"], "box-b")

            # Request requiring 12 GiB VRAM picks box-gpu.
            g3 = mgr.claim(scope="gpu test", min_vram_mib=12 * 1024, detached=True, owner="agent-3")
            self.assertEqual(g3["status"], "granted")
            self.assertEqual(g3["host_id"], "box-gpu")

            # Release box-a; excluding box-a returns unavailable when queue=False.
            service.agent_leases().release(g1["lease_id"])
            unavail = mgr.claim(scope="excluded", min_ram_mib=4 * 1024, exclude_hosts=["box-a"], queue=False, detached=True)
            self.assertEqual(unavail["status"], "unavailable")
            self.assertIn("box-a", unavail["host_reasons"])

    def test_fifo_queue_short_offer_expiry_and_wedged_host_reroute(self):
        with tempfile.TemporaryDirectory() as directory:
            clock, service, mgr = self._make_manager(directory, {
                "box-a": {"ram_avail_gib": 12, "cpus": 8, "utilities": ["podman"]},
                "box-b": {"ram_avail_gib": 12, "cpus": 8, "utilities": ["podman"]},
            }, pool_hosts=[
                {"host_id": "box-a", "priority": 10, "reserve_ram_mib": 2048, "reserve_disk_mib": 2048, "capabilities": [], "notes": None},
                {"host_id": "box-b", "priority": 20, "reserve_ram_mib": 2048, "reserve_disk_mib": 2048, "capabilities": [], "notes": None},
            ])
            # Occupy both pool hosts with full 60-min leases.
            l_a = mgr.claim(scope="build A", min_ram_mib=6 * 1024, ttl_minutes=60, detached=True, owner="owner-a")
            l_b = mgr.claim(scope="build B", min_ram_mib=6 * 1024, ttl_minutes=60, detached=True, owner="owner-b")
            self.assertEqual((l_a["host_id"], l_b["host_id"]), ("box-a", "box-b"))

            # Two agents enqueue (ticket 1 first, ticket 2 second).
            t1 = mgr.claim(scope="waiter 1", min_ram_mib=6 * 1024, queue=True, queue_timeout_seconds=600,
                           offer_window_seconds=120, detached=True, owner="waiter-1")
            clock.advance(1)
            t2 = mgr.claim(scope="waiter 2", min_ram_mib=6 * 1024, queue=True, queue_timeout_seconds=600,
                           offer_window_seconds=120, detached=True, owner="waiter-2")
            self.assertEqual((t1["status"], t1["position"]), ("queued", 1))
            self.assertEqual((t2["status"], t2["position"]), ("queued", 2))

            # Release box-a: ticket 1 gets offered box-a (FIFO fairness blocks a newcomer from jumping ahead).
            service.agent_leases().release(l_a["lease_id"])
            jumper = mgr.claim(scope="jumper", min_ram_mib=6 * 1024, queue=False, detached=True, owner="jumper")
            self.assertEqual(jumper["status"], "unavailable")
            self.assertIn("offered to an earlier queued ticket", jumper["host_reasons"]["box-a"][0])

            # Dead-agent protection: ticket 1 ignores its 120s offer -> expires and box-a passes to ticket 2!
            clock.advance(121)
            q_state = mgr.queue()
            self.assertEqual(len(q_state["tickets"]), 1)
            self.assertEqual(q_state["tickets"][0]["ticket_id"], t2["ticket_id"])
            self.assertEqual(q_state["tickets"][0]["status"], "offered")
            self.assertEqual(q_state["tickets"][0]["offered_host"], "box-a")

            # Wedged-host protection: box-a goes stale while offered, and box-b frees up -> ticket 2 reroutes to box-b!
            service._hosts_spec["box-a"]["freshness"] = "stale"
            service.agent_leases().release(l_b["lease_id"])
            granted = mgr.claim(ticket_id=t2["ticket_id"], detached=True)
            self.assertEqual(granted["status"], "granted")
            self.assertEqual(granted["host_id"], "box-b")
            self.assertEqual(granted["ticket_id"], t2["ticket_id"])

            # Queue wait timeout: a queued ticket expires cleanly after queue_timeout_seconds.
            t3 = mgr.claim(scope="waiter 3", min_ram_mib=6 * 1024, queue=True, queue_timeout_seconds=60, detached=True)
            self.assertEqual(t3["status"], "queued")
            clock.advance(61)
            self.assertEqual(mgr.claim(ticket_id=t3["ticket_id"])["status"], "expired")

    def test_compute_attach_waits_claims_injects_host_env_and_releases(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            clock, service, mgr = self._make_manager(directory, {
                "box-a": {"ram_avail_gib": 12, "cpus": 8, "utilities": ["podman"]},
            }, pool_hosts=[
                {"host_id": "box-a", "priority": 10, "reserve_ram_mib": 2048, "reserve_disk_mib": 2048, "capabilities": [], "notes": None},
            ])
            # Hold box-a initially, then release it from a background thread after 0.25s while attach waits.
            held = mgr.claim(scope="blocker", min_ram_mib=4 * 1024, detached=True, owner="blocker")
            self.assertEqual(held["status"], "granted")

            def releaser():
                time.sleep(0.25)
                service.agent_leases().release(held["lease_id"])

            r_fd, w_fd = os.pipe()
            out = io.StringIO()
            t = threading.Thread(target=releaser, daemon=True)
            t.start()

            def finish_client():
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if '"status": "claimed"' in out.getvalue():
                        os.write(w_fd, b"done\n")
                        os.close(w_fd)
                        return
                    time.sleep(0.05)
                os.close(w_fd)

            fin = threading.Thread(target=finish_client, daemon=True)
            fin.start()
            try:
                code = mgr.attach(
                    scope="remote build",
                    min_ram_mib=6 * 1024,
                    wait=3.0,
                    origin_host="box-a",
                    origin_user="alice",
                    completion_proof=True,
                    input_fd=r_fd,
                    output=out,
                )
            finally:
                os.close(r_fd)
                t.join(timeout=3)
                fin.join(timeout=3)
            self.assertEqual(code, 0)
            lines = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
            self.assertEqual(lines[0]["status"], "claimed")
            self.assertEqual(lines[0]["host_id"], "box-a")
            self.assertEqual(lines[0]["env"]["SWITCHYARD_COMPUTE_HOST"], "box-a")
            self.assertEqual(lines[-1]["status"], "released")
            # Lease is cleanly freed afterwards.
            self.assertEqual(service.agent_leases().status("box-a")["state"], "free")


class ComputeHTTPMCPAndCLITests(unittest.IsolatedAsyncioTestCase):
    async def test_remote_mcp_http_and_remote_cli_compute_flow(self):
        self.assertTrue({"compute_hosts", "compute_claim", "compute_queue", "compute_cancel"} <= REMOTE_TOOLS)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Copy example catalog + example.compute.json into temp dir so Service finds sibling .compute.json.
            cat_path = root / "example.json"
            cat_path.write_text(EXAMPLE_CATALOG.read_text())
            (root / "example.compute.json").write_text((ROOT / "catalogs" / "example.compute.json").read_text())

            # Test HTTP endpoints on real loopback server.
            server = create_server(cat_path, port=0, state_dir=root / "state")
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                conn.request("GET", "/api/compute")
                resp = conn.getresponse()
                data = json.loads(resp.read())
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertTrue(data["configured"])
                self.assertEqual([h["host_id"] for h in data["hosts"]], ["source", "destination"])

                # Both hosts have freshness="never", so claiming with queue=True enqueues a ticket; then cancel via HTTP.
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                conn.request("POST", "/api/compute/claim",
                             json.dumps({"scope": "http queue test", "min_ram_gib": 4, "queue": True}).encode(),
                             {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
                resp = conn.getresponse()
                queued = json.loads(resp.read())
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertEqual(queued["status"], "queued")

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                conn.request("POST", f"/api/compute/queue/{queued['ticket_id']}/cancel", b"{}",
                             {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
                resp = conn.getresponse()
                cancelled = json.loads(resp.read())
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertEqual(cancelled["status"], "cancelled")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

            # Test official MCP SDK in remote mode.
            parameters = StdioServerParameters(
                command=sys.executable,
                args=[
                    "-m", "switchyard.mcp_server",
                    "--catalog", str(cat_path),
                    "--state-dir", str(root / "state"),
                    "--remote",
                    "--origin-host", "source",
                    "--origin-user", "alice",
                ],
                cwd=ROOT,
            )
            with anyio.fail_after(20):
                async with stdio_client(parameters) as (reader, writer):
                    async with ClientSession(reader, writer) as session:
                        await session.initialize()
                        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                        self.assertEqual(set(tools), set(REMOTE_TOOLS))

                        ch = await session.call_tool("compute_hosts", {})
                        self.assertFalse(ch.isError)
                        self.assertTrue(ch.structuredContent["configured"])

                        cc = await session.call_tool("compute_claim", {
                            "scope": "remote mcp queue test",
                            "min_ram_gib": 4,
                            "queue": True,
                            "queue_timeout_minutes": 10,
                        })
                        self.assertFalse(cc.isError)
                        ticket = cc.structuredContent
                        self.assertEqual(ticket["status"], "queued")
                        self.assertEqual(ticket["origin_host"], "source")

                        cq = await session.call_tool("compute_queue", {})
                        self.assertFalse(cq.isError)
                        self.assertEqual(cq.structuredContent["count"], 1)

                        cx = await session.call_tool("compute_cancel", {"ticket_id": ticket["ticket_id"]})
                        self.assertFalse(cx.isError)
                        self.assertEqual(cx.structuredContent["status"], "cancelled")

            # Verify switchyard-remote compute CLI dispatch (hosts, claim, cancel).
            loader = importlib.machinery.SourceFileLoader("switchyard_remote_compute", str(ROOT / "tools/switchyard-remote"))
            remote = loader.load_module()
            config_file = root / "remote.json"
            config_file.write_text(json.dumps({
                "control": "op@192.0.2.5",
                "switchyard": "/home/op/.local/bin/switchyard",
                "mcp": "/home/op/.local/bin/switchyard-mcp-remote",
                "host_id": "workstation",
            }))
            captured = []

            def fake_run(argv, **kwargs):
                captured.append(argv)
                return subprocess.CompletedProcess(argv, 0)

            with patch.dict(os.environ, {"SWITCHYARD_REMOTE_CONFIG": str(config_file)}), \
                 patch.object(remote.subprocess, "run", side_effect=fake_run):
                self.assertEqual(remote.main(["compute", "hosts", "--ram", "8G", "--tool", "podman"]), 0)
                self.assertEqual(remote.main(["compute", "claim", "--scope", "build", "--ram", "8G", "--tool", "podman"]), 0)
            self.assertIn("compute hosts --ram 8G", captured[0][-1])
            self.assertIn("--tool podman", captured[0][-1])
            self.assertIn("--origin-host workstation", captured[1][-1])


if __name__ == "__main__":
    unittest.main()
