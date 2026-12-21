import http.server
import json
import threading
import time
import unittest

from switchyard import collector, models, observations, probe

AT = "2026-12-21T20:15:00+00:00"
SAMPLE_STATUS = {
    "schema_version": 1,
    "hostname": "higole-01",
    "date": "2026-12-21",
    "clock": "15:15:00",
    "uptime_seconds": 3600,
    "uptime": "1h 0m",
    "os": {
        "profile": "headless",
        "running": "os-headless-host-003",
        "active": "os-headless-host-003",
        "known_good": "os-headless-host-003",
        "baseline_id": "headless-host-003",
        "baseline_format": 2,
        "notice": "Headless host os-headless-host-003 confirmed healthy.",
        "trial": None,
    },
    "network": {
        "lan_ip": "192.168.1.242/24",
        "lan_if": "wlan0",
        "tailscale_ip": "100.105.248.48/32",
        "wifi_ssid": "ThreatLevelMidnight_Fiber",
        "wifi_rssi_dbm": -41,
        "ntp": "STRATUM 2 (-0.001s)",
    },
    "system": {
        "cpu_percent": 3.5,
        "temp_c": 48,
        "memory": {"used_mib": 780, "total_mib": 7680, "percent": 10.1},
        "disk": {"used_gib": 1.9, "total_gib": 116.5, "percent": 1.6},
        "ups": {"ac_online": True, "battery_percent": 97, "status": "Not charging"},
    },
    "services": [
        {"name": "lilac-hostd", "state": "running", "pid": 206, "restarts": 0},
        {"name": "sshd", "state": "running", "pid": 263, "restarts": 0},
    ],
    "containers": [
        {"name": "caddy", "state": "running", "image": "caddy:2", "status": "Up 1 hour"},
    ],
    "logs": [],
}


class LilacHostObservationTests(unittest.TestCase):
    def test_observe_lilac_noop_on_non_lilac_host(self):
        data, cov = probe.observe_lilac(
            deadline=time.monotonic() + 5.0,
            http_port=None,
            ctl_path="/nonexistent/lilac-ctl",
            manifest_path="/nonexistent/services.lisp",
        )
        self.assertIsNone(data)
        self.assertIsNone(cov)

    def test_observe_lilac_reads_local_http_status_json(self):
        body = json.dumps(SAMPLE_STATUS).encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/status.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            data, cov = probe.observe_lilac(
                deadline=time.monotonic() + 5.0,
                http_port=port,
                ctl_path="/bin/sh",  # exists so probe activates
                manifest_path="/nonexistent/services.lisp",
            )
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(cov["scope"], "lilac")
        self.assertEqual(cov["status"], "complete")
        self.assertEqual(data["running_os"], "os-headless-host-003")
        self.assertEqual(data["ups"]["battery_percent"], 97)
        self.assertEqual(data["containers_count"], 1)
        self.assertEqual(data["status_url"], f"http://192.168.1.242:{port}/")
        self.assertEqual(len(data["services"]), 2)

    def test_collector_validates_and_merge_preserves_lilac_snapshot(self):
        lilac = probe._normalize_lilac_payload(SAMPLE_STATUS, http_port=8089)
        base = {
            "schema_version": 1,
            "host_id": "higole-01",
            "observed_at": AT,
            "collector": "linux-v1",
            "host": {"hostname": "higole-01", "os": "Linux", "distribution": "Arch Linux", "architecture": "x86_64"},
            "cpu": {"model": "Celeron N5100", "logical_count": 4, "utilization_percent": 2.0, "sample_seconds": 0.1, "load_1m": 0.1},
            "memory": {"total_bytes": 8000000000, "available_bytes": 7000000000, "swap_total_bytes": 0, "swap_free_bytes": 0},
            "gpus": [],
            "storage": {"devices": [], "filesystems": []},
            "workloads": [],
            "artifacts": [],
            "coverage": [
                {"scope": "cpu", "status": "complete", "message": "ok"},
                {"scope": "memory", "status": "complete", "message": "ok"},
                {"scope": "gpus", "status": "complete", "message": "ok"},
                {"scope": "storage", "status": "complete", "message": "ok"},
                {"scope": "systemd:system", "status": "complete", "message": "ok"},
                {"scope": "systemd:user:1001", "status": "complete", "message": "ok"},
                {"scope": "utilities", "status": "complete", "message": "ok"},
                {"scope": "lilac", "status": "complete", "message": "Read-only LILAC status endpoint"},
            ],
            "warnings": [],
            "utilities": ["podman", "python3"],
            "lilac": lilac,
        }
        config = {
            "host_id": "higole-01",
            "expected_hostname": "higole-01",
            "system_units": [],
            "user_units": [],
            "container_engines": [],
        }
        validated = collector._validate_snapshot(json.dumps(base), config, mode="full")
        self.assertEqual(validated["lilac"]["running_os"], "os-headless-host-003")

        # Fast observation without lilac must preserve cached lilac telemetry
        fast = dict(validated)
        fast["observed_at"] = "2026-12-21T20:15:10+00:00"
        fast["lilac"] = None
        fast["coverage"] = [
            {"scope": "cpu", "status": "complete", "message": "ok"},
            {"scope": "memory", "status": "complete", "message": "ok"},
        ]
        merged = observations.merge_snapshot(validated, fast)
        self.assertIsNotNone(merged["lilac"])
        self.assertEqual(merged["lilac"]["running_os"], "os-headless-host-003")
        self.assertEqual(merged["resource_observed_at"]["lilac"], AT)
        models.Snapshot.model_validate(merged)


if __name__ == "__main__":
    unittest.main()
