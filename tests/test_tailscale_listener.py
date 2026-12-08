"""Tests for the opt-in Tailscale CGNAT (100.64.0.0/10) authenticated HTTPS listener."""

import ipaddress
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

from switchyard import service_stack, web
from switchyard.tls import TLSStore


class TailscaleListenerTests(unittest.TestCase):
    def test_private_lan_accepts_tailscale_cgnat_only_when_https_enabled(self):
        addr = ipaddress.ip_address("100.64.10.5")
        # Plain HTTP read-only view must still refuse CGNAT.
        with self.assertRaises(ValueError):
            web._private_lan(addr, None, allow_tailscale=False)
        # Authenticated HTTPS accepts CGNAT with default 100.64.0.0/10 or a narrower CGNAT subnet.
        net = web._private_lan(addr, None, allow_tailscale=True)
        self.assertEqual(net, ipaddress.IPv4Network("100.64.0.0/10"))
        narrower = web._private_lan(addr, "100.64.10.0/24", allow_tailscale=True)
        self.assertEqual(narrower, ipaddress.IPv4Network("100.64.10.0/24"))
        # Broader or non-CGNAT client ranges are rejected.
        for bad in ("100.0.0.0/8", "0.0.0.0/0", "192.168.1.0/24"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    web._private_lan(addr, bad, allow_tailscale=True)
        # Public IPs remain rejected even with allow_tailscale=True.
        with self.assertRaises(ValueError):
            web._private_lan(ipaddress.ip_address("8.8.8.8"), None, allow_tailscale=True)

    def test_create_server_refuses_tailscale_on_plain_http_view(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                web.create_server(
                    "catalogs/example.json",
                    host="100.64.10.5",
                    port=0,
                    state_dir=directory,
                    lan_read_only=True,
                )

    def test_service_stack_ensures_shared_cert_and_spawns_both_https_listeners(self):
        with tempfile.TemporaryDirectory() as directory:
            TLSStore(directory).init()
            args = types.SimpleNamespace(
                catalog="catalogs/example.json",
                state_dir=directory,
                collectors=None,
                operations=None,
                port=8710,
                lan_host="192.168.50.10",
                lan_port=8712,
                allowed_clients="192.168.50.0/24",
                tailscale_host="100.64.10.5",
                tailscale_port=8712,
                tailscale_allowed_clients="100.64.0.0/10",
                name=["desk.example.lan", "node.example.ts.net"],
            )
            real_popen = service_stack.subprocess.Popen
            spawned = []

            def fake_popen(cmd, **kwargs):
                if isinstance(cmd, list) and "switchyard.cli" in cmd:
                    spawned.append(cmd)
                    proc = MagicMock()
                    proc.poll.return_value = 0 if len(spawned) == 3 else None
                    return proc
                return real_popen(cmd, **kwargs)

            with patch.object(service_stack.subprocess, "Popen", side_effect=fake_popen):
                service_stack.serve_stack(args)

            # Shared server certificate was ensured once upfront covering both IPs and both DNS names.
            names = set(TLSStore(directory).names())
            self.assertEqual(names, {"192.168.50.10", "100.64.10.5", "desk.example.lan", "node.example.ts.net"})
            self.assertEqual(len(spawned), 3)
            self.assertTrue(any("--host" in cmd and "192.168.50.10" in cmd for cmd in spawned))
            self.assertTrue(any("--host" in cmd and "100.64.10.5" in cmd and "100.64.0.0/10" in cmd for cmd in spawned))


if __name__ == "__main__":
    unittest.main()
