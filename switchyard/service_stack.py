"""Supervise the desk listeners and monitor as one container service."""
import signal
import subprocess
import sys
from threading import Event
import time


# The desks need up to 30 seconds to cancel and record active Ansible runs.
SHUTDOWN_SECONDS = 40


def serve_stack(args):
    stop = Event()
    previous = {sig: signal.signal(sig, lambda *_: stop.set()) for sig in (signal.SIGINT, signal.SIGTERM)}
    command = [sys.executable, "-m", "switchyard.cli", "--catalog", args.catalog]
    for flag, value in (("--state-dir", args.state_dir), ("--collectors", args.collectors),
                        ("--operations", args.operations)):
        if value is not None:
            command.extend((flag, value))
    jobs = {"loopback desk": ["web", "--port", str(args.port)]}
    lan_host = getattr(args, "lan_host", None)
    tailscale_host = getattr(args, "tailscale_host", None)
    names = list(getattr(args, "name", None) or [])
    if lan_host or tailscale_host:
        # Ensure one shared server certificate covers every bound HTTPS listener before spawning children,
        # avoiding concurrent renewal races and keeping one consistent leaf fingerprint across LAN and Tailscale.
        from .core import state_root
        from .tls import TLSStore
        wanted = [item for item in (lan_host, tailscale_host, *names) if item]
        TLSStore(state_root(args.state_dir)).ensure_server(wanted)
    if lan_host:
        lan = ["web", "--lan", "--host", lan_host, "--port", str(args.lan_port)]
        if args.allowed_clients:
            lan.extend(("--allowed-clients", args.allowed_clients))
        for name in names:
            lan.extend(("--name", name))
        jobs["HTTPS desk"] = lan
    if tailscale_host:
        ts_port = getattr(args, "tailscale_port", 8712)
        ts = ["web", "--lan", "--host", tailscale_host, "--port", str(ts_port)]
        ts_allowed = getattr(args, "tailscale_allowed_clients", None)
        if ts_allowed:
            ts.extend(("--allowed-clients", ts_allowed))
        for name in names:
            ts.extend(("--name", name))
        jobs["Tailscale HTTPS desk"] = ts
    if args.collectors:
        jobs["monitor"] = ["monitor"]
    children = {}
    try:
        for name, options in jobs.items():
            if stop.is_set():
                break
            children[name] = subprocess.Popen([*command, *options], stdin=subprocess.DEVNULL)
        while not stop.wait(0.25):
            for name, process in children.items():
                if (code := process.poll()) is not None:
                    print(f"switchyard: {name} exited ({code}); stopping container service", file=sys.stderr)
                    return 1
        return 0
    finally:
        deadline = time.monotonic() + SHUTDOWN_SECONDS
        for process in children.values():
            if process.poll() is None:
                process.terminate()
        for process in children.values():
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
