"""Scoped, leased ADB smart-socket proxy for Switchyard.

Exposes a single Switchyard-leased Android device on a loopback TCP port
(`127.0.0.1:<port>`) speaking the standard ADB smart-socket protocol so
`scrcpy`, `adb`, and IDE/Gradle tools work over LAN without exposing any
other device on the bridge host's USB hub or allowing `adb kill-server`.

Remote bridges are reached via a private `0700` Unix-domain SSH forward
to the bridge host's `127.0.0.1:5037`; `adb forward tcp:<port>;<remote>`
requests are terminated locally on the proxy host and tunnelled over the
scoped device transport so `scrcpy` streams at full 60 fps from any host.
"""
from __future__ import annotations

import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF on ADB socket")
        buf.extend(chunk)
    return bytes(buf)


def read_adb_packet(sock: socket.socket) -> str:
    """Read one length-prefixed ADB smart-socket command (`4-hex-len + payload`)."""
    hdr = _recv_exact(sock, 4)
    length = int(hdr.decode("ascii"), 16)
    if length < 0 or length > 1024 * 1024:
        raise ValueError(f"invalid ADB packet length: {length}")
    if length == 0:
        return ""
    return _recv_exact(sock, length).decode("utf-8", errors="replace")


def write_adb_packet(sock: socket.socket, text: str) -> None:
    payload = text.encode("utf-8")
    sock.sendall(f"{len(payload):04x}".encode("ascii") + payload)


def write_adb_okay(sock: socket.socket, body: str | None = None) -> None:
    if body is None:
        sock.sendall(b"OKAY")
    else:
        payload = body.encode("utf-8")
        sock.sendall(b"OKAY" + f"{len(payload):04x}".encode("ascii") + payload)


def write_adb_fail(sock: socket.socket, message: str) -> None:
    payload = message.encode("utf-8")[:512]
    sock.sendall(b"FAIL" + f"{len(payload):04x}".encode("ascii") + payload)


def read_adb_status(sock: socket.socket) -> tuple[bool, str]:
    """Read `OKAY` or `FAIL<4-hex><msg>` from an upstream ADB server."""
    status = _recv_exact(sock, 4)
    if status == b"OKAY":
        return True, ""
    if status == b"FAIL":
        msg = read_adb_packet(sock)
        return False, msg
    raise ValueError(f"unexpected ADB status: {status!r}")


def _pipe_bidirectional(a: socket.socket, b: socket.socket) -> None:
    """Relay raw bytes between two sockets until either side closes."""
    try:
        a.setblocking(True)
        b.setblocking(True)
        sockets = [a, b]
        while True:
            readable, _, errored = select.select(sockets, [], sockets, 30.0)
            if errored:
                break
            if not readable:
                continue
            for src in readable:
                dst = b if src is a else a
                data = src.recv(65536)
                if not data:
                    return
                dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


class _LocalForwardListener:
    """Local `127.0.0.1:<port>` listener tunnelling each connection to a scoped device service."""

    def __init__(self, local_port: int, remote_spec: str, open_device_service: Callable[[str], socket.socket]):
        self.remote_spec = remote_spec
        self._open_device_service = open_device_service
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", local_port))
        self.port: int = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        try:
            upstream = self._open_device_service(self.remote_spec)
        except Exception:
            try:
                client.close()
            except OSError:
                pass
            return
        _pipe_bidirectional(client, upstream)

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


class ScopedAdbProxy:
    """Loopback ADB smart-socket proxy restricted to one verified Android device."""

    def __init__(
        self,
        *,
        verified_serial: str,
        upstream_target: str,
        upstream_transport_id: str | None = None,
        connect_upstream: Callable[[], socket.socket],
        bind_port: int = 0,
        remote_bridge: bool = True,
        device_meta: dict[str, Any] | None = None,
    ):
        self.verified_serial = verified_serial
        self.upstream_target = upstream_target
        self.upstream_transport_id = str(upstream_transport_id) if upstream_transport_id else None
        self._connect_upstream = connect_upstream
        self.remote_bridge = remote_bridge
        self._meta = device_meta or {}

        self._stop = threading.Event()
        self._forwards_lock = threading.Lock()
        self._forwards: dict[int, _LocalForwardListener] = {}

        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", bind_port))
        self.port: int = self._server.getsockname()[1]
        self._server.listen(32)
        self._server.settimeout(0.5)
        self._accept_thread: threading.Thread | None = None

    @property
    def allowed_serials(self) -> set[str]:
        return {self.verified_serial, self.upstream_target}

    def _upstream_transport_cmd(self, tport: bool = False) -> str:
        if self.upstream_transport_id:
            return f"host:tport:id:{self.upstream_transport_id}" if tport else f"host:transport-id:{self.upstream_transport_id}"
        return f"host:tport:serial:{self.upstream_target}" if tport else f"host:transport:{self.upstream_target}"

    def _upstream_prefix(self) -> str:
        if self.upstream_transport_id:
            return f"host-transport-id:{self.upstream_transport_id}:"
        return f"host-serial:{self.upstream_target}:"

    def _device_line(self, *, long_format: bool = False) -> str:
        if not long_format:
            return f"{self.verified_serial}\tdevice\n"
        parts = [f"{self.verified_serial:<22} device"]
        for key in ("product", "model", "device"):
            val = self._meta.get(key)
            if val:
                parts.append(f"{key}:{val}")
        if self.upstream_transport_id:
            parts.append(f"transport_id:{self.upstream_transport_id}")
        return " ".join(parts) + "\n"

    def _open_device_service(self, service: str) -> socket.socket:
        upstream = self._connect_upstream()
        try:
            write_adb_packet(upstream, self._upstream_transport_cmd(tport=False))
            ok, err = read_adb_status(upstream)
            if not ok:
                raise RuntimeError(f"upstream transport failed: {err}")
            write_adb_packet(upstream, service)
            ok, err = read_adb_status(upstream)
            if not ok:
                raise RuntimeError(f"upstream service {service!r} failed: {err}")
            return upstream
        except Exception:
            try:
                upstream.close()
            except OSError:
                pass
            raise

    def start(self) -> None:
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._server.close()
        except OSError:
            pass
        with self._forwards_lock:
            for fwd in self._forwards.values():
                fwd.close()
            self._forwards.clear()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _matches_target(self, kind: str, ident: str) -> bool:
        if kind == "serial":
            return ident in self.allowed_serials
        if kind == "tid":
            return self.upstream_transport_id is not None and ident == self.upstream_transport_id
        return True

    def _handle_client(self, client: socket.socket) -> None:
        close_client = True
        try:
            client.settimeout(15.0)
            cmd = read_adb_packet(client)
            client.settimeout(None)
            close_client = self._dispatch_command(client, cmd)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            if close_client:
                try:
                    client.close()
                except OSError:
                    pass

    def _dispatch_command(self, client: socket.socket, cmd: str) -> bool:
        """Process one ADB smart-socket request. Returns True if caller should close `client`."""
        # 1. Server-level safe queries
        if cmd in {"host:version", "host:features"}:
            self._passthrough_query(client, cmd)
            return True
        if cmd == "host:devices":
            write_adb_okay(client, self._device_line(long_format=False))
            return True
        if cmd == "host:devices-l":
            write_adb_okay(client, self._device_line(long_format=True))
            return True
        if cmd == "host:track-devices":
            write_adb_okay(client)
            line = self._device_line(long_format=False)
            write_adb_packet(client, line)
            while not self._stop.is_set():
                r, _, e = select.select([client], [], [client], 1.0)
                if e or r:
                    break
            return True

        # 2. Transport switching (`host:transport*` and ADB v34+ `host:tport:*`)
        tport_match = self._parse_transport_switch(cmd)
        if tport_match is not None:
            allowed, is_tport = tport_match
            if not allowed:
                write_adb_fail(client, f"device not authorized on scoped Switchyard proxy (only {self.verified_serial})")
                return True
            return self._switch_and_pipe(client, is_tport=is_tport)

        # 3. Device-targeted host queries & port forwarding
        scoped = self._parse_scoped_host_cmd(cmd)
        if scoped is not None:
            allowed, subcmd = scoped
            if not allowed:
                write_adb_fail(client, f"device not authorized on scoped Switchyard proxy (only {self.verified_serial})")
                return True
            return self._handle_scoped_subcmd(client, subcmd)

        # 4. Block everything else (kill, connect, disconnect, pair, reconnect, unknown)
        write_adb_fail(client, f"command blocked by scoped Switchyard ADB proxy: {cmd[:64]}")
        return True

    def _parse_transport_switch(self, cmd: str) -> tuple[bool, bool] | None:
        if cmd in {"host:transport-any", "host:transport-usb", "host:transport-local"}:
            return True, False
        if cmd.startswith("host:transport:"):
            return self._matches_target("serial", cmd[len("host:transport:"):]), False
        if cmd.startswith("host:transport-id:"):
            return self._matches_target("tid", cmd[len("host:transport-id:"):]), False
        if cmd in {"host:tport:any", "host:tport:usb", "host:tport:local"}:
            return True, True
        if cmd.startswith("host:tport:serial:"):
            return self._matches_target("serial", cmd[len("host:tport:serial:"):]), True
        if cmd.startswith("host:tport:id:"):
            return self._matches_target("tid", cmd[len("host:tport:id:"):]), True
        return None

    def _parse_scoped_host_cmd(self, cmd: str) -> tuple[bool, str] | None:
        if cmd.startswith("host-serial:"):
            rest = cmd[len("host-serial:"):]
            # Handle wireless host:port serials cleanly by matching known allowed serials first
            for s in sorted(self.allowed_serials, key=len, reverse=True):
                if rest.startswith(s + ":"):
                    return True, rest[len(s) + 1:]
            return False, ""
        if cmd.startswith("host-transport-id:"):
            rest = cmd[len("host-transport-id:"):]
            tid, sep, sub = rest.partition(":")
            if not sep:
                return False, ""
            return self._matches_target("tid", tid), sub
        if cmd.startswith("host:") and any(
            cmd.startswith("host:" + prefix)
            for prefix in ("forward:", "killforward:", "killforward-all", "list-forward", "get-state", "get-serialno", "get-devpath")
        ):
            return True, cmd[len("host:"):]
        return None

    def _handle_scoped_subcmd(self, client: socket.socket, subcmd: str) -> bool:
        if subcmd.startswith("forward:"):
            return self._handle_forward(client, subcmd[len("forward:"):])
        if subcmd.startswith("killforward:"):
            return self._handle_killforward(client, subcmd[len("killforward:"):])
        if subcmd == "killforward-all":
            with self._forwards_lock:
                for fwd in self._forwards.values():
                    fwd.close()
                self._forwards.clear()
            write_adb_okay(client)
            write_adb_okay(client)
            return True
        if subcmd == "list-forward":
            with self._forwards_lock:
                lines = "".join(
                    f"{self.verified_serial} tcp:{port} {fwd.remote_spec}\n"
                    for port, fwd in sorted(self._forwards.items())
                )
            write_adb_okay(client, lines)
            return True
        if subcmd == "get-state":
            write_adb_okay(client, "device")
            return True
        if subcmd == "get-serialno":
            write_adb_okay(client, self.verified_serial)
            return True
        if subcmd in {"get-devpath", "features"}:
            self._passthrough_query(client, self._upstream_prefix() + subcmd)
            return True
        write_adb_fail(client, f"unsupported scoped command: {subcmd[:64]}")
        return True

    def _handle_forward(self, client: socket.socket, spec: str) -> bool:
        norebind = False
        if spec.startswith("norebind:"):
            norebind = True
            spec = spec[len("norebind:"):]
        local_spec, sep, remote_spec = spec.partition(";")
        if not sep or not local_spec.startswith("tcp:") or not remote_spec:
            write_adb_fail(client, "scoped ADB proxy only supports forward:tcp:<port>;<remote>")
            return True
        try:
            req_port = int(local_spec[4:])
            if not 0 <= req_port <= 65535:
                raise ValueError
        except ValueError:
            write_adb_fail(client, "invalid local tcp port")
            return True
        with self._forwards_lock:
            if req_port != 0 and req_port in self._forwards:
                if norebind:
                    write_adb_fail(client, f"cannot rebind existing port {req_port}")
                    return True
                self._forwards.pop(req_port).close()
            try:
                listener = _LocalForwardListener(req_port, remote_spec, self._open_device_service)
            except OSError as exc:
                write_adb_fail(client, f"failed to bind local forward port: {exc}")
                return True
            self._forwards[listener.port] = listener
        # ADB forward protocol sends outer OKAY (host accepted) + inner OKAY (+ optional port string when req_port == 0)
        write_adb_okay(client)
        if req_port == 0:
            write_adb_okay(client, str(listener.port))
        else:
            write_adb_okay(client)
        return True

    def _handle_killforward(self, client: socket.socket, local_spec: str) -> bool:
        if not local_spec.startswith("tcp:"):
            write_adb_fail(client, "only tcp:<port> forwards exist on proxy")
            return True
        try:
            port = int(local_spec[4:])
        except ValueError:
            write_adb_fail(client, "invalid port")
            return True
        with self._forwards_lock:
            fwd = self._forwards.pop(port, None)
        if fwd is None:
            write_adb_fail(client, f"listener 'tcp:{port}' not found")
            return True
        fwd.close()
        write_adb_okay(client)
        write_adb_okay(client)
        return True

    def _passthrough_query(self, client: socket.socket, upstream_cmd: str) -> None:
        upstream = self._connect_upstream()
        try:
            write_adb_packet(upstream, upstream_cmd)
            ok, err = read_adb_status(upstream)
            if not ok:
                write_adb_fail(client, err)
                return
            body = read_adb_packet(upstream)
            write_adb_okay(client, body)
        except Exception as exc:
            try:
                write_adb_fail(client, str(exc))
            except OSError:
                pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _switch_and_pipe(self, client: socket.socket, *, is_tport: bool) -> bool:
        upstream = self._connect_upstream()
        try:
            write_adb_packet(upstream, self._upstream_transport_cmd(tport=is_tport))
            ok, err = read_adb_status(upstream)
            if not ok:
                write_adb_fail(client, err)
                upstream.close()
                return True
            if is_tport:
                tid_bytes = _recv_exact(upstream, 8)
                client.sendall(b"OKAY" + tid_bytes)
            else:
                client.sendall(b"OKAY")

            # Peek the first device service command so remote bridges cleanly reject `reverse:`
            # (causing scrcpy to fall back to our locally-terminated `forward:` seamlessly).
            if self.remote_bridge:
                client.settimeout(15.0)
                first_cmd = read_adb_packet(client)
                client.settimeout(None)
                if first_cmd.startswith("reverse:"):
                    write_adb_fail(client, "reverse forwarding disabled on remote Switchyard proxy; use tunnel forward")
                    upstream.close()
                    return True
                write_adb_packet(upstream, first_cmd)
        except Exception:
            try:
                upstream.close()
            except OSError:
                pass
            return True

        _pipe_bidirectional(client, upstream)
        return False


_MUX_HDR = struct.Struct(">IBI")
_MUX_OPEN = 1
_MUX_DATA = 2
_MUX_CLOSE = 3

# Tiny stdlib multiplexer streamed over pinned `ssh -T` (with ClearAllForwardings=yes)
# so the scoped ADB proxy works even when the bridge host sets `AllowTcpForwarding no`.
_REMOTE_ADB_MUX_SCRIPT = r"""
import socket, struct, sys, threading
HDR = struct.Struct(">IBI")
r = sys.stdin.buffer
w = sys.stdout.buffer
wlock = threading.Lock()
conns = {}
clock = threading.Lock()
def send(cid, op, data=b""):
    with wlock:
        w.write(HDR.pack(cid, op, len(data)))
        if data:
            w.write(data)
        w.flush()
def rx_exact(n):
    buf = bytearray()
    while len(buf) < n:
        c = r.read(n - len(buf))
        if not c:
            raise EOFError
        buf.extend(c)
    return bytes(buf)
def pump(cid, s):
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            send(cid, 2, d)
    except OSError:
        pass
    finally:
        with clock:
            conns.pop(cid, None)
        try: s.close()
        except OSError: pass
        try: send(cid, 3)
        except OSError: pass
try:
    while True:
        cid, op, ln = HDR.unpack(rx_exact(9))
        data = rx_exact(ln) if ln else b""
        if op == 1:
            try:
                s = socket.create_connection(("127.0.0.1", 5037), timeout=10.0)
                s.settimeout(None)
                with clock:
                    conns[cid] = s
                threading.Thread(target=pump, args=(cid, s), daemon=True).start()
            except OSError:
                send(cid, 3)
        elif op == 2:
            with clock:
                s = conns.get(cid)
            if s is not None:
                try: s.sendall(data)
                except OSError:
                    with clock: conns.pop(cid, None)
                    try: s.close()
                    except OSError: pass
                    send(cid, 3)
        elif op == 3:
            with clock:
                s = conns.pop(cid, None)
            if s is not None:
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass
                try: s.close()
                except OSError: pass
except (EOFError, OSError):
    pass
""".strip()


class _SshStdioAdbMux:
    """Multiplexes local sockets to a bridge host's `127.0.0.1:5037` over one pinned `ssh -T`."""

    def __init__(self, host_id: str, target: str, *, port: int = 22, known_hosts: str | None = None):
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
        ]
        if known_hosts:
            cmd += [
                "-o", "UserKnownHostsFile=" + known_hosts,
                "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "HostKeyAlias=switchyard-" + host_id,
            ]
        if port != 22:
            cmd += ["-p", str(port)]
        loader = (
            "python3 -I -c "
            "'import sys; n=int(sys.stdin.buffer.readline()); "
            "exec(compile(sys.stdin.buffer.read(n), \"adb_mux.py\", \"exec\"), {})'"
        )
        cmd += ["--", target, loader]
        self._proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert self._proc.stdin is not None and self._proc.stdout is not None
        src = _REMOTE_ADB_MUX_SCRIPT.encode("utf-8")
        self._proc.stdin.write(f"{len(src)}\n".encode("ascii") + src)
        self._proc.stdin.flush()

        self._wlock = threading.Lock()
        self._clock = threading.Lock()
        self._conns: dict[int, socket.socket] = {}
        self._next_id = 1
        self._closed = threading.Event()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def is_alive(self) -> bool:
        return not self._closed.is_set() and self._proc.poll() is None

    def _send_frame(self, cid: int, op: int, data: bytes = b"") -> None:
        assert self._proc.stdin is not None
        with self._wlock:
            self._proc.stdin.write(_MUX_HDR.pack(cid, op, len(data)))
            if data:
                self._proc.stdin.write(data)
            self._proc.stdin.flush()

    def _rx_exact(self, n: int) -> bytes:
        assert self._proc.stdout is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = self._proc.stdout.read(n - len(buf))
            if not chunk:
                raise EOFError("SSH ADB mux stream closed")
            buf.extend(chunk)
        return bytes(buf)

    def _read_loop(self) -> None:
        try:
            while not self._closed.is_set():
                cid, op, ln = _MUX_HDR.unpack(self._rx_exact(9))
                data = self._rx_exact(ln) if ln else b""
                if op == _MUX_DATA:
                    with self._clock:
                        sock = self._conns.get(cid)
                    if sock is not None:
                        try:
                            sock.sendall(data)
                        except OSError:
                            self._drop_conn(cid, notify_remote=True)
                elif op == _MUX_CLOSE:
                    self._drop_conn(cid, notify_remote=False)
        except (EOFError, OSError):
            pass
        finally:
            self._closed.set()
            with self._clock:
                all_socks = list(self._conns.values())
                self._conns.clear()
            for s in all_socks:
                try:
                    s.close()
                except OSError:
                    pass

    def _drop_conn(self, cid: int, *, notify_remote: bool) -> None:
        with self._clock:
            sock = self._conns.pop(cid, None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if notify_remote and not self._closed.is_set():
            try:
                self._send_frame(cid, _MUX_CLOSE)
            except OSError:
                pass

    def _pump_local(self, cid: int, peer: socket.socket) -> None:
        try:
            while not self._closed.is_set():
                data = peer.recv(65536)
                if not data:
                    break
                self._send_frame(cid, _MUX_DATA, data)
        except OSError:
            pass
        finally:
            self._drop_conn(cid, notify_remote=True)

    def connect(self) -> socket.socket:
        if not self.is_alive():
            raise RuntimeError("SSH ADB multiplexer is not running")
        client_sock, peer_sock = socket.socketpair()
        with self._clock:
            cid = self._next_id
            self._next_id += 1
            self._conns[cid] = peer_sock
        self._send_frame(cid, _MUX_OPEN)
        threading.Thread(target=self._pump_local, args=(cid, peer_sock), daemon=True).start()
        return client_sock

    def close(self) -> None:
        self._closed.set()
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
        except OSError:
            pass
        self._proc.terminate()
        try:
            self._proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            self._proc.kill()


def run_leased_proxy(
    fleet_manager,
    device_id: str,
    *,
    port: int = 0,
    lease_id: str | None = None,
    wait_seconds: int = 0,
    owner: str = "switchyard-proxy",
    scope: str | None = None,
    ttl_seconds: int = 300,
    out_stream=None,
) -> int:
    """Hold a Switchyard lease for `device_id`, run the scoped ADB proxy until Ctrl-C, then release."""
    out = out_stream or sys.stdout
    dev = fleet_manager._resolve_device(device_id)
    bridge = fleet_manager._resolve_bridge(dev["bridge_host"])
    desc = scope or f"scoped ADB/scrcpy proxy for {device_id}"

    with fleet_manager._with_device_lease(
        device_id,
        lease_id=lease_id,
        owner=owner,
        scope=desc,
        wait_seconds=wait_seconds,
        ttl_seconds=ttl_seconds,
    ) as lease_info:
        # Ensure device is resolved/connected (including wireless mDNS) and grab verified transport metadata
        probe, _ = fleet_manager._bridge_exec(
            bridge,
            {
                "op": "displays",
                "serial": dev["serial"],
                "allow_wireless": dev["allow_wireless"],
            },
            timeout=25.0,
        )
        # Also pull transport_id from live devices list
        dev_list, _ = fleet_manager._bridge_exec(bridge, {"op": "devices", "probe_props": False}, timeout=15.0)
        transport_target = probe["transport"]
        verified_serial = probe["serial"]
        matched_t = next(
            (t for t in dev_list.get("transports") or [] if t.get("target") == transport_target and t.get("state") == "device"),
            {},
        )
        tid = matched_t.get("transport_id")

        ssh_mux: _SshStdioAdbMux | None = None
        stop_event = threading.Event()

        # Renew lease in background if owned by us
        renew_thread: threading.Thread | None = None
        if not lease_info.get("borrowed"):
            owned_id = lease_info.get("lease_id") or lease_info.get("id")

            def _renew_loop() -> None:
                leases = fleet_manager._service.agent_leases()
                while not stop_event.wait(max(30.0, ttl_seconds / 3.0)):
                    try:
                        leases.renew(owned_id, ttl=ttl_seconds)
                    except Exception:
                        pass

            renew_thread = threading.Thread(target=_renew_loop, daemon=True)
            renew_thread.start()

        try:
            if bridge.get("local"):
                def connect_upstream() -> socket.socket:
                    return socket.create_connection(("127.0.0.1", 5037), timeout=10.0)
                remote_bridge = False
            else:
                ssh_target, ssh_port, known_hosts = fleet_manager._ssh_target_for_bridge(bridge["host_id"])
                ssh_mux = _SshStdioAdbMux(bridge["host_id"], ssh_target, port=ssh_port, known_hosts=known_hosts)
                connect_upstream = ssh_mux.connect
                remote_bridge = True

            proxy = ScopedAdbProxy(
                verified_serial=verified_serial,
                upstream_target=transport_target,
                upstream_transport_id=tid,
                connect_upstream=connect_upstream,
                bind_port=port,
                remote_bridge=remote_bridge,
                device_meta=matched_t,
            )
            proxy.start()
            try:
                sock_env = f"tcp:127.0.0.1:{proxy.port}"
                print(f"Scoped Switchyard ADB proxy ready for {dev['name']} ({device_id} / {verified_serial})", file=out)
                print(f"  Bridge host:  {bridge['host_id']} ({'local' if not remote_bridge else 'pinned SSH stdio mux'})", file=out)
                print(f"  ADB socket:   {sock_env}", file=out)
                print(f"  scrcpy cmd:   ADB_SERVER_SOCKET={sock_env} scrcpy --tunnel-forward", file=out)
                print(f"  adb cmd:      ADB_SERVER_SOCKET={sock_env} adb devices", file=out)
                print("Press Ctrl-C to stop proxy and release the Switchyard device lease.", file=out, flush=True)

                def _on_signal(signum, frame):
                    stop_event.set()

                prev_sigint = signal.signal(signal.SIGINT, _on_signal)
                prev_sigterm = signal.signal(signal.SIGTERM, _on_signal)
                try:
                    while not stop_event.is_set():
                        if ssh_mux is not None and not ssh_mux.is_alive():
                            print("Upstream SSH tunnel exited; stopping proxy.", file=sys.stderr)
                            break
                        stop_event.wait(0.5)
                finally:
                    signal.signal(signal.SIGINT, prev_sigint)
                    signal.signal(signal.SIGTERM, prev_sigterm)
            finally:
                proxy.close()
        finally:
            stop_event.set()
            if ssh_mux is not None:
                ssh_mux.close()
    return 0
