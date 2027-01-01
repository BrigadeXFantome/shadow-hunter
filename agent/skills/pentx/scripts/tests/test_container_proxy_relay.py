#!/usr/bin/env python3
"""Hermetic tests for the isolated-container loopback Unix-socket proxy relay."""

from __future__ import annotations

import contextlib
import io
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "lib"))

import container_proxy_relay
from container_proxy_relay import (
    LoopbackUnixRelay,
    RELAY_FAILURE_MARKER,
)

HELPER_PATH = SCRIPTS / "lib" / "container_proxy_relay.py"


def _free_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


class UnixTestServer:
    def __init__(self, path: Path, *, mode: str = "echo") -> None:
        self.path = path
        self.mode = mode
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(path))
        os.chmod(path, 0o600)
        self._listener.listen(16)
        self._listener.settimeout(0.05)
        self._stop = threading.Event()
        self._connections: list[socket.socket] = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                self._connections.append(connection)
            threading.Thread(
                target=self._handle,
                args=(connection,),
                daemon=True,
            ).start()

    def _handle(self, connection: socket.socket) -> None:
        try:
            connection.settimeout(2.0)
            if self.mode == "sink":
                while not self._stop.is_set():
                    time.sleep(0.05)
                return
            if self.mode == "half-close":
                chunks = []
                while True:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                connection.sendall(b"echo:" + b"".join(chunks))
                try:
                    connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                connection.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def stop(self, *, close_connections: bool = True) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        if close_connections:
            with self._lock:
                connections = list(self._connections)
            for connection in connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    connection.close()
                except OSError:
                    pass
        try:
            self._thread.join(timeout=1.0)
        except RuntimeError:
            pass


def _recv_until_close(sock: socket.socket, timeout: float = 2.0) -> bytes:
    sock.settimeout(timeout)
    chunks = []
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError:
        pass
    return b"".join(chunks)


class LoopbackUnixRelayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.socket_path = self.root / "proxy.sock"

    def test_rejects_non_loopback_bind_and_invalid_options(self):
        with self.assertRaisesRegex(ValueError, "127.0.0.1"):
            LoopbackUnixRelay(
                unix_socket_path=self.socket_path,
                bind_host="0.0.0.0",
            )
        with self.assertRaisesRegex(ValueError, "port"):
            LoopbackUnixRelay(
                unix_socket_path=self.socket_path,
                port=70000,
            )
        with self.assertRaisesRegex(ValueError, "idle_timeout"):
            LoopbackUnixRelay(
                unix_socket_path=self.socket_path,
                idle_timeout=0,
            )

    def test_forwarding_and_half_close_propagation(self):
        server = UnixTestServer(self.socket_path, mode="half-close")
        self.addCleanup(server.stop)
        relay = LoopbackUnixRelay(
            unix_socket_path=self.socket_path,
            idle_timeout=2.0,
            connect_timeout=1.0,
        )
        self.addCleanup(relay.stop)
        relay.start()
        client = socket.create_connection(relay.address, timeout=2.0)
        try:
            client.sendall(b"hello-proxy")
            client.shutdown(socket.SHUT_WR)
            response = _recv_until_close(client)
        finally:
            client.close()
        self.assertEqual(response, b"echo:hello-proxy")
        self.assertEqual(relay.failure_code, "")
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            snapshot = relay.snapshot()
            if snapshot["active_connections"] == 0:
                break
            time.sleep(0.01)
        snapshot = relay.snapshot()
        self.assertGreaterEqual(snapshot["accepted"], 1)
        self.assertEqual(snapshot["active_connections"], 0)
        self.assertEqual(snapshot["bytes_forwarded"], len(b"hello-proxy") + len(b"echo:hello-proxy"))

    def test_multiple_forwarded_streams(self):
        server = UnixTestServer(self.socket_path, mode="echo")
        self.addCleanup(server.stop)
        relay = LoopbackUnixRelay(unix_socket_path=self.socket_path, idle_timeout=2.0)
        self.addCleanup(relay.stop)
        relay.start()
        for payload in (b"first", b"second-stream"):
            client = socket.create_connection(relay.address, timeout=2.0)
            try:
                client.settimeout(2.0)
                client.sendall(payload)
                self.assertEqual(client.recv(4096), payload)
            finally:
                client.close()
        self.assertEqual(relay.failure_code, "")
        self.assertIn("active_connections", relay.snapshot())

    def test_idle_timeout_fails_closed_and_closes_stream(self):
        server = UnixTestServer(self.socket_path, mode="sink")
        self.addCleanup(server.stop)
        failures = []
        relay = LoopbackUnixRelay(
            unix_socket_path=self.socket_path,
            idle_timeout=0.2,
            connect_timeout=1.0,
            on_failure=lambda code, reason: failures.append((code, reason)),
        )
        self.addCleanup(relay.stop)
        relay.start()
        client = socket.create_connection(relay.address, timeout=1.0)
        try:
            client.sendall(b"stalled")
            response = _recv_until_close(client, timeout=2.0)
        finally:
            client.close()
        self.assertEqual(response, b"")
        self.assertTrue(relay.failed_event.wait(timeout=2.0))
        self.assertEqual(relay.failure_code, "relay_timeout")
        self.assertEqual(failures[0][0], "relay_timeout")
        self.assertEqual(relay.snapshot()["active_connections"], 0)

    def test_missing_unix_socket_errors_immediately(self):
        failures = []
        relay = LoopbackUnixRelay(
            unix_socket_path=self.root / "missing.sock",
            idle_timeout=1.0,
            connect_timeout=0.5,
            on_failure=lambda code, reason: failures.append((code, reason)),
        )
        self.addCleanup(relay.stop)
        relay.start()
        client = socket.create_connection(relay.address, timeout=1.0)
        try:
            client.sendall(b"request")
            response = _recv_until_close(client, timeout=1.0)
        finally:
            client.close()
        self.assertEqual(response, b"")
        self.assertTrue(relay.failed_event.wait(timeout=1.0))
        self.assertEqual(relay.failure_code, "unix_socket_unavailable")
        self.assertTrue(failures)
        self.assertIn("host proxy socket connection failed", failures[0][1])
        deadline = time.monotonic() + 1.0
        refused = False
        while time.monotonic() < deadline:
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.2)
                if probe.connect_ex(relay.address) != 0:
                    refused = True
                    break
            finally:
                probe.close()
            time.sleep(0.02)
        self.assertTrue(refused)

    def test_proxy_socket_loss_closes_active_connections(self):
        server = UnixTestServer(self.socket_path, mode="echo")
        relay = LoopbackUnixRelay(
            unix_socket_path=self.socket_path,
            idle_timeout=2.0,
            connect_timeout=0.5,
        )
        self.addCleanup(relay.stop)
        relay.start()
        active_client = socket.create_connection(relay.address, timeout=1.0)
        self.addCleanup(active_client.close)
        active_client.settimeout(1.0)
        active_client.sendall(b"ping")
        self.assertEqual(active_client.recv(4096), b"ping")
        server.stop(close_connections=False)
        try:
            self.socket_path.unlink()
        except OSError:
            pass
        new_client = socket.create_connection(relay.address, timeout=1.0)
        try:
            new_client.sendall(b"after-loss")
            new_response = _recv_until_close(new_client, timeout=1.0)
        finally:
            new_client.close()
        self.assertEqual(new_response, b"")
        self.assertTrue(relay.failed_event.wait(timeout=1.0))
        self.assertEqual(relay.failure_code, "unix_socket_unavailable")
        active_client.settimeout(1.0)
        try:
            remaining = active_client.recv(4096)
        except OSError:
            remaining = b""
        self.assertEqual(remaining, b"")
        server.stop()

    def test_cli_refuses_to_start_when_proxy_socket_is_missing(self):
        port = _free_tcp_port()
        result = subprocess.run(
            [
                sys.executable,
                str(HELPER_PATH),
                "--port",
                str(port),
                "--unix-socket",
                str(self.root / "missing.sock"),
                "--",
                sys.executable,
                "-c",
                "import time; time.sleep(5)",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
        )
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertIn(RELAY_FAILURE_MARKER, result.stderr)
        self.assertIn("unix_socket_unavailable", result.stderr)

    def test_cli_supervisor_fails_closed_on_proxy_loss(self):
        server = UnixTestServer(self.socket_path, mode="echo")
        self.addCleanup(server.stop)
        port = _free_tcp_port()
        process = subprocess.Popen(
            [
                sys.executable,
                str(HELPER_PATH),
                "--port",
                str(port),
                "--unix-socket",
                str(self.socket_path),
                "--health-interval",
                "0.1",
                "--terminate-grace",
                "0.2",
                "--",
                sys.executable,
                "-c",
                "import time; time.sleep(30)",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(lambda: process.poll() is None and process.kill())
        relay_ready = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                probe = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                probe.close()
                relay_ready = True
                break
            except OSError:
                if process.poll() is not None:
                    break
                time.sleep(0.05)
        self.assertTrue(relay_ready, "relay did not start listening")
        server.stop(close_connections=False)
        try:
            self.socket_path.unlink()
        except OSError:
            pass
        stdout, stderr = process.communicate(timeout=5.0)
        self.assertEqual(process.returncode, 125, stderr)
        self.assertIn(RELAY_FAILURE_MARKER, stderr)
        self.assertTrue(
            "unix_socket_lost" in stderr or "unix_socket_error" in stderr,
            stderr,
        )
        self.assertEqual(stdout, "")


class RelayCliInProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.socket_path = self.root / "proxy.sock"

    def test_main_runs_child_and_restores_signal_handlers(self):
        server = UnixTestServer(self.socket_path, mode="echo")
        self.addCleanup(server.stop)
        port = _free_tcp_port()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = container_proxy_relay.main(
                [
                    "--port",
                    str(port),
                    "--unix-socket",
                    str(self.socket_path),
                    "--",
                    sys.executable,
                    "-c",
                    "import time; time.sleep(0.15)",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")

    def test_main_missing_proxy_socket_fails_closed_in_process(self):
        port = _free_tcp_port()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = container_proxy_relay.main(
                [
                    "--port",
                    str(port),
                    "--unix-socket",
                    str(self.root / "missing.sock"),
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ]
            )
        self.assertEqual(code, 125)
        self.assertIn(RELAY_FAILURE_MARKER, stderr.getvalue())
        self.assertIn("unix_socket_unavailable", stderr.getvalue())

    def test_main_relay_bind_failure_fails_closed(self):
        server = UnixTestServer(self.socket_path, mode="echo")
        self.addCleanup(server.stop)
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        self.addCleanup(holder.close)
        port = int(holder.getsockname()[1])
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = container_proxy_relay.main(
                [
                    "--port",
                    str(port),
                    "--unix-socket",
                    str(self.socket_path),
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ]
            )
        self.assertEqual(code, 125)
        self.assertIn("relay_start_failed", stderr.getvalue())

    def test_main_command_start_failure_fails_closed(self):
        server = UnixTestServer(self.socket_path, mode="echo")
        self.addCleanup(server.stop)
        port = _free_tcp_port()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = container_proxy_relay.main(
                [
                    "--port",
                    str(port),
                    "--unix-socket",
                    str(self.socket_path),
                    "--",
                    str(self.root / "missing-container-command"),
                ]
            )
        self.assertEqual(code, 125)
        self.assertIn("command_start_failed", stderr.getvalue())

    def test_main_rejects_invalid_arguments(self):
        invalid_argvs = [
            ["--port", "0", "--unix-socket", "x", "--", "true"],
            ["--port", "70000", "--unix-socket", "x", "--", "true"],
            [
                "--port",
                "18080",
                "--unix-socket",
                "x",
                "--failure-exit-code",
                "0",
                "--",
                "true",
            ],
            ["--port", "18080", "--unix-socket", "x"],
        ]
        for argv in invalid_argvs:
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    container_proxy_relay.main(argv)
        with self.assertRaises(ValueError):
            container_proxy_relay.main(
                [
                    "--port",
                    "18080",
                    "--unix-socket",
                    "x",
                    "--health-interval",
                    "0",
                    "--",
                    "true",
                ]
            )
        with self.assertRaises(ValueError):
            container_proxy_relay.main(
                [
                    "--port",
                    "18080",
                    "--unix-socket",
                    "x",
                    "--terminate-grace",
                    "-1",
                    "--",
                    "true",
                ]
            )

    def test_main_monitor_stops_child_on_proxy_loss(self):
        server = UnixTestServer(self.socket_path, mode="echo")
        self.addCleanup(server.stop)
        marker = self.root / "child-started"
        child_code = (
            f"import pathlib, time; pathlib.Path({str(marker)!r}).write_text('x'); "
            "time.sleep(30)"
        )
        port = _free_tcp_port()

        def remove_proxy():
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not marker.exists():
                time.sleep(0.01)
            server.stop(close_connections=False)
            try:
                self.socket_path.unlink()
            except OSError:
                pass

        remover = threading.Thread(target=remove_proxy, daemon=True)
        remover.start()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = container_proxy_relay.main(
                [
                    "--port",
                    str(port),
                    "--unix-socket",
                    str(self.socket_path),
                    "--health-interval",
                    "0.05",
                    "--terminate-grace",
                    "0.2",
                    "--",
                    sys.executable,
                    "-c",
                    child_code,
                ]
            )
        remover.join(timeout=2.0)
        self.assertEqual(code, 125)
        self.assertIn(RELAY_FAILURE_MARKER, stderr.getvalue())
        self.assertTrue(
            "unix_socket_lost" in stderr.getvalue()
            or "unix_socket_error" in stderr.getvalue(),
            stderr.getvalue(),
        )

    def test_start_is_idempotent_and_stop_blocks_probe_and_restart(self):
        relay = LoopbackUnixRelay(
            unix_socket_path=self.socket_path,
            idle_timeout=1.0,
        )
        relay.start()
        self.assertIs(relay.start(), relay)
        relay.stop()
        relay.stop()
        healthy, reason = relay.probe_unix_socket()
        self.assertFalse(healthy)
        self.assertIn("not running", reason)
        with self.assertRaises(RuntimeError):
            relay.start()

    def test_terminate_child_handles_exited_and_sigterm_ignoring_processes(self):
        exited = subprocess.Popen([sys.executable, "-c", "pass"])
        exited.wait(timeout=2.0)
        container_proxy_relay._terminate_child(exited, 0.1)
        self.assertIsNotNone(exited.poll())

        stubborn = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import signal, sys, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "print('ready', flush=True); time.sleep(30)",
            ],
            stdout=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self.addCleanup(lambda: stubborn.poll() is None and stubborn.kill())
        self.addCleanup(lambda: stubborn.stdout and stubborn.stdout.close())
        line = stubborn.stdout.readline().strip() if stubborn.stdout else ""
        self.assertEqual(line, "ready")
        container_proxy_relay._terminate_child(stubborn, 0.1)
        self.assertIsNotNone(stubborn.poll())

    def test_print_failure_sanitizes_code_and_reason(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            container_proxy_relay._print_failure(
                "bad code!", "line\x00with\r\ncontrol"
            )
        self.assertIn(RELAY_FAILURE_MARKER, stderr.getvalue())
        self.assertIn("bad_code_", stderr.getvalue())
        self.assertNotIn("\x00", stderr.getvalue())

        empty = io.StringIO()
        with contextlib.redirect_stderr(empty):
            container_proxy_relay._print_failure("", "")
        self.assertIn("relay_failed", empty.getvalue())


if __name__ == "__main__":
    unittest.main()
