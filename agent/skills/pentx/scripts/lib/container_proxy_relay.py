#!/usr/bin/env python3
"""Loopback TCP to host Unix-socket proxy relay for isolated containers (E3a.3)."""

from __future__ import annotations

import argparse
import math
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

RELAY_FAILURE_MARKER = "PENTX_PROXY_RELAY_FAILURE:"
DEFAULT_RELAY_BIND_HOST = "127.0.0.1"
DEFAULT_RELAY_PORT = 18080
DEFAULT_IDLE_TIMEOUT = 30.0
DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_HEALTH_INTERVAL = 0.5
DEFAULT_FAILURE_EXIT_CODE = 125
DEFAULT_TERMINATE_GRACE = 1.0
DEFAULT_MAX_CONNECTIONS = 32
_BUFFER_SIZE = 65536


def _positive_float(value: Any, *, name: str, allow_zero: bool = False) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not math.isfinite(parsed) or parsed < 0 or (not allow_zero and parsed == 0):
        qualifier = "non-negative" if allow_zero else "positive"
        raise ValueError(f"{name} must be a finite {qualifier} number")
    return parsed


class LoopbackUnixRelay:
    """Forward loopback TCP streams to one host Unix-domain socket."""

    def __init__(
        self,
        *,
        unix_socket_path: Union[str, Path],
        port: int = 0,
        bind_host: str = DEFAULT_RELAY_BIND_HOST,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        on_failure: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        raw_path = str(unix_socket_path)
        if not raw_path or any(char in raw_path for char in ("\x00", "\n", "\r")):
            raise ValueError("unix_socket_path is invalid")
        if str(bind_host) != DEFAULT_RELAY_BIND_HOST:
            raise ValueError("relay bind host must be 127.0.0.1")
        try:
            port_value = int(port)
        except (TypeError, ValueError) as exc:
            raise ValueError("port must be an integer") from exc
        if port_value < 0 or port_value > 65535:
            raise ValueError("port must be between 0 and 65535")
        try:
            max_connections_value = int(max_connections)
        except (TypeError, ValueError) as exc:
            raise ValueError("max_connections must be an integer") from exc
        if max_connections_value < 1:
            raise ValueError("max_connections must be at least 1")
        self.unix_socket_path = Path(raw_path)
        self.bind_host = str(bind_host)
        self.port = port_value
        self.idle_timeout = _positive_float(idle_timeout, name="idle_timeout")
        self.connect_timeout = _positive_float(
            connect_timeout, name="connect_timeout"
        )
        self.max_connections = max_connections_value
        self.on_failure = on_failure
        self._lock = threading.RLock()
        self._listener: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._threads: Set[threading.Thread] = set()
        self._active: Dict[int, Tuple[socket.socket, socket.socket]] = {}
        self._next_connection_id = 1
        self._stop_event = threading.Event()
        self._failed_event = threading.Event()
        self._failure_code = ""
        self._failure_reason = ""
        self._accepted = 0
        self._bytes_forwarded = 0
        self._running = False

    @property
    def address(self) -> Tuple[str, int]:
        return (self.bind_host, self.port)

    @property
    def failure_code(self) -> str:
        with self._lock:
            return self._failure_code

    @property
    def failure_reason(self) -> str:
        with self._lock:
            return self._failure_reason

    @property
    def failed_event(self) -> threading.Event:
        return self._failed_event

    @property
    def running(self) -> bool:
        with self._lock:
            return self._running

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "bind_host": self.bind_host,
                "port": self.port,
                "unix_socket_path": str(self.unix_socket_path),
                "accepted": self._accepted,
                "active_connections": len(self._active),
                "bytes_forwarded": self._bytes_forwarded,
                "failure_code": self._failure_code,
                "failure_reason": self._failure_reason,
            }

    def _fail(self, code: str, reason: str) -> None:
        callback: Optional[Callable[[str, str], None]] = None
        listener: Optional[socket.socket] = None
        sockets: List[socket.socket] = []
        with self._lock:
            if self._failure_code:
                return
            self._failure_code = code
            self._failure_reason = reason
            self._running = False
            listener = self._listener
            self._listener = None
            for client, unix in self._active.values():
                sockets.extend((client, unix))
            self._active.clear()
            callback = self.on_failure
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if callback is not None:
            try:
                callback(code, reason)
            except Exception:
                pass
        self._failed_event.set()

    def probe_unix_socket(self) -> Tuple[bool, str]:
        if self._stop_event.is_set() or self.failure_code:
            return False, "relay is not running"
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(self.connect_timeout)
            probe.connect(str(self.unix_socket_path))
        except OSError as exc:
            return False, type(exc).__name__
        finally:
            try:
                probe.close()
            except OSError:
                pass
        return True, ""

    def start(self) -> "LoopbackUnixRelay":
        with self._lock:
            if self._running:
                return self
            if self._failure_code:
                raise RuntimeError(self._failure_reason)
            if self._stop_event.is_set():
                raise RuntimeError("relay has been stopped")
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.bind_host, self.port))
            listener.listen(16)
            listener.settimeout(0.2)
        except OSError:
            listener.close()
            raise
        bound_port = int(listener.getsockname()[1])
        with self._lock:
            self._listener = listener
            self.port = bound_port
            self._running = True
        thread = threading.Thread(
            target=self._accept_loop,
            name="pentx-proxy-relay-accept",
            daemon=True,
        )
        with self._lock:
            self._accept_thread = thread
        thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            listener = self._listener
            self._listener = None
            self._running = False
            sockets: List[socket.socket] = []
            for client, unix in self._active.values():
                sockets.extend((client, unix))
            self._active.clear()
            threads = list(self._threads)
            accept_thread = self._accept_thread
            self._accept_thread = None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        current = threading.current_thread()
        join_targets = list(threads)
        if accept_thread is not None:
            join_targets.append(accept_thread)
        for thread in join_targets:
            if thread is current:
                continue
            if thread.is_alive():
                thread.join(timeout=1.0)

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set() and not self.failure_code:
            with self._lock:
                listener = self._listener
            if listener is None:
                return
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                if self._stop_event.is_set() or self._failure_code:
                    try:
                        client.close()
                    except OSError:
                        pass
                    return
                if len(self._active) >= self.max_connections:
                    try:
                        client.close()
                    except OSError:
                        pass
                    continue
            thread = threading.Thread(
                target=self._connection_thread,
                args=(client,),
                name="pentx-proxy-relay-connection",
                daemon=True,
            )
            with self._lock:
                self._threads.add(thread)
            thread.start()

    def _connection_thread(self, client: socket.socket) -> None:
        try:
            self._handle_connection(client)
        finally:
            current = threading.current_thread()
            with self._lock:
                self._threads.discard(current)

    def _handle_connection(self, client: socket.socket) -> None:
        unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            unix.settimeout(self.connect_timeout)
            unix.connect(str(self.unix_socket_path))
        except OSError as exc:
            try:
                unix.close()
            except OSError:
                pass
            try:
                client.close()
            except OSError:
                pass
            self._fail(
                "unix_socket_unavailable",
                f"host proxy socket connection failed ({type(exc).__name__})",
            )
            return
        try:
            client.settimeout(self.idle_timeout)
            unix.settimeout(self.idle_timeout)
        except OSError as exc:
            for sock in (client, unix):
                try:
                    sock.close()
                except OSError:
                    pass
            self._fail(
                "relay_setup_failed",
                f"relay socket setup failed ({type(exc).__name__})",
            )
            return
        with self._lock:
            if self._stop_event.is_set() or self._failure_code:
                for sock in (client, unix):
                    try:
                        sock.close()
                    except OSError:
                        pass
                return
            connection_id = self._next_connection_id
            self._next_connection_id += 1
            self._accepted += 1
            self._active[connection_id] = (client, unix)
        remaining = [2]
        remaining_lock = threading.Lock()

        def close_pair() -> None:
            with self._lock:
                pair = self._active.pop(connection_id, None)
            if pair is not None:
                for sock in pair:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        sock.close()
                    except OSError:
                        pass

        def pump(src: socket.socket, dst: socket.socket, *, to_unix: bool) -> None:
            try:
                while True:
                    if self._stop_event.is_set() or self.failure_code:
                        return
                    try:
                        data = src.recv(_BUFFER_SIZE)
                    except socket.timeout:
                        if not self._stop_event.is_set() and not self.failure_code:
                            self._fail(
                                "relay_timeout",
                                "proxy relay stream exceeded idle timeout",
                            )
                        return
                    except OSError as exc:
                        if self._stop_event.is_set() or self.failure_code:
                            return
                        if to_unix:
                            close_pair()
                        else:
                            self._fail(
                                "unix_socket_error",
                                f"host proxy stream failed ({type(exc).__name__})",
                            )
                        return
                    if not data:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        return
                    try:
                        dst.sendall(data)
                    except socket.timeout:
                        if not self._stop_event.is_set() and not self.failure_code:
                            self._fail(
                                "relay_timeout",
                                "proxy relay stream exceeded idle timeout",
                            )
                        return
                    except OSError as exc:
                        if self._stop_event.is_set() or self.failure_code:
                            return
                        if to_unix:
                            self._fail(
                                "unix_socket_error",
                                f"host proxy stream failed ({type(exc).__name__})",
                            )
                        else:
                            close_pair()
                        return
                    with self._lock:
                        if not self._stop_event.is_set() and not self._failure_code:
                            self._bytes_forwarded += len(data)
            finally:
                with remaining_lock:
                    remaining[0] -= 1
                    last = remaining[0] == 0
                if last:
                    close_pair()

        upstream = threading.Thread(
            target=pump,
            args=(client, unix),
            kwargs={"to_unix": True},
            name="pentx-proxy-relay-upstream",
            daemon=True,
        )
        downstream = threading.Thread(
            target=pump,
            args=(unix, client),
            kwargs={"to_unix": False},
            name="pentx-proxy-relay-downstream",
            daemon=True,
        )
        upstream.start()
        downstream.start()
        upstream.join()
        downstream.join()


def _print_failure(code: str, reason: str) -> None:
    safe_code = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(code or "relay_failed"))[:64]
    if not safe_code:
        safe_code = "relay_failed"
    safe_reason = re.sub(r"[\x00-\x1f\x7f]", " ", str(reason or ""))[:200].strip()
    line = f"{RELAY_FAILURE_MARKER} {safe_code}"
    if safe_reason:
        line += f": {safe_reason}"
    print(line, file=sys.stderr, flush=True)


def _terminate_child(process: subprocess.Popen[Any], grace: float) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.terminate()
        except OSError:
            pass
    try:
        process.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Forward loopback TCP to a host Unix-domain proxy socket."
    )
    parser.add_argument("--bind", default=DEFAULT_RELAY_BIND_HOST)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--unix-socket", required=True)
    parser.add_argument("--idle-timeout", type=float, default=DEFAULT_IDLE_TIMEOUT)
    parser.add_argument("--connect-timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT)
    parser.add_argument("--health-interval", type=float, default=DEFAULT_HEALTH_INTERVAL)
    parser.add_argument(
        "--failure-exit-code",
        type=int,
        default=DEFAULT_FAILURE_EXIT_CODE,
    )
    parser.add_argument(
        "--terminate-grace",
        type=float,
        default=DEFAULT_TERMINATE_GRACE,
    )
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be between 1 and 65535")
    if args.failure_exit_code < 1 or args.failure_exit_code > 255:
        parser.error("--failure-exit-code must be between 1 and 255")
    health_interval = _positive_float(
        args.health_interval, name="--health-interval"
    )
    terminate_grace = _positive_float(
        args.terminate_grace, name="--terminate-grace", allow_zero=True
    )
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("a command after -- is required")

    relay = LoopbackUnixRelay(
        unix_socket_path=args.unix_socket,
        port=args.port,
        bind_host=args.bind,
        idle_timeout=args.idle_timeout,
        connect_timeout=args.connect_timeout,
    )
    stop_requested = threading.Event()
    previous_handlers: Dict[Any, Any] = {}

    def handle_signal(signum: int, frame: Any) -> None:
        stop_requested.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous_handlers[int(sig)] = signal.getsignal(sig)
            signal.signal(sig, handle_signal)
        except (ValueError, OSError):
            pass

    child: Optional[subprocess.Popen[Any]] = None
    stop_monitor = threading.Event()

    def monitor_proxy() -> None:
        while not stop_monitor.wait(health_interval):
            if relay.failure_code:
                return
            healthy, reason = relay.probe_unix_socket()
            if not healthy:
                relay._fail(
                    "unix_socket_lost",
                    f"host proxy socket unavailable ({reason})",
                )
                return

    monitor_thread: Optional[threading.Thread] = None
    try:
        healthy, reason = relay.probe_unix_socket()
        if not healthy:
            relay._fail(
                "unix_socket_unavailable",
                f"host proxy socket unavailable ({reason})",
            )
            _print_failure(relay.failure_code, relay.failure_reason)
            return args.failure_exit_code
        try:
            relay.start()
        except Exception as exc:
            _print_failure(
                "relay_start_failed",
                f"cannot start loopback relay ({type(exc).__name__})",
            )
            return args.failure_exit_code
        try:
            child = subprocess.Popen(
                command,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            _print_failure(
                "command_start_failed",
                f"cannot start container command ({type(exc).__name__})",
            )
            return args.failure_exit_code
        monitor_thread = threading.Thread(
            target=monitor_proxy,
            name="pentx-proxy-relay-health",
            daemon=True,
        )
        monitor_thread.start()
        while child.poll() is None:
            if stop_requested.is_set():
                _terminate_child(child, terminate_grace)
                return 124
            if relay.failure_code:
                _terminate_child(child, terminate_grace)
                _print_failure(relay.failure_code, relay.failure_reason)
                return args.failure_exit_code
            time.sleep(0.05)
        child_code = child.wait()
        if relay.failure_code:
            _print_failure(relay.failure_code, relay.failure_reason)
            return args.failure_exit_code
        if child_code < 0:
            return 128 + (-child_code)
        return int(child_code)
    finally:
        stop_monitor.set()
        if monitor_thread is not None and monitor_thread.is_alive():
            monitor_thread.join(timeout=1.0)
        relay.stop()
        for sig, handler in previous_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass


if __name__ == "__main__":
    raise SystemExit(main())
