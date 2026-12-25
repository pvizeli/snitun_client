# SPDX-License-Identifier: MPL-2.0
"""Fixtures: the reference server, a TLS echo target, and tunnels through `snitun_forward`."""

from __future__ import annotations

import datetime
import json
import os
import queue
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOSTNAME = "tunnel.test"
HERE = Path(__file__).parent


def _forward_binary() -> str:
    path = os.environ.get("SNITUN_FORWARD")
    if not path:
        raise pytest.UsageError("set SNITUN_FORWARD to the built snitun_forward binary")
    return path


class LineReader:
    """Collects a process's stdout lines so a test can wait for one."""

    def __init__(self, process: subprocess.Popen[str]) -> None:
        self.lines: list[str] = []
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._thread = threading.Thread(target=self._pump, args=(process,), daemon=True)
        self._thread.start()

    def _pump(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None
        for line in process.stdout:
            self._queue.put(line.rstrip("\n"))
        self._queue.put(None)

    def wait_for(self, prefix: str, timeout: float = 10.0) -> str:
        deadline = time.monotonic() + timeout
        for line in self.lines:
            if line.startswith(prefix):
                return line
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"no line starting with {prefix!r}; got {self.lines}")
            try:
                line = self._queue.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                raise AssertionError(f"process ended before {prefix!r}; got {self.lines}")
            self.lines.append(line)
            if line.startswith(prefix):
                return line


class Reference:
    """The reference server in its own process."""

    def __init__(self, check_valid_seconds: int | None = None) -> None:
        self.fernet_key = Fernet.generate_key()
        # "=": a key may begin with "-".
        command = [sys.executable, str(HERE / "reference_server.py"), f"--fernet-key={self.fernet_key.decode()}"]
        if check_valid_seconds:
            command += ["--check-valid-seconds", str(check_valid_seconds)]
        self.process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
        assert self.process.stdout is not None
        ports = json.loads(self.process.stdout.readline())
        self.peer_port: int = ports["peer_port"]
        self.sni_port: int = ports["sni_port"]
        self.sni_port_v6: int | None = ports["sni_port_v6"]

    def token(self, *, version: int, key: bytes, iv: bytes, hostname: str = HOSTNAME, valid_for: float = 300) -> bytes:
        # What a session master issues: a Fernet token over these fields.
        payload = {
            "valid": time.time() + valid_for,
            "hostname": hostname,
            "aes_key": key.hex(),
            "aes_iv": iv.hex(),
            "protocol_version": version,
        }
        return Fernet(self.fernet_key).encrypt(json.dumps(payload).encode())

    def stop(self) -> None:
        self.process.kill()
        self.process.wait()


class Tunnel:
    """One `snitun_forward` process."""

    def __init__(self, directory: Path, reference: Reference, target_port: int, *, token: bytes, key: bytes, iv: bytes, version: int, channel_input_limit: int | None = None) -> None:
        credentials = directory / f"credentials-{time.monotonic_ns()}"
        credentials.write_text(
            f"token={token.decode()}\naes_key={key.hex()}\naes_iv={iv.hex()}\nprotocol_version={version}\n"
            + (f"channel_input_limit={channel_input_limit}\n" if channel_input_limit is not None else "")
        )
        self.process = subprocess.Popen(
            [_forward_binary(), str(credentials), "127.0.0.1", str(reference.peer_port), "127.0.0.1", str(target_port)],
            stdout=subprocess.PIPE,
            text=True,
        )
        self.output = LineReader(self.process)

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()


class EchoTarget:
    """A TLS server that returns what it reads. `read_delay` slows its reads.

    With `stalled` set, a connection reads nothing after the TLS handshake until
    `resume` is set. Then it reads to the end without answering and puts the
    number of bytes it got into `drained`.
    """

    def __init__(self, directory: Path) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOSTNAME)])
        now = datetime.datetime.now(datetime.UTC)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOSTNAME)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        self.certificate_path = directory / "certificate.pem"
        key_path = directory / "key.pem"
        self.certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(self.certificate_path, key_path)
        self.read_delay = 0.0
        self.connections = 0
        self.stalled = False
        self.resume = threading.Event()
        self.drained: queue.Queue[int] = queue.Queue()
        self._listener = socket.create_server(("127.0.0.1", 0), backlog=512)
        self.port: int = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection: socket.socket) -> None:
        try:
            with self._context.wrap_socket(connection, server_side=True) as tls:
                self.connections += 1
                if self.stalled:
                    self.resume.wait(timeout=120)
                    total = 0
                    try:
                        while data := tls.recv(65536):
                            total += len(data)
                    except OSError:
                        pass
                    self.drained.put(total)
                    return
                while data := tls.recv(65536):
                    if self.read_delay:
                        time.sleep(self.read_delay)
                    tls.sendall(data)
        except OSError:
            pass
        finally:
            connection.close()

    def client(self, port: int, *, host: str = "127.0.0.1", timeout: float = 30.0) -> ssl.SSLSocket:
        """A TLS connection to `port` (the server's SNI port) for the tunnel's hostname."""
        context = ssl.create_default_context(cafile=str(self.certificate_path))
        raw = socket.create_connection((host, port), timeout=timeout)
        return context.wrap_socket(raw, server_hostname=HOSTNAME)

    def close(self) -> None:
        self._listener.close()


@pytest.fixture
def echo(tmp_path: Path):
    target = EchoTarget(tmp_path)
    yield target
    target.close()


@pytest.fixture
def start_reference():
    started: list[Reference] = []

    def start(**options) -> Reference:
        started.append(Reference(**options))
        return started[-1]

    yield start
    for reference in started:
        reference.stop()


@pytest.fixture
def reference(start_reference) -> Reference:
    return start_reference()


@pytest.fixture
def start_tunnel(tmp_path: Path, echo: EchoTarget):
    started: list[Tunnel] = []

    def start(reference: Reference, *, version: int, connected: bool = True, **overrides) -> Tunnel:
        key = os.urandom(32)
        iv = os.urandom(16)
        options = {
            "token": reference.token(version=version, key=key, iv=iv, **overrides.pop("token_options", {})),
            "key": key,
            "iv": iv,
            "version": version,
        }
        options.update(overrides)
        tunnel = Tunnel(tmp_path, reference, echo.port, **options)
        started.append(tunnel)
        if connected:
            tunnel.output.wait_for("connected")
        return tunnel

    yield start
    for tunnel in started:
        tunnel.stop()


def roundtrip(connection: ssl.SSLSocket, payload: bytes, timeout: float = 30.0) -> bytes:
    """Send `payload` and read as many bytes back, both at once, on one thread.

    One thread, because a Python TLS socket must not be read and written from
    two threads at the same time: a record is occasionally lost that way.
    """
    connection.setblocking(False)
    blocked = (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError)
    view = memoryview(payload)
    sent = 0
    received = bytearray()
    try:
        while len(received) < len(payload):
            progressed = False
            if sent < len(payload):
                try:
                    sent += connection.send(view[sent : sent + 262144])
                    progressed = True
                except blocked:
                    pass
            try:
                chunk = connection.recv(1 << 20)
                if not chunk:
                    break
                received += chunk
                progressed = True
            except blocked:
                pass
            if not progressed:
                writers = [connection] if sent < len(payload) else []
                readable, writable, _ = select.select([connection], writers, [], timeout)
                if not readable and not writable:
                    raise TimeoutError(f"no progress: sent {sent}, received {len(received)} of {len(payload)}")
    finally:
        connection.setblocking(True)
    return bytes(received)


