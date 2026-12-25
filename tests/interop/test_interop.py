# SPDX-License-Identifier: MPL-2.0
"""The client against the reference Python server, through real sockets.

An end user's TLS connection enters the server's SNI port, travels through the
tunnel to `snitun_forward`, and from there to a TLS echo server. The TLS
handshake and every byte therefore cross the multiplexer in both directions.
"""

from __future__ import annotations

import hashlib
import os
import ssl
import threading
import time

import pytest

from conftest import roundtrip

VERSIONS = [0, 1, 2]
MIB = 1024 * 1024


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("size", [1, 1000, 70_000, MIB])
def test_echo(reference, echo, start_tunnel, version, size):
    tunnel = start_tunnel(reference, version=version)
    payload = os.urandom(size)
    with echo.client(reference.sni_port) as connection:
        assert roundtrip(connection, payload) == payload
    assert tunnel.output.wait_for("channel") == "channel 127.0.0.1"
    assert tunnel.process.poll() is None


@pytest.mark.parametrize("version", VERSIONS)
def test_echo_64_mib(reference, echo, start_tunnel, version):
    tunnel = start_tunnel(reference, version=version)
    payload = os.urandom(MIB) * 64
    with echo.client(reference.sni_port) as connection:
        received = roundtrip(connection, payload, timeout=60)
    assert len(received) == len(payload)
    assert hashlib.sha256(received).digest() == hashlib.sha256(payload).digest()
    assert tunnel.process.poll() is None


@pytest.mark.parametrize("version", [1, 2])
def test_several_connections_one_after_another_reuse_the_tunnel(reference, echo, start_tunnel, version):
    start_tunnel(reference, version=version)
    for n in range(20):
        payload = os.urandom(3000 + n)
        with echo.client(reference.sni_port) as connection:
            assert roundtrip(connection, payload) == payload
    assert echo.connections == 20


@pytest.mark.parametrize("version", VERSIONS)
def test_200_channels_at_once(reference, echo, start_tunnel, version):
    tunnel = start_tunnel(reference, version=version)
    connections = [echo.client(reference.sni_port) for _ in range(200)]
    try:
        payloads = [os.urandom(2000 + n) for n in range(len(connections))]
        results: list[bytes | None] = [None] * len(connections)

        def run(n: int) -> None:
            results[n] = roundtrip(connections[n], payloads[n])

        threads = [threading.Thread(target=run, args=(n,)) for n in range(len(connections))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        assert results == payloads
    finally:
        for connection in connections:
            connection.close()
    assert tunnel.process.poll() is None


@pytest.mark.parametrize("version", [1, 2])
def test_slow_target_is_held_back_by_pause(reference, echo, start_tunnel, version):
    # The target reads about 4 MiB/s, far slower than the tunnel delivers. The
    # client asks the server to pause. Version 1 runs with a budget of 4 MiB
    # for what still arrives after that, so the channel survives only because
    # the server stops; version 2 runs with the default.
    tunnel = start_tunnel(reference, version=version, channel_input_limit=4 * MIB if version == 1 else None)
    echo.read_delay = 0.015
    payload = os.urandom(MIB) * 12
    with echo.client(reference.sni_port) as connection:
        received = roundtrip(connection, payload, timeout=60)
    assert hashlib.sha256(received).digest() == hashlib.sha256(payload).digest()
    assert tunnel.process.poll() is None


def test_slow_target_on_v0_loses_the_channel_not_the_tunnel(reference, echo, start_tunnel):
    # Version 0 has no pause, so the server keeps sending. The client's budget
    # (set to 8 MiB here; 256 MiB by default on this version) closes that one channel.
    tunnel = start_tunnel(reference, version=0, channel_input_limit=8 * MIB)
    echo.read_delay = 0.05
    payload = os.urandom(MIB) * 48
    with echo.client(reference.sni_port, timeout=60) as connection:
        try:
            received = roundtrip(connection, payload)
        except (OSError, ssl.SSLError):
            received = b""
        assert len(received) < len(payload)
    echo.read_delay = 0.0
    assert tunnel.process.poll() is None
    with echo.client(reference.sni_port) as connection:
        assert roundtrip(connection, b"still up") == b"still up"


def test_overflow_makes_the_forwarder_drop_its_backlog(reference, echo, start_tunnel):
    # The target reads nothing, and version 0 cannot stop the server, so the
    # forwarder queues the upload until the client closes the channel for
    # overflow at 32 MiB. The limit bounds memory only if the forwarder then
    # drops that queue and closes the target, instead of keeping both until the
    # target reads.
    limit = 32 * MIB
    tunnel = start_tunnel(reference, version=0, channel_input_limit=limit)
    echo.stalled = True
    payload = os.urandom(MIB) * 64
    with echo.client(reference.sni_port, timeout=60) as connection:
        try:
            received = roundtrip(connection, payload)
        except (OSError, ssl.SSLError):
            received = b""
        assert len(received) < len(payload)
    # The target wakes up. What it still gets is what was in the socket buffers
    # when the forwarder closed, far less than the queue the forwarder held.
    echo.resume.set()
    assert echo.drained.get(timeout=30) < limit - 8 * MIB
    assert tunnel.process.poll() is None


@pytest.mark.parametrize("version", VERSIONS)
def test_server_gone_ends_the_tunnel(reference, echo, start_tunnel, version):
    tunnel = start_tunnel(reference, version=version)
    with echo.client(reference.sni_port) as connection:
        assert roundtrip(connection, b"x") == b"x"
        reference.stop()
        assert tunnel.output.wait_for("disconnected") == "disconnected: connection to the server was lost"
    assert tunnel.process.wait(timeout=5) == 1


@pytest.mark.parametrize("version", [1, 2])
def test_second_client_for_the_hostname_replaces_the_first(reference, echo, start_tunnel, version):
    first = start_tunnel(reference, version=version)
    second = start_tunnel(reference, version=version)
    assert first.output.wait_for("disconnected") == "disconnected: connection to the server was lost"
    with echo.client(reference.sni_port) as connection:
        assert roundtrip(connection, b"second") == b"second"
    assert second.output.wait_for("channel")
    assert second.process.poll() is None


def test_expired_token_is_dropped_at_the_servers_next_check(start_reference, echo, start_tunnel):
    reference = start_reference(check_valid_seconds=1)
    tunnel = start_tunnel(reference, version=2, token_options={"valid_for": 2})
    started = time.monotonic()
    assert tunnel.output.wait_for("disconnected") == "disconnected: connection to the server was lost"
    assert time.monotonic() - started < 8


def test_token_the_server_cannot_read_is_rejected(reference, echo, start_tunnel):
    tunnel = start_tunnel(reference, version=1, connected=False, token=b"gA" + b"A" * 150)
    assert tunnel.output.wait_for("disconnected") == "disconnected: server closed the connection during the handshake"
    assert tunnel.process.wait(timeout=5) == 1


def test_wrong_key_is_dropped_after_the_answer(reference, echo, start_tunnel):
    # The protocol has no "accepted" message: the answer is written, then the
    # server closes.
    tunnel = start_tunnel(reference, version=1, connected=False, key=os.urandom(32))
    tunnel.output.wait_for("disconnected")
    assert tunnel.process.wait(timeout=5) == 1


def test_ipv6_caller(reference, echo, start_tunnel):
    if reference.sni_port_v6 is None:
        pytest.skip("no IPv6 loopback")
    tunnel = start_tunnel(reference, version=2)
    with echo.client(reference.sni_port_v6, host="::1") as connection:
        assert roundtrip(connection, b"six") == b"six"
    assert tunnel.output.wait_for("channel") == "channel ::1"


def test_ipv6_caller_before_v2_is_refused(reference, echo, start_tunnel):
    # Versions 0 and 1 cannot carry an IPv6 address; the reference server sends
    # the unspecified address instead, and the client refuses that channel.
    if reference.sni_port_v6 is None:
        pytest.skip("no IPv6 loopback")
    tunnel = start_tunnel(reference, version=1)
    with pytest.raises((OSError, ssl.SSLError)):
        with echo.client(reference.sni_port_v6, host="::1") as connection:
            roundtrip(connection, b"six")
    with echo.client(reference.sni_port) as connection:
        assert roundtrip(connection, b"four") == b"four"
    assert tunnel.output.wait_for("channel") == "channel 127.0.0.1"
