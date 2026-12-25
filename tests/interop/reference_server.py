# SPDX-License-Identifier: MPL-2.0
"""Run the reference SniTun server on free loopback ports.

The interoperability tests start this file as a separate process. It imports
the `snitun` package, which is GPL software; nothing of that package is part
of this repository or of anything built from it (see PROVENANCE.md).

It prints one JSON line with the ports and then serves until it is killed.
"""

import argparse
import asyncio
import json
import sys

from snitun.server import listener_peer
from snitun.server.listener_peer import PeerListener
from snitun.server.listener_sni import SNIProxy
from snitun.server.peer_manager import PeerManager


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fernet-key", required=True)
    parser.add_argument(
        "--check-valid-seconds",
        type=int,
        help="how often the server re-checks a token's expiry (its default is hours)",
    )
    args = parser.parse_args()
    if args.check_valid_seconds:
        listener_peer.CHECK_VALID_EXPIRE = args.check_valid_seconds

    peers = PeerManager([args.fernet_key])
    peer_listener = PeerListener(peers)
    sni_proxy = SNIProxy(peers)

    peer_server = await asyncio.start_server(peer_listener.handle_connection, host="127.0.0.1", port=0)
    sni_server = await asyncio.start_server(sni_proxy.handle_connection, host="127.0.0.1", port=0)
    try:
        sni_server_v6 = await asyncio.start_server(sni_proxy.handle_connection, host="::1", port=0)
        sni_port_v6 = sni_server_v6.sockets[0].getsockname()[1]
    except OSError:
        sni_port_v6 = None

    ports = {
        "peer_port": peer_server.sockets[0].getsockname()[1],
        "sni_port": sni_server.sockets[0].getsockname()[1],
        "sni_port_v6": sni_port_v6,
    }
    sys.stdout.write(json.dumps(ports) + "\n")
    sys.stdout.flush()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
