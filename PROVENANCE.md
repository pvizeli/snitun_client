# Provenance

snitun_client is licensed under MPL-2.0. The reference implementation of the protocol,
[snitun](https://github.com/NabuCasa/snitun), is licensed under GPL-3.0. This file says
how this library relates to it.

## How the library was written

- It implements the wire protocol: byte layouts, frame types, state rules and timer
  values.
- No file of snitun was translated. The structure differs: a state machine with
  callbacks and no I/O, against asyncio tasks and queues.
- Nothing was copied: no code, comments, error texts, tests, specification prose or
  diagrams.
- The test vectors were generated for this repository with the Python `cryptography`
  package.
- The interoperability tests install snitun from its repository at a pinned commit and
  run it as a separate process (`tests/interop/`). It is part of no build product of this
  repository.

Contributions must keep to these rules.

## Behaviour that the protocol documents do not state

The protocol documents of snitun cover versions 0 and 1. Where they are silent, or where
the reference server behaves differently, the library follows what the reference server
does on the wire. Each row was observed against snitun at commit
`2b4f2bc5d58a4fd88c4e9e1e057fb0e8c2458191`.

| Behaviour | What the library does |
|---|---|
| Protocol version 2 | A `New` frame has a payload of 16 or 32 bytes, encrypted like a header, that starts with the family (`4` or `6`) and the caller's address. |
| IPv6 caller on versions 0 and 1 | The server declares the address `0.0.0.0`. The library refuses every channel with an unspecified address, so such a caller is refused. |
| Token | Sent in one write, as the server reads it with one read. |
| Keepalive | The client pings after 50 s without a ping in flight and gives up when no answer came for 90 s. The server drops a client it has not heard from for longer. |
| Pong | Any `Ping` frame whose extra field starts with `pong` counts as the answer. Any other `Ping` frame is a ping, whatever its extra field holds, and is answered with its own channel ID. |
| `throttling` | Not implemented. The reference client delays its sends by this value; it is not part of the protocol documents. |
| Pause and resume | Sent by the client on versions 1 and 2 only. Data that was already on its way still arrives after a pause, so the client accepts it up to a budget. |

## Where the library is stricter than the reference

It ends the connection on input that the reference tolerates: an unknown frame type, a
control frame with a payload, an empty `Data` frame, a `New` frame for a channel that is
already open, a `New` frame with a wrong size or family, and a payload above 4 MiB.

This is an engineering note, not legal advice.
