# rattle-tls

TLS 1.3 for programs in Rattle, server and client, over any byte stream. [rustls](https://github.com/rustls/rustls) does
the TLS and AWS-LC the cryptography. This library is the thin part around them: it moves bytes and keeps the states apart.

**Don't protect real traffic with it yet.** It is new. An AI has reviewed `tls/engine/engine.rs` and
`tls/src/engine.rt`, and what it found is fixed, but no person has reviewed anything here. The reasons for the design are in
`C:\Users\bit\Claude\rattle-tls\RESEARCH.md`.

- **`Acceptor` and `Connector`** hold the settings: certificates and keys as PEM text, the roots to trust, and the names
  for ALPN. A server can also ask for client certificates (`Clients::Known` or `Clients::Asked`), with revocation lists.
- **`TlsStream<T>`** is a `Transport` (from `rattle-transport`, as in our HTTP/2) over another `Transport`. `protocol()` tells what ALPN chose, and `peer()` gives the
  other side's own certificate.
- **Limits of time are the caller's**, since the library knows no runtime. `examples/server` has all three:
  - the runtime's own timeout around `accept` or `connect`, for the whole handshake
  - `Limited` between the socket and TLS, which ends a connection on which no byte moves, or a write that is stuck
  - a count of the connections
- **Limits of work are built in:** a handshake may take 256 KiB, and a poll goes to the socket at most 64 times before
  other tasks have their turn.
- **Give the program room for foreign code:** `foreign_stack = 1048576`. A program lists `axioms = ["rattle_tls"]`.

## What is proved

- No count from rustls or the socket is used before it is checked, so no index goes wrong and nothing here panics on it.
- A read gives 0 only if the state is `Ended`. The end of the socket's bytes alone never leads there.
- After a failed read, a read or write gives nothing but an error.
- Each poll ends, whatever the peer sends, if the transport's own polls and the library's calls do.
- A stream comes out of the handshake only as `Open`. Until then, its protocol and peer are empty.

**Not proved:** that rustls is right, that a connection ever gets anywhere, and that the settings reach rustls as written. The
imports in `tls/src/engine.rt` are assumed to return without a panic, and to use no memory but what they are given. `engine/engine.rs`
is ordinary safe Rust, so it needs reading and tests.

**Good to know:** keys aren't wiped from memory after use. A failed private key or list never shows up in an error's text.

## Trying it

| Command | What it does |
|---|---|
| `bazel build //tls:rattle_tls` | A verdict for the library |
| `bazel build //examples/client:client.proved` | A verdict for a program, which prints the axioms |
| `bazel build //examples/...` and `./tests/run.py` | `curl`, Java, good and bad certificates, cut and changed bytes |
| `./tests/browsers.py` | Chrome, Firefox and Java 27, each in its own folder with a new profile |
| `./tests/hostile.py` | Thousands of slow clients, clients that take nothing, key updates, 4 GiB, many handshakes |
| `./mutants.py` | Breaks the code in one place at a time. The proofs must refuse each version |
| `./tools/advisories.py` | Asks OSV for known holes in the pinned crates. A cron job in WSL runs it daily, and writes to `C:\Users\bit\Claude\rattle-tls\advisories`: `report.txt`, and `LOOK-HERE.txt` if somebody has to act |
| `./tools/update.sh` | Moves to the newest versions, then builds, proves and tests. It commits and deploys nothing |

The other folders are experiments: `field`, `p384`, `chacha`, `foreign`, `bench` and `timing` asked how hard our own
cryptography would be. Nothing uses them.
