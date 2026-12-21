# rattle-tls

TLS 1.3 for programs in Rattle, server and client, over any byte stream. [rustls](https://github.com/rustls/rustls) does
the TLS and AWS-LC the cryptography. This library is the thin part around them: it moves bytes and keeps the states apart.

**Don't protect real traffic with it yet.** It is new, and nobody has reviewed it. The reasons for the design are in
`C:\Users\bit\Claude\rattle-tls\RESEARCH.md`.

- **`Acceptor` and `Connector`** hold the settings: certificates and keys as PEM text, the roots to trust, and the names
  for ALPN. A server can also ask for client certificates (`Clients::Known` or `Clients::Asked`), with revocation lists.
- **`TlsStream<T>`** is a `Transport` over another `Transport`. `protocol()` tells what ALPN chose, and `peer()` who the
  other side is.
- **A handshake and a read wait as long as the peer likes.** Give them a limit of time.
- **Give the program room for foreign code:** `foreign_stack = 1048576`. A program lists `axioms = ["rattle_tls"]`.

## What is proved

- No count from rustls or the socket is used before it is checked, so no index goes wrong and nothing here panics on it.
- A read gives 0 only if the state is `Ended`. The end of the socket's bytes alone never leads there.
- After a failure, a read or write gives nothing but an error.
- A stream comes out of the handshake only as `Open`. Until then, its protocol and peer are empty.

**Not proved:** that rustls is right, that a call makes progress, and that the settings reach rustls as written. The
imports in `tls/src/engine.rt` are assumed not to panic, and to use no memory but what they are given. `engine/engine.rs`
is ordinary safe Rust, so it needs reading and tests.

## Trying it

| Command | What it does |
|---|---|
| `bazel build //tls:rattle_tls` | A verdict for the library |
| `bazel build //examples/client:client.proved` | A verdict for a program, which prints the axioms |
| `bazel build //examples/...` and `./tests/run.py` | `curl`, Java, good and bad certificates, cut and changed bytes |
| `./mutants.py` | Breaks the code in one place at a time. The proofs must refuse each version |
| `./tools/advisories.py` | Asks OSV for known holes in the pinned crates |

The other folders are experiments: `field`, `p384`, `chacha`, `foreign`, `bench` and `timing` asked how hard our own
cryptography would be. Nothing uses them.
