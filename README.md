# rattle-tls

TLS 1.3 for programs in Rattle, server and client, over any byte stream. [rustls](https://github.com/rustls/rustls) does
the TLS and AWS-LC the cryptography. This library is the thin part around them: it moves bytes and keeps the states apart.

**Don't protect real traffic with it.** This is a research project, unofficial and not affiliated with or endorsed by
Anthropic. Rattle itself is a research preview. An AI has reviewed `tls/engine/engine.rs` and `tls/src/engine.rt`, and
what it found is fixed, but no person has reviewed anything here. Why it is built this way, and what was checked, is in
[RESEARCH.md](RESEARCH.md).

**Documentation:** [`rattle_tls`](https://by77er.github.io/rattle-doc/rattle_tls/0.1.0/rattle_tls/), made by [rattle-doc](https://github.com/by77er/rattle-doc): each item's contract and whether it is proved.

```rust
use rattle_tls::{Acceptor, Clients, Connector};

// A server. `socket` is any `Transport`, such as a TCP connection of your runtime.
let acceptor = Acceptor::new(&chain_pem, &key_pem, Clients::Unknown, &[b"h2", b"http/1.1"])?;
let mut stream = acceptor.accept(socket).await?;
let count = poll_fn(|context| stream.read(context, &mut buffer)).await?;

// A client that trusts the system's roots and has no certificate of its own.
let connector = Connector::new(&[], &[], &[], &[b"h2"])?;
let stream = connector.connect("example.com", socket).await?;
assert_eq!(stream.protocol(), b"h2");
```

A program that uses it names it in its `rattle_binary`: `axioms = ["rattle_tls"]`, and `foreign_stack = 1048576`.

- **`Acceptor` and `Connector`** hold the settings: certificates and keys as PEM text, the roots to trust, and the names
  for ALPN. A server can also ask for client certificates (`Clients::Known` or `Clients::Asked`), with revocation lists.
  `Acceptor::with_names` also takes certificates for names that clients ask for by SNI; other clients get the default.
- **`TlsStream<T>`** is a `Transport` (from `rattle-transport`, as in our HTTP/2) over another `Transport`. `protocol()` tells what ALPN chose, and `peer()` gives the
  other side's own certificate.
- **SPIFFE:** `Clients::Workloads` and `WorkloadConnector` check peers by their SPIFFE IDs, each against the roots of its
  own trust domain. [More below](#workloads-spiffe).
- **Limits of time are the caller's**, since the library knows no runtime. `examples/server` has all three:
  - the runtime's own timeout around `accept` or `connect`, for the whole handshake
  - `Limited` between the socket and TLS, which ends a connection on which no byte moves, or a write that is stuck.
    It takes a `Clock` from `rattle-transport`, the same as HTTP/2's idle limit
  - a count of the connections
- **Limits of work are built in:** a handshake may take 256 KiB, and a poll goes to the socket at most 64 times before
  other tasks have their turn.

## Workloads (SPIFFE)

A workload shows who it is by an X.509-SVID, a certificate with one [SPIFFE ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md).

```rust
use rattle_tls::{Acceptor, Clients, Expected, TrustDomain, WorkloadConnector};

let domains = [
    TrustDomain { name: "example.org", roots: &example_pem },
    TrustDomain { name: "partner.example", roots: &partner_pem },
];

// A server whose clients are workloads of these two domains.
let acceptor = Acceptor::new(&chain_pem, &key_pem, Clients::Workloads(&domains), &[b"h2"])?;
let stream = acceptor.accept(socket).await?;
let id = stream.id().unwrap(); // id.as_str(), id.trust_domain() and id.path()

// A client that looks for one workload, or for `Expected::AnyOf("example.org")`.
let connector = WorkloadConnector::new(&domains, &chain_pem, &key_pem, &[b"h2"])?;
let stream = connector.connect(Expected::Exactly("spiffe://example.org/billing/api"), socket).await?;
```

- **Each domain speaks only for itself.** If `partner.example`'s authority issues an ID in `example.org`, it is refused.
- **What the workload may do is up to your program.** The library tells only who it is.
- **A client finds out who the server is before it shows its own certificate.** It gives no name by SNI.
- **Who is refused gets no alert**, if only the ID was wrong: the connection just ends. The error on our side says why.
- **Strict on purpose:** an ID with capitals in its scheme or trust domain, or of more than 2048 bytes, is refused.
- **Not here:** fetching certificates from a SPIRE agent (the Workload API), changing them while the program runs, SPIFFE
  bundles as JSON, revocation lists, and servers that let some clients in without an ID.
- `@rattle_tls//spiffe:rattle_spiffe` has the IDs and the certificate's parser on their own, with no foreign code.

## What is proved

- No count from rustls or the socket is used before it is checked, so no index goes wrong and nothing here panics on it.
- A read gives 0 only if the state is `Ended`. The end of the socket's bytes alone never leads there.
- After a failed read, a read or write gives nothing but an error.
- Each poll of a `TlsStream` ends, whatever the peer sends, if the transport's own polls and the library's calls do.
  `Limited`'s do if the clock's alarms do.
- A stream comes out of the handshake only as `Open`. Until then, its protocol and peer are empty.

For workloads:

- `Id::new` takes a text exactly if it is a workload's ID by the standard's rules, as `spiffe/specs/Id.antt` states them.
- An ID that a stream gives is the only URI name in that stream's own `peer()` certificate, which doesn't say that it is
  an authority's. `spiffe/specs/Der.antt` states what bytes such a certificate is, and at most one ID fits any bytes.
- **The roots that the library is asked about belong to the domain in that ID**, and it is asked about those same bytes.
  One Rattle value holds a domain's name with its roots, so they can't be mixed up later.
- A stream from `Clients::Workloads` has an ID of one of the domains. One from `WorkloadConnector` has the expected ID.

The proofs can't see that the library is really asked: that is in `ask` in `tls/src/spiffe.rt`, the only place that makes a
`Vouched`, and short enough to read. The tests fail without it.

What rests on rustls and `engine.rs` there: that the chain really ends in the roots it was asked about, that the peer has the
certificate's key, and that the handshake gives the peer's own certificate. That a client's certificate isn't sent
to a wrong server is tested and not proved.

**Not proved:** that rustls is right, that a connection ever gets anywhere, and that the settings reach rustls as written. The
imports in `tls/src/engine.rt` are assumed to return without a panic, and to use no memory but what they are given. `engine/engine.rs`
is ordinary safe Rust, so it needs reading and tests.

**Good to know:** keys aren't wiped from memory after use. A failed private key or list never shows up in an error's text.

## Building

It needs Bazel, Python 3, and [Rattle](https://github.com/anthropics/rattle) at commit `3237c1496`, built as its README
says, in `../ext/rattle/rattle`. `rattle-transport`, and for the examples `rattle-async` and `rattle-h2`, come from GitHub
at the commits in `MODULE.bazel`. The tests also need `curl`, `openssl` and Java 21. `tests/browsers.py` takes Chrome,
Firefox, Java 27 and NSS's tools from a folder that its first lines describe.

## Trying it

| Command | What it does |
|---|---|
| `bazel build //tls:rattle_tls` | A verdict for the library |
| `bazel build //examples/client:client.proved` | A verdict for a program, which prints the axioms |
| `bazel build //examples/...` and `./tests/run.py` | `curl`, Java, good and bad certificates, cut and changed bytes |
| `./tests/workloads.py` | SPIFFE: good and bad certificates of two trust domains, changed bytes, and OpenSSL's server |
| `./tests/browsers.py` | Chrome, Firefox and Java 27, each in its own folder with a new profile |
| `./tests/hostile.py` | Thousands of slow clients, clients that take nothing, key updates, 4 GiB, many handshakes |
| `./mutants.py` | Breaks the code in one place at a time. The proofs must refuse each version |
| `./tools/advisories.py [--into FOLDER]` | Asks OSV for known holes in the pinned crates. With `--into`, from cron every hour, it checks once a day and writes `report.txt`, and `LOOK-HERE.txt` if somebody has to act |
| `./tools/update.sh` | Moves to the newest versions, then builds, proves and tests. It commits and deploys nothing |

`experiments/` asked how hard our own cryptography would be: `field`, `p384` and `chacha` are proved, `foreign`, `bench` and
`timing` measure. Nothing uses them.

## Versioning

Releases follow [semantic versioning](https://semver.org): the version is in `MODULE.bazel`, and each release has a tag
`vX.Y.Z` and a GitHub release. While the version is 0.x, a minor release (0.1 → 0.2) may break what uses it, and a patch
release (0.1.0 → 0.1.1) only fixes. The public API is the public items of `@rattle_tls//tls:rattle_tls` and
`@rattle_tls//spiffe:rattle_spiffe`, the contracts on those items, and the labels of those targets. A contract that asks more of its caller, or promises less, is a
breaking change. Examples, tests and tools may change in any release. `experiments/` is not part of it, nor is the Rust
crate `engine` inside `//tls`.

## Licence

Apache-2.0, as Rattle. A program built with this library also contains rustls, rustls-webpki and rustls-native-certs
(Apache-2.0, ISC or MIT) and AWS-LC (Apache-2.0 and ISC, with parts under the OpenSSL and SSLeay licences). A binary that
you distribute must carry their notices too.
