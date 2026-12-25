# TLS for the Rattle stack

21 December 2026. What we chose for TLS in the Rattle stack, why, and what has been checked.

## The answer

**Use rustls, with AWS-LC for the cryptography, behind a thin wrapper of ours.** It exists, works, and has passed the checks below.

- **It is server and client, with TLS 1.3, ALPN and client certificates.** Chrome 159, Firefox 162, Java 27, Java 21 and `curl` all used our HTTP/2 server over it, with quantum-safe key exchange where they offer it.
- **It is optional.** Only a program that links it gets foreign code. All others keep the full verdict.
- **An AI reviewer found 12 defects, two of them serious.** One quoted a private key in an error message, and one silently turned revocation off. Eleven are fixed. The twelfth is that keys aren't wiped from memory after use, which the README states. No person has reviewed it.
- **"Audited" needs a caveat.** rustls's only published audit is from 2020, and I found none for AWS-LC. OpenSSL has a newer one, from 2023, but of its cryptography part only.
- **Don't protect real traffic with it yet.** Put a standard proxy, such as Envoy, in front for that. "Before real use" lists what is still missing.

**Why not our own:** nobody here could check it. Rattle can't prove today that secrets don't leak through timing, or that old keys are erased. And TLS keeps changing: this month alone, P-256 is being phased out and quantum-safe key exchange has become the advice [1]. The appendix has what I learned about the effort.

## Which library

| | Published audit | Holes in 2025 and 2026 | Fixes | No sockets needed | Bazel |
|---|---|---|---|---|---|
| **rustls** 0.23 | Cure53, 2020: 4 minor findings | 5, worst medium, no memory errors. 5 more in its certificate checker | Lines under 2 years old | Yes | Through `rules_rust` |
| OpenSSL 3.5 | Trail of Bits, 2023: 23 findings, not of the TLS part | 85 in all versions, 4 high in 2026, some memory errors | Until April 2030 | Yes | Current module |
| AWS-LC alone | None found | 6, 3 high | Rolling; long-term 4.x until about 2030 | Yes | Module, 7 versions behind |
| BoringSSL | None found | 1 found, low | Newest only | Yes | Official module |
| s2n-tls | Claimed, not published | 3, worst medium | No stated period | Yes | None found |

- **rustls wins** because it is safe Rust, had no memory errors, and does no input or output of its own. All its licences are permissive.
- **AWS-LC under it is C and assembly.** It could still have memory errors. Much of its arithmetic is proved, including that its timing doesn't depend on secrets. The other choice, `ring`, has no quantum-safe key exchange, and rustls is dropping it.
- **OpenSSL is the fallback.** It has the longest promise of support. But its wrapper would be C, where our own mistakes could corrupt memory.
- **BoringSSL's makers advise others not to depend on it.**
- **A risk with rustls:** version 0.24 is late and will change the interface. By its written rule, 0.23 may get no more fixes after that, so expect a small port in 2027.

## What was built

- `engine.rs`: 241 lines of safe Rust. It turns bytes into bytes, and catches the library's panics.
- The Rattle part: about 730 lines, with 52 lines of invariants. It owns the buffers and the states, and the limits below.
- The foreign code in a program is about 11 MB, before stripping.

**The interface with HTTP/2 is agreed.** Both use `Transport` from a small shared crate, `rattle-transport`, which our HTTP/2 library uses too. It has four methods: read, write, flush and close.
- A TLS stream is such a transport over another one. The handshake comes first, and gives the protocol that ALPN chose and the peer's own certificate.
- HTTP/2 needs to know nothing of certificates. The application hands the identity to its handlers.
- After a failed write, reading goes on, so that a client can learn why the server refused it. HTTP/2 does this too, but hasn't tested it yet.

**Limits.** The library knows no runtime, as is usual in Rust, so time comes from the caller.
- **In the library:** a handshake may take 256 KiB, and a poll goes to the socket at most 64 times before other tasks get their turn. It's proved that each poll ends.
- **`Limited`,** a small wrapper around the socket, ends a connection on which no byte moves for a set time, and a write that is stuck. It takes the same `Clock` as HTTP/2, from `rattle-transport`, which the caller's runtime implements.
- **In the server:** a time for the whole handshake, which the runtime's own timeout gives, and a count of connections. The example has both.
- **A request that is still being worked on** is cut off too, if no byte moves for the whole time. HTTP/2 has no pings yet, so the example allows two minutes.

## Tests

**All pass: 60 in all.**
- **Browsers:** Chrome 159 and Firefox 162, each with a new profile in a folder of its own that alone trusts the test authority. Both got HTTP/2 with TLS 1.3 and X25519MLKEM768. Firefox also passed with a client certificate. Both refused a server they don't trust.
- **One rough edge:** where our server refuses a browser's certificate, or the lack of one, Chrome sometimes shows only "socket not connected", and Firefox shows no page at all. OpenSSL and `curl` get the right alert every time, so the alert does go out. Firefox tries again about a dozen times before it gives up.
- **Java 27** also passed with quantum-safe key exchange alone, and Java 21 without it. `curl` did HTTP/2, HTTP/1.1, 16 MiB down, and 3 MB up and back.
- **Refused:** TLS 1.2, a wrong name, an unknown authority, and client certificates that are missing, revoked, expired, for another purpose, from a stranger, or under an authority that was revoked.
- **Bad settings are refused**, and a broken key isn't quoted: a key with no line breaks, a revocation file in the wrong format or empty, and two lists by one authority.
- **Slow and hostile clients:**
  - 2,000 slow clients were all cut off within 7 seconds, while 50 good ones got their answers. They cost about 21 kB each.
  - A client that stopped taking an answer was cut off after 3 seconds.
  - 200 key updates in a row were refused, and 10 were fine.
  - One connection too many was closed at once.
  - A huge handshake message and random bytes did no harm.
- **Long runs:** 4 GiB over one connection at 0.9 to 1.3 GB/s, and 7,433 handshakes in 44 seconds. Memory didn't grow, and no socket stayed open.
- **Altered bytes:** one changed bit at 300 places never gave a good answer. In one case both sides waited, which the time limit now ends.

**Not tested:** Cloudflare, Safari, ML-DSA certificates, and runs over days.

## What linking it does to the guarantees

The verdict turns conditional. It says that the program keeps its contracts *if* 16 listed assumptions hold. Ours say that a call into the library returns without a panic, gives a valid value, and touches no memory but what it was given. Those hold only with Rust's normal panics and enough stack for foreign code, which the README asks for. The verdict also says "No theorem covers the executable", because foreign code shares the process.

**Still proved, under those assumptions:**
- No count from the library or the socket is used unchecked.
- "The peer said that this was all" is never reported just because the bytes stopped. So an attacker can't cut an answer short unnoticed.
- After a failed read, a read or write gives only errors.
- A stream leaves the handshake only when the library calls it done. Before that it holds no identity.
- Each poll ends, if the socket's own calls do.
- Whatever the async runtime, HTTP/2 and gRPC prove about themselves.

I broke the wrapper in 14 places, and the proofs refused each one.

**Not proved:** that rustls and AWS-LC are right, that our Rust passes the settings on correctly, and that a connection ever gets anywhere. The time limits cover the last.

## Client certificates (mutual TLS)

TLS has them built in, and rustls supports them, so they already work. They are off unless a server asks.

- **Server:** it asks for a certificate, checks its chain, and checks that the client signed with its key. A setting makes it required or optional. rustls sends the right alerts.
- **Client:** it sends its certificate and signs. In TLS 1.3 it can finish before the server has refused it, so a refusal shows up at the first read.
- **What is shared:** nearly all chain checking. Two things differ. The purpose must be "client", though a certificate that states no purpose passes. And **no name is checked**: the server learns who it is, and the application decides what they may do.
- **Reaching the application:** the stream gives the client's own certificate, and only that one. Others that a client sends may have no part in the checked chain. HTTP/2 passes nothing on: the application gives the value to its handlers, and the service framework may get a place for it later.
- **Taking a certificate back:** for a small private group, keep a list of allowed certificates in the application and remove a line. Use your own authority, and certificates that last about 90 days. Revocation lists work too. Each authority on the way needs a current one, and a missing or out-of-date list locks its clients out.

## Workloads (SPIFFE)

25 December 2026. `Clients::Workloads` and `WorkloadConnector` follow [SPIFFE-ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) and [X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md).

**The danger is mixing up domains.** With several trust domains, a chain that ends in any known root says little: the authority of one could issue an ID in another. So the ID in the certificate has to choose the roots.

1. **In the handshake,** rustls checks the chain against the roots of all domains together, and the peer's signature. A stranger gets the usual alert.
2. **Then Rattle reads the certificate itself,** finds the ID, and compares it with what is expected. The code that reads it is proved against a description of the bytes.
3. **Then it asks the shim about those same bytes** and the roots of the ID's own domain only. The shim compares them with the peer's certificate and has `rustls-webpki` check the chain again.

- **The chain is checked twice,** which costs a few signature checks for each connection. In return, the choice of roots is in proved code, and the shim has no part in it. A verifier of ours inside rustls could do it once, and could give an alert.
- **A client does 2 and 3 before its last flight,** so a wrong server never gets its certificate. The tests see this from the server's side.
- **The shim grew by about 110 lines.** One part needs care: a client's verifier that checks no name, used only by `WorkloadConnector`.
- **By the standard, a verifier must refuse** more than one URI name, `cA`, `keyCertSign`, `cRLSign`, another scheme and an empty path. All of these are proved here. rustls ignores the key usage.
- **Stricter than others:** extensions and lengths must be exact DER, and the certificate can't have unique IDs. rustls refuses those too.
- **Parts that aren't looked into,** such as the key and the dates, are rustls's to check. The parser alone can find an ID in a certificate that is broken there.

**What the Workload API would take:** a gRPC client over a Unix socket for `FetchX509SVID`, which streams new certificates and bundles, and settings that can be exchanged while connections go on. `rattle-grpc` can do the first. For the second, a program can make a new `Acceptor` from time to time, and swap it in for new connections.

**Cloudflare's "Authenticated Origin Pulls"** makes Cloudflare show a client certificate to your server. It is on every plan, including Free. It needs the encryption mode Full or stricter.
- The simple form uses one certificate for all of Cloudflare's customers. It proves "this is Cloudflare", not "this is my site". Upload your own certificate for that, and trust only its authority.
- It has no effect through Cloudflare Tunnel, which already proves who it is. With Envoy in front, Envoy would do the check.

## Keeping it up to date

- **Noticing:** `tools/advisories.py` asks the public database OSV about the 41 pinned crates, and crates.io for newer versions. Today it finds no holes. For an older rustls it finds 5, so it does detect them.
- **Daily:** `tools/advisories.py --into FOLDER` can run every hour from cron, and checks once a day. It only writes `report.txt` in that folder. **`LOOK-HERE.txt` appears there only if somebody has to act:** after a hole, or after three days without a good check. It never updates anything by itself.
- **Updating:** `tools/update.sh` moves to the newest rustls of the same line, and chooses all other crates anew. Then it builds, proves, and runs the tests and the browsers. It commits and deploys nothing. I haven't run it against a real new version yet, since there is none.
- **Deploying:** everything is linked into the program, so an update of the operating system doesn't fix it. A new program must be deployed.

## Before real use

1. A person reviews `engine.rs` and `engine.rt`, about 300 lines together.
2. A test through Cloudflare.
3. HTTP/2's flush, close and reading after a failed write, tested, and the example's adapter removed.
4. Somebody who can deploy a fix the same day.

Until then it's fine for local tests and private experiments.

## Appendix: the effort of our own TLS

- **It would be about 5 to 10 times `rattle-h2`**, by my estimate, before any review by people.
- Three pieces were proved within minutes each: multiplication for X25519 (49 lines of code, 30 of proof) and for P-384 (75 and 110), and ChaCha20 against its RFC (154 and 293). All 13 broken versions were refused.
- Eight ChaCha20 blocks at once reached about 1.3 GB/s without authentication. OpenSSL did 1.2 to 1.8 with it, in the same minute.
- In my tests, the compiler turned one choice between secrets into a jump, and deleted a line that cleared a key.
- The hardest parts were not tried: certificates, whole signatures, and the quantum-safe ML-KEM and ML-DSA.
- I found no verified TLS 1.3 library that is ready for real use. The closest, written by AI in F\*, has over 130,000 lines and says that it isn't [2].

## Sources

1. https://blog.cloudflare.com/pq-your-domain/ and https://words.filippo.io/nsa-advisory/
2. https://fstar-lang.org/tutorial/book/agentic/agentic_tls.html
3. rustls: https://cure53.de/pentest-report_rustls.pdf , https://rustsec.org/packages/rustls.html and its `SECURITY.md`
4. OpenSSL: https://trailofbits.com/library/openssl/ , https://openssl-library.org/news/vulnerabilities/ and https://openssl-library.org/policies/releasestrat/
5. AWS-LC, s2n-tls and BoringSSL: the advisories, `SECURITY.md` and `README.md` of each on GitHub
6. https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/
7. Rattle's `docs/THREAT_MODEL_DETAILS.md` and `compiler/backend/abi/ffi/README.md`
