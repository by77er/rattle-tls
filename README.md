# rattle-tls

Experiments that asked how hard TLS would be in Rattle. **Nothing here is
fit to protect anything.** The findings are in `C:\Users\bit\Claude\rattle-tls\RESEARCH.md`.

| Folder | What it is |
|---|---|
| `field` | Multiplication modulo 2^255 - 19, for X25519 |
| `p384` | Montgomery multiplication modulo P-384's prime |
| `chacha` | ChaCha20 against RFC 8439: one block, eight at once (`src/wide.rt`), and a whole stream |
| `foreign` | OpenSSL's ChaCha20-Poly1305 behind contracts, which the verdict takes as axioms |
| `wrapped` | A small HTTPS server in Rattle that has rustls (with AWS-LC) do the TLS |
| `bench` | How fast the first three are |
| `timing` | Small functions whose machine code shows what the compiler does to branches and to cleared keys |

- `bazel build //chacha:chacha20` gives a verdict. `./dev.sh chacha:chacha20 field:field25519` runs quick trials.
- `./mutants.py` breaks the code in 13 places and checks that the proofs refuse each one.
- `wrapped/test.sh` makes a certificate in `/tmp/tls-test`, starts the server, and talks to it with `curl` and OpenSSL.
