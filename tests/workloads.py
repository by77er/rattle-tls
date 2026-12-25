#!/usr/bin/env python3
"""Workloads by their SPIFFE IDs: ./tests/workloads.py. Build `examples/...` first.

It makes authorities of two trust domains, and good and bad certificates of each, whose keys protect nothing."""
import concurrent.futures as futures, os, pathlib, random, re, socket, ssl, subprocess, sys, tempfile, threading, time
root = pathlib.Path(__file__).resolve().parent.parent
here = pathlib.Path(tempfile.mkdtemp(prefix="spiffe-test-"))
server, client, names = (root / f"bazel-bin/examples/{it}/{it}" for it in ("server", "client", "names"))
PORTS = iter(range(18601, 18699))
good = True

def check(name, output, *wanted, refused=()):
    global good
    right = all(it in output for it in wanted) and not any(it in output for it in refused)
    good &= right
    print("ok " if right else "BAD", name, "" if right else f"| {output.strip()[-400:]}", flush=True)

def run(*command, **more):
    done = subprocess.run(list(map(str, command)), capture_output=True, timeout=30, **more)
    return (done.stdout + done.stderr).decode(errors="replace")

def openssl(*command):
    done = subprocess.run(["openssl", *map(str, command)], capture_output=True, cwd=here)
    assert done.returncode == 0, done.stderr.decode()
    return done.stdout

CURVE = "-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes".split()
def authority(name, over=None):
    more = ["-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]
    if over is None:
        openssl("req", "-x509", *CURVE, "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", 30, "-subj", f"/CN={name}", *more)
    else: issue(name, over, None, basic="critical,CA:TRUE", usage="critical,keyCertSign", purposes=None)

LEAF = "critical,digitalSignature"
def issue(name, by, names, basic="critical,CA:FALSE", usage=LEAF, purposes="serverAuth,clientAuth", chain=()):
    """`names` is what goes into subjectAltName, or None for no such extension."""
    openssl("req", *CURVE, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
    lines, alt = [], ""
    for key, value in (("basicConstraints", basic), ("keyUsage", usage), ("extendedKeyUsage", purposes)):
        if value: lines.append(f"{key}={value}")
    if names is not None:
        lines.append("subjectAltName=@alt")
        alt = "\n[alt]\n" + "\n".join(f'{kind}.{n}="{text}"' for n, (kind, text) in enumerate(names))
    (here / f"{name}.ext").write_text("extensions=e\n[e]\n" + "\n".join(lines) + alt + "\n")
    openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{by}.pem", "-CAkey", f"{by}.key", "-CAcreateserial", "-CAserial", f"{name}.srl",
            "-extfile", f"{name}.ext", "-days", 30, "-out", f"{name}.pem")
    openssl("x509", "-in", f"{name}.pem", "-outform", "DER", "-out", f"{name}.der")
    if chain:
        (here / f"{name}.pem").write_text("".join((here / f"{it}.pem").read_text() for it in (name, *chain)))

def uri(*texts): return [("URI", it) for it in texts]
A, B = "spiffe://alpha.example", "spiffe://beta.example"
API, WEB = f"{A}/billing/api", f"{B}/web"
for it in ("alpha", "beta", "web-pki"): authority(it)
authority("middle", "alpha")

GOOD = {  # name: authority, names, other settings, the ID that it has
    "api": ("alpha", uri(API), {}, API),
    "web": ("beta", uri(WEB), {}, WEB),
    "deep": ("middle", uri(f"{A}/deep"), {"chain": ["middle"]}, f"{A}/deep"),
    "dns": ("alpha", [("DNS", "localhost"), ("IP", "127.0.0.1"), ("URI", f"{A}/dns"), ("email", "a@b.example")], {}, f"{A}/dns"),
    "plain": ("alpha", uri(f"{A}/plain"), {"basic": None, "usage": None, "purposes": None}, f"{A}/plain"),
    "says-false": ("alpha", uri(f"{A}/false"), {"basic": "critical,DER:30:03:01:01:00"}, f"{A}/false"),
    "agrees": ("alpha", uri(f"{A}/k"), {"usage": "critical,digitalSignature,keyAgreement"}, f"{A}/k"),
    "marks": ("alpha", uri(f"{A}/A-z_0.9/...//".rstrip("/")), {}, f"{A}/A-z_0.9/..."),
    "longest": ("alpha", uri(A + "/" + "x" * (2047 - len(A))), {}, A + "/" + "x" * (2047 - len(A))),
}
CLAIMS = {  # These have a good ID, and the wrong authority for it.
    "false-web": ("alpha", uri(WEB), {}), "false-api": ("beta", uri(API), {}),
    "false-deep": ("middle", uri(WEB), {"chain": ["middle"]}),
    "helped": ("alpha", uri(WEB), {"chain": ["alpha", "beta"]}),
    "stranger": ("alpha", uri("spiffe://gamma.example/x"), {}),
    "below": ("alpha", uri("spiffe://sub.alpha.example/x"), {}), "above": ("alpha", uri("spiffe://example/x"), {}),
    "outsider": ("web-pki", uri(API), {}),
}
BAD = {  # These aren't X.509-SVIDs.
    "two": ("alpha", uri(API, f"{A}/other"), {}), "twice": ("alpha", uri(API, API), {}),
    "two-domains": ("alpha", uri(API, WEB), {}), "also-https": ("alpha", uri("https://alpha.example/", API), {}),
    "none": ("alpha", [("DNS", "alpha.example")], {}), "no-names": ("alpha", None, {}),
    "as-dns": ("alpha", [("DNS", API)], {}), "as-email": ("alpha", [("email", API)], {}),
    "signs": ("alpha", uri(API), {"usage": "critical,digitalSignature,keyCertSign"}),
    "revokes": ("alpha", uri(API), {"usage": "critical,digitalSignature,cRLSign"}),
    "authority": ("alpha", uri(API), {"basic": "critical,CA:TRUE"}),
}
IDS = {
    "empty": "", "no-domain": "spiffe:///x", "no-path": A, "root": f"{A}/", "ends-in-slash": f"{A}/x/", "empty-segment": f"{A}/x//y",
    "dot": f"{A}/./x", "dots": f"{A}/x/..", "percent": f"{A}/%41", "query": f"{A}/x?y", "fragment": f"{A}/x#y",
    "port": f"{A}:443/x", "user": "spiffe://me@alpha.example/x", "capital-domain": "spiffe://Alpha.example/x",
    "capital-scheme": "SPIFFE://alpha.example/x", "https": "https://alpha.example/x", "one-slash": "spiffe:/alpha.example/x",
    "space": f"{A}/x y", "backslash": f"{A}/x\\\\y", "percent-domain": "spiffe://alpha%2eexample/x", "tilde": f"{A}/~x",
    "long-domain": f"spiffe://{'a' * 256}/x", "too-long": A + "/" + "x" * (2048 - len(A)), "blank-first": f"\\ {API}",
}
BAD |= {f"id-{name}": ("alpha", uri(text), {}) for name, text in IDS.items()}
with futures.ThreadPoolExecutor(8) as pool:
    todo = [(name, it[0], it[1], it[2]) for all in (GOOD, CLAIMS, BAD) for name, it in all.items()]
    todo += [("localhost", "web-pki", [("DNS", "localhost")], {})]
    for it in [pool.submit(issue, name, by, alt, **more) for name, by, alt, more in todo]: it.result()

BOTH = f"alpha.example:{here}/alpha.pem beta.example:{here}/beta.pem"
running = []
def start(name, **environment):
    port = next(PORTS)
    log = open(here / f"{port}.log", "w+")
    it = subprocess.Popen([server, str(port), here / f"{name}.pem", here / f"{name}.key"], stdout=log, stderr=log, env=os.environ | environment)
    running.append(it)
    while "ready" not in (here / f"{port}.log").read_text():
        assert it.poll() is None, (here / f"{port}.log").read_text()
        time.sleep(0.02)
    return port
def log(port): return (here / f"{port}.log").read_text()

def curl(port, name, *more):
    who = ("--cert", here / f"{name}.pem", "--key", here / f"{name}.key") if name else ()
    return run("curl", "-sS", "--max-time", 20, "--cacert", here / "web-pki.pem", *who, *more, f"https://localhost:{port}/")
def ours(port, expected, name="api", domains=BOTH):
    return run(client, f"127.0.0.1:{port}", expected, "/dev/null", here / f"{name}.pem", here / f"{name}.key", env=os.environ | {"WORKLOADS": domains})
def settings(domains):
    try: return run(server, 18699, here / "localhost.pem", here / "localhost.key", env=os.environ | {"WORKLOADS": domains})
    except subprocess.TimeoutExpired: return "it runs"

def python_server(name):
    """OpenSSL's side, which asks for a certificate and tells what URI it has."""
    port = next(PORTS)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(here / f"{name}.pem", here / f"{name}.key")
    context.load_verify_locations(here / "alpha.pem"); context.verify_mode = ssl.CERT_REQUIRED
    listener = socket.create_server(("127.0.0.1", port))
    def talk():
        while True:
            raw, _ = listener.accept()
            try:
                tls = context.wrap_socket(raw, server_side=True); tls.recv(4096)
                tls.sendall(f"HTTP/1.1 200 OK\r\n\r\nOpenSSL saw {dict(tls.getpeercert()['subjectAltName'])['URI']}".encode()); tls.unwrap()
            except OSError: pass
    threading.Thread(target=talk, daemon=True).start()
    return port

try:
    front, alone = start("localhost", WORKLOADS=BOTH), start("localhost", WORKLOADS=f"alpha.example:{here}/alpha.pem")
    with futures.ThreadPoolExecutor(8) as pool:
        for name, text in {name: pool.submit(curl, front, name) for name in GOOD}.items():
            check(f"a server knows {name}", text.result(), f"You are {GOOD[name][3]} of {GOOD[name][3].split('/')[2]}.")
        for name, text in {name: pool.submit(curl, front, name) for name in (CLAIMS | BAD)}.items():
            check(f"a server refuses {name}", text.result(), "curl: (", refused=["Hello"])
    check("a server refuses a client with no certificate", curl(front, None), "curl: (", refused=["Hello"])
    check("by HTTP/1.1 too", curl(front, "web", "--http1.1"), f"You are {WEB}")
    reasons = log(front)
    check("the log says why", reasons, "isn't from its own trust domain", "isn't a workload's with one SPIFFE ID", "isn't one that is expected here")
    check("a server that knows one domain only", curl(alone, "api"), f"You are {API}")
    check("a server refuses a workload of a domain that it doesn't know", curl(alone, "web"), "curl: (", refused=["Hello"])

    ports = {name: start(name, WORKLOADS=BOTH) for name in ("api", "web", "deep", "false-web", "two", "id-dots", "signs")}
    for name, expected in (("api", API), ("api", "alpha.example"), ("web", WEB), ("web", "beta.example"), ("deep", "alpha.example")):
        check(f"a client finds {expected}", ours(ports[name], expected), f"the server is {GOOD[name][3]}\n", f"ended well: Hello", f"You are {API}")
    check("a client may be of another domain", ours(ports["api"], API, "web"), "ended well: Hello", f"You are {WEB}")
    for name, expected in (("api", f"{A}/billing/ap"), ("api", f"{API}/x"), ("api", API.upper()), ("api", "beta.example"), ("api", WEB), ("api", "alpha"),
                           ("web", API), ("web", "alpha.example"), ("false-web", WEB), ("false-web", "beta.example"), ("false-web", "alpha.example"),
                           ("two", API), ("two", "alpha.example"), ("id-dots", f"{A}/x/.."), ("signs", API)):
        before = len(log(ports[name]).splitlines())
        check(f"a client that wants {expected} refuses {name}", ours(ports[name], expected), "failed: Tls", refused=["connected", "ended well"])
        for _ in range(100):
            new = log(ports[name]).splitlines()[before:]
            if new: break
            time.sleep(0.02)
        check("  and doesn't show its own certificate", "\n".join(new), "no handshake: Cut")
    check("a client refuses a server of a domain that it doesn't know", ours(ports["web"], WEB, domains=f"alpha.example:{here}/alpha.pem"), "failed", refused=["connected"])
    check("a client with a bad ID is refused", ours(ports["api"], API, "false-web"), "failed", refused=["ended well"])
    check("a DNS name doesn't find a workload", run(client, f"127.0.0.1:{ports['api']}", "alpha.example", here / "alpha.pem"), "failed", refused=["connected"])

    port = python_server("api")
    check("a client and OpenSSL's server", ours(port, API), f"the server is {API}", f"OpenSSL saw {API}")
    check("a client refuses OpenSSL's server", ours(port, WEB), "failed: Tls", refused=["connected"])

    for name, domains in {"none": "", "a capital": f"Alpha.example:{here}/alpha.pem", "an ID for a name": f"{A}:x", "one twice": BOTH + f" alpha.example:{here}/beta.pem",
                          "no roots": "alpha.example:/dev/null", "roots that aren't": f"alpha.example:{here}/api.key"}.items():
        if name == "an ID for a name": domains = f"alpha/example:{here}/alpha.pem"
        check(f"domains that are refused: {name}", settings(domains), "bad settings")

    # What the parser says of certificates in which one byte is changed, as OpenSSL reads them.
    chance = random.Random(int(os.environ.get("SEED", 1)))
    (here / "changed").mkdir(); files = []
    for n in range(int(os.environ.get("CHANGES", 4000))):
        name = chance.choice(["api", "dns", "plain", "agrees", "two", "says-false", "signs"])
        data = bytearray((here / f"{name}.der").read_bytes())
        at = chance.randrange(len(data)) if n % 2 else chance.randrange(len(data) // 2, len(data) - 70)
        data[at] = chance.choice([data[at] ^ 1 << chance.randrange(8), chance.randrange(256)])
        files.append(here / "changed" / f"{n}"); files[-1].write_bytes(data)
    said = [it.split(" ", 1) for at in range(0, len(files), 500) for it in run(names, *files[at:at + 500]).splitlines()]
    check("the parser answers for each changed certificate", str(len(said)), str(len(files)))
    known = [(path, it) for path, it in said if it != "none"]
    def seen(it):
        """Whether OpenSSL agrees. It refuses some that are broken in parts that the parser doesn't look into, such as the key."""
        path, text = it
        out = run("openssl", "x509", "-inform", "DER", "-in", path, "-noout", "-ext", "subjectAltName,basicConstraints,keyUsage")
        if "Unable to load certificate" in out: return None
        return re.findall(r"URI:([^,\n]*)", out) == [text] and not re.search("CA:TRUE|Certificate Sign|CRL Sign", out)
    with futures.ThreadPoolExecutor(8) as pool: agree = list(pool.map(seen, known))
    wrong = [it for it, right in zip(known, agree) if right is False]
    check(f"OpenSSL sees the same ID in all {agree.count(True)} of {len(files)} that still have one, and can't read {agree.count(None)} more",
          f"{len(wrong)} wrong {wrong[:3]}", "0 wrong")
finally:
    for it in running: it.kill()
print(f"files in {here}")
sys.exit(not good)
