#!/usr/bin/env python3
"""Talks to `examples/server` and `examples/client`: ./tests/run.py. Build those two first."""
import concurrent.futures as futures, os, pathlib, socket, ssl, subprocess, sys, tempfile, threading, time
root = pathlib.Path(__file__).resolve().parent.parent
here = pathlib.Path(tempfile.mkdtemp(prefix="tls-test-"))
subprocess.run([root / "tests/certificates.sh", here], check=True)
server, client = (root / f"bazel-bin/examples/{it}/{it}" for it in ("server", "client"))
OPEN, KNOWN, CUT, FLIP, SHORT, OLD, FEW = range(18501, 18508)
good = True

def check(name, output, *wanted, refused=()):
    global good
    right = all(it in output for it in wanted) and not any(it in output for it in refused)
    good &= right
    print("ok " if right else "BAD", name, "" if right else f"| {output.strip()[-400:]}", flush=True)

def start(port, *more, **limits):
    log = open(here / f"{port}.log", "w+")
    process = subprocess.Popen([server, str(port), here / "localhost.pem", here / "localhost.key", *more], stdout=log, stderr=log, env=os.environ | limits)
    while "ready" not in (here / f"{port}.log").read_text():
        assert process.poll() is None, (here / f"{port}.log").read_text()
        time.sleep(0.02)
    return process

def run(*command, **more):
    done = subprocess.run(list(map(str, command)), capture_output=True, timeout=30, **more)
    return (done.stdout + done.stderr).decode(errors="replace")

def curl(port, path="/", *more, **others):
    return run("curl", "-sS", "--max-time", 20, "--cacert", here / "servers.pem", *more, f"https://localhost:{port}{path}", **others)

def named(name, chain="tiles.example", key="tiles.example"):
    return f"{name}:{here / chain}.pem:{here / key}.key"

def shown(port, *name):
    """Which certificate the server shows for this SNI, or for none."""
    sni = ("-servername", *name) if name else ("-noservername",)
    text = run("openssl", "s_client", "-connect", f"127.0.0.1:{port}", *sni, "-CAfile", here / "servers.pem", input=b"")
    return text.replace(" ", "")

def by(name): return ("--cert", here / f"{name}.pem", "--key", here / f"{name}.key")

def ours(port, name="localhost", roots="servers", *more):
    return run(client, f"127.0.0.1:{port}", name, here / f"{roots}.pem", *(here / it for it in more))

def python_server(port, clean):
    """Answers, and then either says that this was all or just closes the socket."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(here / "localhost.pem", here / "localhost.key")
    listener = socket.create_server(("127.0.0.1", port))
    def talk():
        for is_clean in clean:
            raw, _ = listener.accept()
            tls = context.wrap_socket(raw, server_side=True)
            tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\n\r\npart of an answer")
            try:
                if is_clean: tls.unwrap()
            except OSError: pass  # The client may have gone already.
            tls.close()
    threading.Thread(target=talk, daemon=True).start()

def flipping(port, to, places):
    """Passes bytes on to `to`, with one bit of what the server says changed, once at each place."""
    listener = socket.create_server(("127.0.0.1", port))
    def pump(a, b, place):
        seen = 0
        try:
            while data := a.recv(65536):
                if place is not None and seen <= place < seen + len(data):
                    data = bytearray(data); data[place - seen] ^= 1
                seen += len(data)
                b.sendall(data)
        except OSError: pass
        for it in (a, b):
            try: it.shutdown(socket.SHUT_RDWR)
            except OSError: pass
    def talk():
        for place in places:
            a, _ = listener.accept()
            b = socket.create_connection(("127.0.0.1", to))
            for it in ((a, b, None), (b, a, place)): threading.Thread(target=pump, args=it, daemon=True).start()
    threading.Thread(target=talk, daemon=True).start()

def settings(key="localhost.key", *more, **environment):
    """What the server says of settings that it must not take."""
    try: return run(server, 18599, here / "localhost.pem", here / key, *(here / it for it in more), env=os.environ | environment)
    except subprocess.TimeoutExpired: return "it runs"

def ends(port, data, most):
    """Sends `data`, and tells whether the server ended the connection within `most` seconds."""
    with socket.create_connection(("127.0.0.1", port)) as it:
        it.settimeout(most); begin = time.time()
        try:
            it.sendall(data)
            while it.recv(4096): pass
        except TimeoutError: return "still open"
        except OSError: pass
        return f"ended after {time.time() - begin:.1f} s"

servers = [
    start(OPEN, NAMES=named("Tiles.Example")), start(KNOWN, here / "clients.pem", here / "revoked.pem"),
    start(SHORT, HANDSHAKE_MS="1500", IDLE_MS="700"), start(OLD, here / "clients.pem", here / "old.crl"),
    start(FEW, CONNECTIONS="3"),
]
try:
    check("curl, HTTP/2", curl(OPEN, "/", "-v"), "HTTP/2 over TLS", "TLSv1.3")
    check("curl, HTTP/1.1", curl(OPEN, "/", "--http1.1"), "HTTP/1.1 over TLS")
    size = run("curl", "-sS", "--cacert", here / "servers.pem", "-o", here / "large", "-w", "%{size_download}", f"https://localhost:{OPEN}/large")
    check("curl, 16 MiB down", size, "16777216")
    sent = os.urandom(3_000_000); (here / "sent").write_bytes(sent)
    problem = curl(OPEN, "/echo", "--data-binary", f"@{here}/sent", "-o", str(here / "back"))
    check("curl, 3 MB up and back", problem + str((here / "back").read_bytes() == sent), "True")
    check("curl, TLS 1.2 is refused", curl(OPEN, "/", "--tls-max", "1.2"), "curl: (", refused=["Hello"])
    check("Java, HTTP/2", run("java", root / "tests/Get.java", f"https://localhost:{OPEN}/", here / "servers.pem"), "HTTP_2 TLSv1.3", "HTTP/2 over TLS")
    with futures.ThreadPoolExecutor(20) as pool:
        many = list(pool.map(lambda _: curl(OPEN), range(100)))
    check("100 connections, 20 at once", str(sum("HTTP/2 over TLS" in it for it in many)), "100")

    check("known client", curl(KNOWN, "/", *by("alice")), "Your certificate has", refused=["has 0 bytes"])
    size = curl(KNOWN, "/", *by("alice")).split("certificate has")[1]
    check("a client's other certificates aren't told", curl(KNOWN, "/", *by("extra")), "certificate has" + size)
    check("a client of an authority in between", curl(KNOWN, "/", *by("deep")), "Your certificate has")
    for name in ("mallory", "stranger", "shop", "late", "lost"):
        check(f"client that is refused: {name}", curl(KNOWN, "/", *by(name)), "curl: (", refused=["Hello"])
    check("client with no certificate is refused", curl(KNOWN), "curl: (", refused=["Hello"])

    check("our client", ours(OPEN), "ended well: Hello", "certificate has")
    check("our client with a certificate", ours(KNOWN, "localhost", "servers", "alice.pem", "alice.key"), "ended well: Hello", "Your certificate has" + size.rstrip())
    check("our client without one is refused", ours(KNOWN), "failed", refused=["ended well"])
    reasons = [ours(KNOWN) for _ in range(40)]
    check("and it always learns why", str(sum("CertificateRequired" in it for it in reasons)), "40")
    check("our client, revoked", ours(KNOWN, "localhost", "servers", "mallory.pem", "mallory.key"), "failed", refused=["ended well"])
    check("our client, another name", ours(OPEN, "elsewhere"), "failed", refused=["connected"])
    check("our client, another authority", ours(OPEN, "localhost", "strangers"), "failed", refused=["connected"])
    check("our client, a key that isn't the certificate's", ours(OPEN, "localhost", "servers", "alice.pem", "mallory.key"), "bad settings")
    python_server(CUT, [True, False])
    check("a clean end", ours(CUT), "ended well: part of an answer")
    check("an end that was cut off", ours(CUT), "failed: Cut", refused=["ended well"])

    # A changed length can make both sides wait for more bytes. That is fine if it costs no work, as a caller has a limit of time.
    places = list(range(0, 1500, 5))
    flipping(FLIP, OPEN, places)
    def changed(_):
        command = f"ulimit -t 1; exec {client} 127.0.0.1:{FLIP} localhost {here}/servers.pem"
        it = subprocess.Popen(["bash", "-c", command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try: return it.communicate(timeout=4)[0].decode(errors="replace") or f"killed {it.wait()}"
        except subprocess.TimeoutExpired:
            ticks = sum(map(int, pathlib.Path(f"/proc/{it.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13]))
            it.kill(); it.wait()
            return "waits" if ticks < 20 else "spins"
    with futures.ThreadPoolExecutor(12) as pool: answers = list(pool.map(changed, places))
    waits = sum(it == "waits" for it in answers)
    wrong = [it for it in answers if it != "waits" and "failed" not in it]
    check(f"one changed bit at {len(places)} places, of which {waits} wait", f"{len(wrong)} wrong {wrong[:2]}", "0 wrong")

    secret = (here / "localhost.key").read_text().splitlines()[1]
    flat = settings("flat.key")
    check("an unreadable key isn't quoted", flat, "bad settings", refused=[secret, ", ".join(str(it) for it in secret[:8].encode())])
    (here / "empty").write_bytes(b""); (here / "twice.crl").write_bytes((here / "clients.crl").read_bytes() * 2)
    for name in ("revoked.der", "empty", "twice.crl", "clients.pem"):
        check(f"a revocation file that is refused: {name}", settings("localhost.key", "clients.pem", name), "bad settings", "revocation list")
    for sni in ("tiles.example", "TILES.example"):
        check(f"SNI {sni} gets its own certificate", shown(OPEN, sni), "subject=CN=tiles.example", "Verifyreturncode:0")
    for sni in ("localhost", "other.example"):
        check(f"SNI {sni} gets the default", shown(OPEN, sni), "subject=CN=localhost", refused=["CN=tiles"])
    check("no SNI gets the default", shown(OPEN), "subject=CN=localhost", refused=["CN=tiles"])
    check("HTTP/2 with the named certificate", run("curl", "-sS", "--cacert", here / "servers.pem", "--resolve", f"tiles.example:{OPEN}:127.0.0.1", f"https://tiles.example:{OPEN}/"), "HTTP/2 over TLS")
    for name, names in (("a key of another certificate", named("tiles.example", key="localhost")),
                        ("a certificate for another name", named("maps.example")),
                        ("a name that isn't one", named("tiles..example")),
                        ("one name twice", named("tiles.example") + " " + named("TILES.example")),
                        ("a missing part", "tiles.example")):
        check(f"a named certificate that is refused: {name}", settings(NAMES=names), "bad settings")
    check("an old revocation list lets nobody in", curl(OLD, "/", *by("alice")), "curl: (", refused=["Hello"])

    # A handshake message that claims to be as long as one may be, a record that never ends, and nothing at all.
    claim = b"\x01\x00\xff\xff" + bytes(65535)
    huge = b"".join(b"\x16\x03\x01" + len(it).to_bytes(2) + it for it in (claim[at:at + 16384] for at in range(0, len(claim), 16384)))
    check("a huge handshake message", ends(OPEN, huge, 5), "ended")
    for name, data in (("nothing", b""), ("half a record", b"\x16\x03\x01\x02\x00\x01")):
        check(f"a client that sends {name}", ends(SHORT, data, 5), "ended")
    many = [socket.create_connection(("127.0.0.1", FEW)) for _ in range(3)]; time.sleep(0.2)
    check("one connection too many", ends(FEW, b"", 3), "ended after 0.")
    for it in many: it.close()
    time.sleep(0.2)
    check("and room again once they are gone", curl(FEW), "HTTP/2 over TLS")

    for size in (1, 5, 100, 70000):
        with socket.create_connection(("127.0.0.1", OPEN)) as it:
            it.settimeout(5)
            try:
                it.sendall(os.urandom(size)); it.shutdown(socket.SHUT_WR)
                while it.recv(4096): pass
            except OSError: pass
    check("the server is still there after random bytes", curl(OPEN), "HTTP/2 over TLS")
    if "--online" in sys.argv:
        check("a public server, by the system's roots", run(client, "example.com:443", "example.com"), "connected")
finally:
    for it in servers: it.kill()
print(f"logs in {here}")
for port in (OPEN, KNOWN, SHORT, OLD, FEW): print(port, sorted(set((here / f"{port}.log").read_text().splitlines()))[:14])
sys.exit(not good)
