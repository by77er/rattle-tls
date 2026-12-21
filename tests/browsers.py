#!/usr/bin/env python3
"""Chrome, Firefox and a new Java against `examples/server`: ./tests/browsers.py [FOLDER]

FOLDER has them (chrome/chrome-linux64, firefox/firefox, jdk/*) and Debian's libnss3-tools (nss). Each browser gets a new
profile in a new home folder, and only that profile trusts the test authority. They can reach nothing but this computer.
"""
import json, os, pathlib, shutil, socket, subprocess, sys, tempfile, time
root = pathlib.Path(__file__).resolve().parent.parent
tools = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path.home() / ".cache/rattle-tls-tests")
here = pathlib.Path(tempfile.mkdtemp(prefix="tls-browsers-"))
subprocess.run([root / "tests/certificates.sh", here], check=True)
OPEN, KNOWN = 18521, 18522
good = True

def check(name, output, *wanted, refused=()):
    global good
    output = str(output)
    right = all(it in output for it in wanted) and not any(it in output for it in refused)
    good &= right
    print("ok " if right else "BAD", name, "|", output.strip()[-300:], flush=True)

def start(port, *more):
    log = here / f"{port}.log"
    process = subprocess.Popen([root / "bazel-bin/examples/server/server", str(port), here / "localhost.pem", here / "localhost.key", *more], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    while "ready" not in log.read_text():
        assert process.poll() is None, log.read_text()
        time.sleep(0.02)
    return process

def certutil(database, *more):
    database.mkdir(parents=True, exist_ok=True)
    if not (database / "cert9.db").exists():
        subprocess.run([tools / "nss/usr/bin/certutil", "-N", "--empty-password", "-d", f"sql:{database}"], check=True)
    if more: subprocess.run([tools / "nss/usr/bin/certutil", "-d", f"sql:{database}", *more], check=True)

def home(name):
    it = here / name; it.mkdir()
    # Chrome's sockets need a short path.
    short = tempfile.mkdtemp(prefix="tls-", dir="/tmp")
    return it, {"HOME": str(it), "PATH": os.environ["PATH"], "TMPDIR": short, "LANG": "C.UTF-8", "XDG_RUNTIME_DIR": str(it)}

TRUST = ("-A", "-n", "test servers", "-t", "C,,", "-i", str(here / "servers.pem"))
PAGE = "document.body.innerText + ' ' + performance.getEntriesByType('navigation')[0].nextHopProtocol"

class Chrome:
    """Its DevTools, through a pipe: file 3 takes JSON and file 4 gives it, each message with a zero byte behind it."""
    def __init__(self, name, trusts):
        self.home, env = home(name)
        certutil(self.home / ".pki/nssdb", *(TRUST if trusts else ()))
        to, self.to = os.pipe(); self.back, back = os.pipe()
        command = 'exec 3<&%d 4>&%d; exec "$@"' % (to, back)
        self.process = subprocess.Popen(
            ["bash", "-c", command, "x", tools / "chrome/chrome-linux64/chrome", "--headless=new", "--no-sandbox", "--disable-gpu",
             "--no-first-run", "--disable-background-networking", "--disable-component-update", "--disable-sync",
             "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost", f"--user-data-dir={self.home}/profile", "--remote-debugging-pipe"],
            env=env, pass_fds=(to, back), stdout=open(here / f"{name}.log", "w"), stderr=subprocess.STDOUT)
        os.close(to); os.close(back)
        self.count, self.rest, self.events = 0, b"", []
        target = self.call("Target.createTarget", url="about:blank")["targetId"]
        self.session = self.call("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
        self.call("Network.enable"); self.call("Page.enable")
    def next(self):
        while b"\0" not in self.rest:
            part = os.read(self.back, 65536)
            assert part, "Chrome has gone"
            self.rest += part
        one, self.rest = self.rest.split(b"\0", 1)
        return json.loads(one)
    def call(self, method, **params):
        self.count += 1
        message = {"id": self.count, "method": method, "params": params}
        if hasattr(self, "session"): message["sessionId"] = self.session
        os.write(self.to, json.dumps(message).encode() + b"\0")
        while (it := self.next()).get("id") != self.count: self.events.append(it)
        assert "result" in it, it
        return it["result"]
    def get(self, url):
        self.events.clear()
        gone = self.call("Page.navigate", url=url)
        if "errorText" in gone: return gone["errorText"]
        while True:
            for it in self.events:
                if it.get("method") == "Network.responseReceived" and it["params"]["response"]["url"] == url:
                    safe = it["params"]["response"]["securityDetails"]
                    time.sleep(0.3)
                    page = self.call("Runtime.evaluate", expression=PAGE)["result"]["value"]
                    return page, {key: safe.get(key) for key in ("protocol", "keyExchangeGroup", "cipher")}
            self.events = [self.next()]
    def end(self): self.process.kill(); self.process.wait()

class Firefox:
    """Its Marionette: JSON behind its length and a colon."""
    def __init__(self, name, trusts, certificate=None):
        self.home, env = home(name); profile = self.home / "profile"
        certutil(profile, *(TRUST if trusts else ()))
        if certificate:
            subprocess.run(["openssl", "pkcs12", "-export", "-in", here / f"{certificate}.pem", "-inkey", here / f"{certificate}.key", "-out", self.home / "it.p12", "-passout", "pass:"], check=True)
            subprocess.run([tools / "nss/usr/bin/pk12util", "-i", self.home / "it.p12", "-d", f"sql:{profile}", "-W", "", "-K", ""], check=True, stdout=subprocess.DEVNULL)
        with socket.create_server(("127.0.0.1", 0)) as it: port = it.getsockname()[1]
        nowhere = {f"network.proxy.{it}": value for scheme in ("http", "ssl") for it, value in ((scheme, "127.0.0.1"), (f"{scheme}_port", 9))}
        settings = nowhere | {
            "network.proxy.type": 1, "network.proxy.no_proxies_on": "localhost, 127.0.0.1", "marionette.port": port,
            "security.default_personal_cert": "Select Automatically", "datareporting.policy.dataSubmissionEnabled": False,
            "app.update.enabled": False, "browser.shell.checkDefaultBrowser": False}
        (profile / "user.js").write_text("".join(f"user_pref({json.dumps(key)}, {json.dumps(value)});\n" for key, value in settings.items()))
        self.process = subprocess.Popen([tools / "firefox/firefox/firefox", "--headless", "--marionette", "--remote-allow-system-access", "--no-remote", "--profile", profile],
                                        env=env | {"MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"}, stdout=open(here / f"{name}.log", "w"), stderr=subprocess.STDOUT)
        for _ in range(300):
            try: self.socket = socket.create_connection(("127.0.0.1", port)); break
            except OSError: time.sleep(0.1)
        self.socket.settimeout(40)
        self.file = self.socket.makefile("rb"); self.count = 0
        self.next(); self.call("WebDriver:NewSession", capabilities={"alwaysMatch": {"pageLoadStrategy": "normal", "timeouts": {"pageLoad": 15000, "script": 10000}}})
    def next(self):
        length = b""
        while (it := self.file.read(1)) != b":":
            assert it, "Firefox has gone"
            length += it
        return json.loads(self.file.read(int(length)))
    def call(self, method, **params):
        self.count += 1
        text = json.dumps([0, self.count, method, params]).encode()
        self.socket.sendall(str(len(text)).encode() + b":" + text)
        _, _, error, result = self.next()
        if error: raise RuntimeError(error["error"] + ": " + error["message"])
        return result
    def run(self, script): return self.call("WebDriver:ExecuteScript", script=script, args=[])["value"]
    def get(self, url):
        try: self.call("WebDriver:Navigate", url=url)
        except RuntimeError as error: return str(error)
        except TimeoutError: return "no answer from Firefox in 40 s"
        page = self.run("return " + PAGE)
        self.call("Marionette:SetContext", value="chrome")
        safe = self.run("const it = gBrowser.securityUI.secInfo; return [it.protocolVersion, it.keaGroupName, it.cipherName]")
        self.call("Marionette:SetContext", value="content")
        return page, safe
    def end(self): self.process.kill(); self.process.wait()

def refused(port, page, reason):
    """No page, and the server's own log says why. Firefox tries again a dozen times and then shows nothing."""
    log = (here / f"{port}.log").read_text()
    return f"{page} | server: {reason in log}"

def java(*options):
    program = next((tools / "jdk").glob("*/bin/java"))
    done = subprocess.run([program, *options, root / "tests/Get.java", f"https://localhost:{OPEN}/", here / "servers.pem"], capture_output=True, text=True, timeout=60)
    return done.stdout + done.stderr

running = [start(OPEN), start(KNOWN, here / "clients.pem", here / "revoked.pem")]
try:
    running.append(chrome := Chrome("chrome", True))
    check("Chrome", chrome.get(f"https://localhost:{OPEN}/"), "HTTP/2 over TLS", " h2", "TLS 1.3", "X25519MLKEM768")
    check("Chrome, a second page", chrome.get(f"https://localhost:{OPEN}/"), "HTTP/2 over TLS")
    check("Chrome, a server that needs a certificate", chrome.get(f"https://localhost:{KNOWN}/"), "ERR_", refused=["Hello"])
    chrome.end(); running.remove(chrome)
    running.append(other := Chrome("chrome-stranger", False))
    check("Chrome that doesn't trust the authority", other.get(f"https://localhost:{OPEN}/"), "ERR_CERT_AUTHORITY_INVALID")
    other.end(); running.remove(other)
    running.append(firefox := Firefox("firefox", True))
    check("Firefox", firefox.get(f"https://localhost:{OPEN}/"), "HTTP/2 over TLS", " h2", "4", "mlkem768x25519")
    check("Firefox, a server that needs a certificate", refused(KNOWN, firefox.get(f"https://localhost:{KNOWN}/"), "peer sent no certificates"), "server: True", refused=["Hello"])
    firefox.end(); running.remove(firefox)
    running.append(alice := Firefox("firefox-alice", True, "alice"))
    check("Firefox with a client certificate", alice.get(f"https://localhost:{KNOWN}/"), "Your certificate has", refused=["has 0 bytes"])
    alice.end(); running.remove(alice)
    running.append(mallory := Firefox("firefox-mallory", True, "mallory"))
    check("Firefox with one that was taken back", refused(KNOWN, mallory.get(f"https://localhost:{KNOWN}/"), "Revoked"), "server: True", refused=["Hello"])
    mallory.end(); running.remove(mallory)
    running.append(other := Firefox("firefox-stranger", False))
    check("Firefox that doesn't trust the authority", other.get(f"https://localhost:{OPEN}/"), "insecure certificate", refused=["Hello"])
    other.end(); running.remove(other)
    check("Java 27", java(), "HTTP_2 TLSv1.3", "HTTP/2 over TLS")
    check("Java 27, with quantum-safe key exchange only", java("-Djdk.tls.namedGroups=X25519MLKEM768"), "HTTP_2 TLSv1.3", "HTTP/2 over TLS")
finally:
    for it in running: it.end() if hasattr(it, "end") else it.kill()
if good: shutil.rmtree(here, ignore_errors=True)
else: print(f"logs in {here}")
sys.exit(not good)
