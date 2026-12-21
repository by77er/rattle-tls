#!/usr/bin/env python3
"""Slow and hostile clients in number, and long runs, against `examples/server`: ./tests/hostile.py [HANDSHAKES]"""
import concurrent.futures as futures, os, pathlib, resource, selectors, signal, socket, ssl, subprocess, sys, tempfile, threading, time
root = pathlib.Path(__file__).resolve().parent.parent
here = pathlib.Path(tempfile.mkdtemp(prefix="tls-hostile-"))
subprocess.run([root / "tests/certificates.sh", here], check=True)
PORT, HANDSHAKES = 18531, int(sys.argv[1]) if len(sys.argv) > 1 else 20_000
good = True
resource.setrlimit(resource.RLIMIT_NOFILE, (8192, 8192))

def check(name, right, more=""):
    global good
    good &= bool(right)
    print("ok " if right else "BAD", name, "|", more, flush=True)

log = open(here / "log", "w")
limits = {"HANDSHAKE_MS": "3000", "IDLE_MS": "2000", "CONNECTIONS": "4000"}
server = subprocess.Popen([root / "bazel-bin/examples/server/server", str(PORT), here / "localhost.pem", here / "localhost.key"], stdout=log, stderr=log, env=os.environ | limits)
while "ready" not in (here / "log").read_text(): time.sleep(0.02)

def memory(): return int(next(it for it in pathlib.Path(f"/proc/{server.pid}/status").read_text().splitlines() if it.startswith("VmRSS")).split()[1]) // 1024
def work(): return sum(map(int, pathlib.Path(f"/proc/{server.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13])) / os.sysconf("SC_CLK_TCK")
def sockets(): return len(os.listdir(f"/proc/{server.pid}/fd"))
def curl(path="/", *more):
    done = subprocess.run(["curl", "-sS", "--max-time", "20", "--cacert", here / "servers.pem", *more, f"https://localhost:{PORT}{path}"], capture_output=True, text=True, errors="replace")
    return done.stdout + done.stderr
def settled(most, seconds):
    end = time.time() + seconds
    while sockets() > most and time.time() < end: time.sleep(0.05)
    return sockets() <= most

context = ssl.create_default_context(cafile=here / "servers.pem")
plain = context.wrap_bio(ssl.MemoryBIO(), hello := ssl.MemoryBIO(), server_hostname="localhost")
try: plain.do_handshake()
except ssl.SSLWantReadError: pass
hello = hello.read()

try:
    curl(); time.sleep(0.2); quiet, files = memory(), sockets()

    # Clients that send nothing, a part of a hello, a hello alone, and one byte now and then.
    begin, used = time.time(), work()
    slow = [socket.create_connection(("127.0.0.1", PORT)) for _ in range(2000)]
    for number, it in enumerate(slow):
        it.sendall([b"", hello[:100], hello, hello[:1]][number % 4])
    def drip():
        for at in range(1, 60):
            for it in slow[3::4]:
                try: it.send(hello[at:at + 1])
                except OSError: pass
            time.sleep(0.1)
    dripping = threading.Thread(target=drip, daemon=True); dripping.start()
    with futures.ThreadPoolExecutor(10) as pool: fine = sum("HTTP/2 over TLS" in it for it in pool.map(lambda _: curl(), range(50)))
    check("50 good clients among 2,000 slow ones", fine == 50, f"{fine} answers, {memory() - quiet} MB more, {(memory() - quiet) * 1000 // 2000} kB each")
    gone = settled(files, 10)
    check("all slow ones are cut off", gone, f"after {time.time() - begin:.1f} s, with {work() - used:.1f} s of processor time")
    dripping.join()
    for it in slow: it.close()

    # A client that asks for a lot and then takes none of it.
    lazy = subprocess.Popen(["curl", "-sS", "--cacert", here / "servers.pem", "-o", "/dev/null", "--limit-rate", "100k", f"https://localhost:{PORT}/large"], stderr=subprocess.DEVNULL)
    time.sleep(0.7); had = sockets(); lazy.send_signal(signal.SIGSTOP); begin = time.time()
    gone = settled(files, 10); lazy.kill(); lazy.wait()
    check("a client that takes nothing is cut off", had > files and gone, f"after {time.time() - begin:.1f} s")

    # Many good connections at once, all idle once they are open.
    def opened(_):
        it = context.wrap_socket(socket.create_connection(("127.0.0.1", PORT)), server_hostname="localhost")
        return it
    before = memory()
    with futures.ThreadPoolExecutor(16) as pool: idle = list(pool.map(opened, range(1000)))
    more = memory() - before
    gone = settled(files, 15)
    check("1,000 idle connections are cut off", gone, f"{more} MB more")
    for it in idle: it.close()

    # Key updates: ten and then an answer, and then more without a pause than anybody needs.
    def updates(count, then):
        it = subprocess.Popen(["openssl", "s_client", "-connect", f"127.0.0.1:{PORT}", "-servername", "localhost", "-CAfile", here / "servers.pem"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(0.3)
        try:
            for _ in range(count):
                it.stdin.write(b"K\n"); it.stdin.flush(); time.sleep(0.01)
            it.stdin.write(then); it.stdin.flush()
            time.sleep(0.5); it.stdin.close()
        except OSError: pass
        try: it.wait(8)
        except subprocess.TimeoutExpired: it.kill()
        return it.stdout.read().decode(errors="replace")
    text = updates(10, b"GET / HTTP/1.1\n")
    check("ten key updates and then a request", "HTTP/1.1 over TLS" in text and "KEYUPDATE" in text, text.strip()[-80:])
    text = updates(200, b"GET / HTTP/1.1\n")
    check("200 key updates are refused", "HTTP/1.1 over TLS" not in text, "")
    check("the server is still there", "HTTP/2 over TLS" in curl())

    # Long runs: much data over one connection, and many handshakes. Memory must not grow with either.
    (here / "many").write_text(f'url = "https://localhost:{PORT}/large"\noutput = "/dev/null"\n' * 256)
    before, begin = memory(), time.time()
    problem = subprocess.run(["curl", "-sS", "--no-progress-meter", "--cacert", here / "servers.pem", "-K", here / "many", "-w", "%{num_connects} %{size_download}\\n"], capture_output=True, text=True, timeout=120)
    lines = problem.stdout.split("\n")[:-1]
    data = sum(int(it.split()[1]) for it in lines); connects = sum(int(it.split()[0]) for it in lines)
    seconds = time.time() - begin
    check("4 GiB over one connection", data == 256 << 24 and connects == 1, f"{data / seconds / 1e6:.0f} MB/s, {memory() - before:+} MB")

    done = [0] * 8; ends = time.time() + 45
    def shake(number):
        while sum(done) < HANDSHAKES and time.time() < ends:
            with opened(0) as it:
                it.sendall(b"GET / HTTP/1.1\r\n\r\n")
                assert it.recv(4096).startswith(b"HTTP/1.1 200")
            done[number] += 1
    def many(part):
        for it in [threading.Thread(target=shake, args=(n,)) for n in range(8)]: it.start(); part.append(it)
        for it in part: it.join()
    for _ in range(500): opened(0).close()
    settled(files, 5); first, begin = memory(), time.time()
    many([])
    settled(files, 5)
    check("many handshakes, one after another", sum(done) > 2000 and memory() - first < 20, f"{sum(done)} in {time.time() - begin:.0f} s, {memory() - first:+} MB")
    check("no socket is left", settled(files, 5), f"{sockets()} files, as before")
finally:
    server.kill()
print(f"log in {here}")
sys.exit(not good)
