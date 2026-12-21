#!/usr/bin/env python3
"""Breaks the code in one place at a time and checks that the proofs refuse each version.

It changes copies in `broken_N/`, which it makes and removes. `./mutants.py` tries all of them.
"""
import concurrent.futures as futures, os, pathlib, shutil, subprocess, sys
root = pathlib.Path(__file__).resolve().parent
MUTANTS = [
    ("field", "field25519", "src/lib.rt", "+ 19 * (r4 >> 51)", "+ 18 * (r4 >> 51)"),
    ("field", "field25519", "src/lib.rt", "let r3 = r3 + (r2 >> 51);", "let r3 = r3 + (r2 >> 52);"),
    ("field", "field25519", "src/lib.rt", "wide(a4, c1)", "wide(a4, b1)"),
    ("p384", "p384", "src/lib.rt", "over as u64 + more as u64", "more as u64"),
    ("p384", "p384", "src/lib.rt", "0xffff_ffff_ffff_fffe", "0xffff_ffff_ffff_ffff"),
    ("p384", "p384", "src/lib.rt", "t6.borrowing_sub(0, less)", "t5.borrowing_sub(P3, less)"),
    ("p384", "p384", "src/lib.rt", "y ^ (mask & (x ^ y))", "x ^ (mask & (x ^ y))"),
]
def add(path, old, new): MUTANTS.append(("chacha", "chacha20", path, old, new))
add("src/lib.rt", "(b ^ c).rotate_left(12)", "(b ^ c).rotate_left(11)")
add("src/lib.rt", "quarter(s[2], s[7], s[8], s[13])", "quarter(s[2], s[7], s[13], s[8])")
add("src/lib.rt", "counter + number as u32", "counter")
add("src/lib.rt", "add_words(s, first)", "s")
add("src/wide.rt", "turned::<8, 24>", "turned::<9, 23>")
add("src/wide.rt", "[0, 1, 2, 3, 4, 5, 6, 7]", "[0, 1, 2, 3, 4, 5, 6, 6]")
def tls(old, new, path="src/stream.rt"): MUTANTS.append(("tls", "rattle_tls", path, old, new))
tls("Poll::Ready(Ok(0)) => return Poll::Ready(Err(self.fail(Error::Cut))),", "Poll::Ready(Ok(0)) => { self.phase = Phase::Ended; return Poll::Ready(Ok(())) }")
tls("if status != OPEN {\n                return Poll::Ready(Err(self.fail_by_session()));", "if status != OPEN {\n                return Poll::Ready(Ok(0));")
tls("                self.phase = Phase::Ended;\n", "")
tls("if count > buffer.len() {", "if false {")
tls("if count > self.output.len() {", "if false {")
tls("if count == 0 || count > self.filled - self.used {", "if count == 0 {")
tls("if count == 0 || count > bytes.len() {", "if count == 0 {")
tls("if self.phase == Phase::Failed || self.closed {", "if self.closed {")
tls("                self.phase = Phase::Open;\n                self.meet();", "                self.meet();\n                self.phase = Phase::Open;")
tls("        self.phase = Phase::Failed;\n        error\n", "        error\n")
tls("length > 0 && length < 256", "length > 0 && length < 257", "src/settings.rt")
tls("                if !is_sent {\n                    return Poll::Pending;\n                }\n                self.phase = Phase::Open;\n                self.meet();\n", "")
# Unchanged copies must pass, or a refusal would say nothing.
for name, crate in [("field", "field25519"), ("p384", "p384"), ("chacha", "chacha20"), ("tls", "rattle_tls")]:
    MUTANTS.append((name, crate, "src/lib.rt", None, None))

def copy(n):
    name, crate, path, old, new = MUTANTS[n]
    to = root / f"broken_{n}"
    shutil.rmtree(to, ignore_errors=True)
    shutil.copytree(root / name, to)
    build = to / "BUILD.bazel"
    build.write_text(build.read_text().replace('":engine"', '"//tls:engine"'))
    if old is not None:
        text = (to / path).read_text()
        assert text.count(old) >= 1, (path, old)
        (to / path).write_text(text.replace(old, new, 1))

def trial(n):
    crate = MUTANTS[n][1]
    env = dict(os.environ, BUILD_WORKSPACE_DIRECTORY=str(root), BUILD_WORKING_DIRECTORY=str(root))
    here = root / f"bazel-bin/broken_{n}/{crate}.dev"
    out = subprocess.run(["nice", "-n", "15", str(here)], cwd=f"{here}.runfiles/_main", env=env,
                         capture_output=True, text=True, timeout=600)
    text = out.stdout + out.stderr
    return n, "passes its trial" in text, next((l for l in text.splitlines() if l.startswith("error")), "")

which = [int(a) for a in sys.argv[1:]] or range(len(MUTANTS))
good = True
try:
    for n in which: copy(n)
    built = subprocess.run(["nice", "-n", "15", "bazel", "build", "--jobs=6", "--noshow_progress",
                            "--ui_event_filters=-info", *[f"//broken_{n}:{MUTANTS[n][1]}.dev" for n in which]])
    assert built.returncode == 0
    with futures.ThreadPoolExecutor(int(os.environ.get("JOBS", 4))) as pool:
        for n, passed, error in pool.map(trial, which):
            name, _, _, old, new = MUTANTS[n]
            right = passed == (old is None)
            good &= right
            print("ok " if right else "BAD", name, "unchanged" if old is None else f"{old.strip()[:70]!r} -> {new.strip()[:50]!r}", "|",
                  "passes" if passed else f"refused: {error[:110]}", flush=True)
finally:
    for n in which: shutil.rmtree(root / f"broken_{n}", ignore_errors=True)
sys.exit(not good)
