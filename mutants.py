#!/usr/bin/env python3
"""Breaks the code in one place at a time and checks that the proofs refuse each version.

It changes copies in `broken_N/`, which it makes and removes. `./mutants.py` tries all of them, and `./mutants.py tls` those
of one library. `JOBS` is how many proofs run at once, of up to 2 GB each.
"""
import concurrent.futures as futures, os, pathlib, shutil, subprocess, sys
root = pathlib.Path(__file__).resolve().parent
MUTANTS = [
    ("experiments/field", "field25519", "src/lib.rt", "+ 19 * (r4 >> 51)", "+ 18 * (r4 >> 51)"),
    ("experiments/field", "field25519", "src/lib.rt", "let r3 = r3 + (r2 >> 51);", "let r3 = r3 + (r2 >> 52);"),
    ("experiments/field", "field25519", "src/lib.rt", "wide(a4, c1)", "wide(a4, b1)"),
    ("experiments/p384", "p384", "src/lib.rt", "over as u64 + more as u64", "more as u64"),
    ("experiments/p384", "p384", "src/lib.rt", "0xffff_ffff_ffff_fffe", "0xffff_ffff_ffff_ffff"),
    ("experiments/p384", "p384", "src/lib.rt", "t6.borrowing_sub(0, less)", "t5.borrowing_sub(P3, less)"),
    ("experiments/p384", "p384", "src/lib.rt", "y ^ (mask & (x ^ y))", "x ^ (mask & (x ^ y))"),
]
def add(path, old, new): MUTANTS.append(("experiments/chacha", "chacha20", path, old, new))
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
tls("if matches!(self.phase, Phase::Failed) || self.closed {", "if self.closed {")
tls("self.phase = Phase::Open;\n                        return Poll::Ready(self.meet(rules));", "let met = self.meet(rules);\n                        self.phase = Phase::Open;\n                        return Poll::Ready(met);")
tls("        self.phase = Phase::Failed;\n        error\n", "        error\n")
tls("length > 0 && length < 256", "length > 0 && length < 257", "src/settings.rt")
tls("Poll::Pending => return Poll::Pending,\n                    // The peer may", "Poll::Pending => return Poll::Ready(Ok(())),\n                    // The peer may")
tls("            turns -= 1;\n            if self.sent", "            if self.sent")
tls("        self.taken = taken;\n", "")
# A workload counts only by its own domain's roots, and by the certificate that has its ID.
tls("if !engine::vouch(session, leaf, &domain.roots) {\n        return None;\n    }\n    Some(Vouched { leaf: leaf.to_vec(), domain: domain.name.clone() })",
    "if !engine::vouch(session, leaf, &domain.roots) {\n        return None;\n    }\n    Some(Vouched { leaf: Vec::new(), domain: domain.name.clone() })", "src/spiffe.rt")
tls("let Some(domain) = find(rules.domains, id.trust_domain().as_bytes()) else {", "let Some(domain) = rules.domains.first() else {", "src/spiffe.rt")
tls("if domain.name.as_slice() == name {", "if domain.name.len() == name.len() {", "src/spiffe.rt")
tls("    if !admits(rules, &id) {\n        return Err(\"the peer's SPIFFE ID isn't one that is expected here\");\n    }\n", "", "src/spiffe.rt")
tls("return id.as_str().as_bytes() == text.as_bytes()", "return id.path().as_bytes() == text.as_bytes()", "src/spiffe.rt")
tls("return id.trust_domain().as_bytes() == name.as_bytes()", "return name.as_bytes().starts_with(id.trust_domain().as_bytes())", "src/spiffe.rt")
tls("Ok(Domain { name: name.as_bytes().to_vec(), roots })", "Ok(Domain { name: Vec::new(), roots })", "src/spiffe.rt")
tls("        self.svid = svid;\n", "        self.svid = svid;\n        self.peer = Vec::new();\n")
tls("        if !admitted(rules, &stream.svid) {\n            return Err(Error::Over);\n        }\n", "")
tls("        (None, None) => return true,", "        (_, None) => return true,")
tls("Some(domains) => Some(Rules::new(domains, None)),", "Some(_) => None,", "src/settings.rt")
tls("Rules::new(&self.domains, Some(expected))", "Rules::new(&self.domains, None)", "src/settings.rt")
def spiffe(old, new, path="src/certificate.rt"): MUTANTS.append(("spiffe", "rattle_spiffe", path, old, new))
spiffe("if low < 128 {", "if low < 127 {", "src/der.rt")
spiffe("if high == 0 {", "if false {", "src/der.rt")
spiffe("high as usize * 256 + low as usize", "low as usize * 256 + high as usize", "src/der.rt")
spiffe("if bytes.len() < size {", "if false {", "src/der.rt")
spiffe("Some((body, rest)) => if rest.is_empty() { Some(body) } else { None },", "Some((body, _)) => Some(body),", "src/der.rt")
spiffe("if found == tag {", "if found >= tag {", "src/der.rt")
spiffe("            if uri.is_some() {\n                return None;\n            }\n", "")
spiffe("            if value.is_some() {\n                return None;\n            }\n", "")
spiffe("if tag == URI {", "if tag == 130 {")
spiffe("        if !is_kind(tag) {\n            return None;\n        }\n", "")
spiffe("first / 2 % 4 == 0", "first / 4 % 2 == 0")
spiffe("Some(&[48, 0] | &[48, 3, 1, 1, 0]) => true,", "Some(&[48, 0] | &[48, 3, 1, 1, 255]) => true,")
spiffe("if !is_leaf(constraints) || !signs_nothing(usage) {", "if !is_leaf(constraints) {")
spiffe("if !is_leaf(constraints) || !signs_nothing(usage) {", "if !signs_nothing(usage) {")
spiffe("only(list, OTHER_NAMES)?", "only(list, 18)?")
spiffe("let &[INTEGER, 1, 2] = version else {", "let &[INTEGER, 1, 1] = version else {")
spiffe("if let &[85, 29, last] = id", "if let &[85, _, last] = id")
spiffe("capitals && c >= b'A'", "c >= b'A'", "src/id.rt")
spiffe("|| c == b'_'", "|| c == b'_' || c == b'%'", "src/id.rt")
spiffe("    if slash != SLASH {\n        return None;\n    }\n", "", "src/id.rt")
spiffe("    if is_dots(first) {\n        return None;\n    }\n", "", "src/id.rt")
spiffe("    if first.is_empty() {\n        return None;\n    }\n", "", "src/id.rt")
spiffe("matches!(it, &[b'.'] | &[b'.', b'.'])", "matches!(it, &[b'.'])", "src/id.rt")
spiffe("if count == 0 || count > 255 {", "if count > 255 {", "src/id.rt")
spiffe("if count == 0 || count > 255 {", "if count == 0 || count > 254 {", "src/id.rt")
spiffe("let count = run(after, false);", "let count = run(after, true);", "src/id.rt")
spiffe("if text.len() > 2048 {", "if text.len() > 2047 {", "src/id.rt")
spiffe("    if path.is_empty() {\n        return None;\n    }\n", "", "src/id.rt")
spiffe("    if !is_path(path) {\n        return None;\n    }\n", "", "src/id.rt")
spiffe("path: String::from(path) }", "path: String::from(domain) }", "src/id.rt")
# Unchanged copies must pass, or a refusal would say nothing.
for name, crate in [("experiments/field", "field25519"), ("experiments/p384", "p384"), ("experiments/chacha", "chacha20"), ("tls", "rattle_tls"), ("spiffe", "rattle_spiffe")]:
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
    out = subprocess.run([str(here)], cwd=f"{here}.runfiles/_main", env=env,
                         capture_output=True, text=True, timeout=600)
    text = out.stdout + out.stderr
    return n, "passes its trial" in text, next((l for l in text.splitlines() if l.startswith("error")), "")

which = [n for n, it in enumerate(MUTANTS) if not sys.argv[1:] or it[0].split("/")[-1] in sys.argv[1:] or str(n) in sys.argv[1:]]
good = True
try:
    for n in which: copy(n)
    built = subprocess.run(["bazel", "build", "--jobs=6", "--noshow_progress",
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
