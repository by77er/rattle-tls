#!/bin/bash
# Moves to the newest versions of the crates, builds, proves and tests: tools/update.sh [VERSION OF RUSTLS]
#
# It stays in the pinned line of rustls (such as 0.23) unless you name a version. It commits and deploys nothing.
set -eu -o pipefail
cd "$(dirname "$0")/.."; export PATH=$HOME/.local/bin:$PATH
files="MODULE.bazel MODULE.bazel.lock Cargo.lock cargo-bazel-lock.json"
[ -z "$(git status --porcelain $files)" ] || { echo "$files have changes that aren't committed"; exit 1; }
trap '[ $? = 0 ] || echo "FAILED. To go back: git checkout $files"' EXIT

python3 - "${1:-}" <<'PY'
import json, pathlib, re, sys, urllib.request
wanted = sys.argv[1]
text = pathlib.Path("MODULE.bazel").read_text()
old = re.search(r'version = "=([0-9.]+)"', text)[1]
if not wanted:
    lines = map(json.loads, urllib.request.urlopen("https://index.crates.io/ru/st/rustls", timeout=30).read().decode().splitlines())
    line = old.rsplit(".", 1)[0] + "."
    wanted = max((it["vers"] for it in lines if it["vers"].startswith(line) and not it["yanked"] and "-" not in it["vers"]), key=lambda it: int(it.rsplit(".", 1)[1]))
print(f"rustls {old} -> {wanted}")
pathlib.Path("MODULE.bazel").write_text(text.replace(f'"={old}"', f'"={wanted}"'))
PY
run() { "$@"; }  # On a shared machine, start the whole script under your job limiter.
# `full` lets Cargo choose the newest version of every crate that the specs allow.
CARGO_BAZEL_REPIN=full run bazel build --jobs=6 //tls:engine
run bazel build --jobs=6 //examples/server //examples/client //examples/client:client.proved //tls:rattle_tls
python3 - <<'PY'
import re, subprocess
def crates(text): return dict(re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry', text))
old = crates(subprocess.run(["git", "show", "HEAD:Cargo.lock"], capture_output=True, text=True).stdout)
new = crates(open("Cargo.lock").read())
for name in sorted(old.keys() | new.keys()):
    if old.get(name) != new.get(name): print(f"{name}: {old.get(name, '-')} -> {new.get(name, '-')}")
PY
tests/run.py
tests/browsers.py
tools/advisories.py
echo "All is well. Look at the changes of rustls and AWS-LC, commit $files, and deploy whatever links this."
