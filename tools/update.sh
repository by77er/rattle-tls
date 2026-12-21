#!/bin/bash
# Moves to the newest versions of the crates, builds, proves and tests: tools/update.sh [VERSION OF RUSTLS]
#
# It stays in the pinned line of rustls (such as 0.23) unless you name a version. It commits and deploys nothing.
set -eu -o pipefail
cd "$(dirname "$0")/.."; export PATH=$HOME/.local/bin:$PATH
files="MODULE.bazel MODULE.bazel.lock"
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
# Without its entry, the choice of all other crates is made anew.
lock = pathlib.Path("MODULE.bazel.lock"); all_ = json.loads(lock.read_text())
for name in [it for it in all_["moduleExtensions"] if "crate_universe" in it]: del all_["moduleExtensions"][name]
lock.write_text(json.dumps(all_, indent=2) + "\n")
PY
run() { if [ -x ~/.local/bin/heavy ]; then heavy mid 8 "$@"; else "$@"; fi; }
run bazel build --jobs=6 //examples/server //examples/client //examples/client:client.proved //tls:rattle_tls
git diff -U0 MODULE.bazel.lock | grep -o '^[-+].*crates\.io/crates/[^"]*/download' | sed -E 's/^([-+]).*crates\/([^/]*)\/([^/]*)\/download/\1 \2 \3/' | sort -u -k2 || true
tests/run.py
tests/browsers.py
tools/advisories.py
echo "All is well. Look at the changes of rustls and AWS-LC, commit $files, and deploy whatever links this."
