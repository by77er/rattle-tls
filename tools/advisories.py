#!/usr/bin/env python3
"""Asks OSV (https://osv.dev) for known holes in the crates that MODULE.bazel.lock pins. It fails if there are any.

OSV has RustSec's and GitHub's advisories. Only the public names and versions of the crates are sent.
"""
import json, pathlib, re, sys, urllib.request
lock = (pathlib.Path(__file__).resolve().parent.parent / "MODULE.bazel.lock").read_text()
crates = sorted(set(re.findall(r"crates\.io/crates/([A-Za-z0-9_-]+)/([0-9][^/\"]*)/download", lock)))
assert any(name == "rustls" for name, _ in crates), "found no rustls in the lock file"

def post(body):
    request = urllib.request.Request("https://api.osv.dev/v1/querybatch", json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(request, timeout=30))

queries = [{"package": {"name": name, "ecosystem": "crates.io"}, "version": version} for name, version in crates]
found = 0
for (name, version), result in zip(crates, post({"queries": queries})["results"], strict=True):
    for hole in result.get("vulns", []):
        found += 1
        print(f"{name} {version}: https://osv.dev/{hole['id']}")
print(f"{found} known holes in {len(crates)} crates")
sys.exit(found > 0)
