#!/usr/bin/env python3
"""Asks OSV (https://osv.dev) for known holes in the crates that MODULE.bazel.lock pins, and crates.io for newer versions.

    advisories.py            Prints what it finds. It ends with 1 if there is a hole, and with 2 if it can't tell.
    advisories.py --into D   Also writes D/report.txt, and D/LOOK-HERE.txt if somebody has to act. It does nothing if
                             the last good check is less than 20 hours old, so it can be started every hour.

OSV has RustSec's and GitHub's advisories. Only the public names and versions of the crates are sent.
"""
import datetime, json, pathlib, re, sys, time, urllib.request
root = pathlib.Path(__file__).resolve().parent.parent
WATCHED = ("rustls", "rustls-webpki", "aws-lc-rs", "aws-lc-sys")

def ask(address, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(address, data, {"Content-Type": "application/json", "User-Agent": "advisory-check"})
    return urllib.request.urlopen(request, timeout=30).read().decode()

def number(version): return tuple(int(part) for part in version.split("+")[0].split("."))

def pinned():
    lock = (root / "MODULE.bazel.lock").read_text()
    crates = sorted(set(re.findall(r"crates\.io/crates/([A-Za-z0-9_-]+)/([0-9][^/\"]*)/download", lock)))
    names = {name for name, _ in crates}
    assert all(name in names for name in WATCHED), "the lock file lacks a crate that this library uses"
    return crates

def newest(name):
    """The newest version that isn't a trial or taken back. The index's folders are named after a crate's first letters."""
    lines = map(json.loads, ask(f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}").splitlines())
    return max((it["vers"] for it in lines if not it["yanked"] and "-" not in it["vers"].split("+")[0]), key=number)

def check():
    """The report, and how many holes there are."""
    crates, lines, holes = pinned(), [], 0
    queries = [{"package": {"name": name, "ecosystem": "crates.io"}, "version": version} for name, version in crates]
    results = json.loads(ask("https://api.osv.dev/v1/querybatch", {"queries": queries}))["results"]
    for (name, version), result in zip(crates, results, strict=True):
        for hole in result.get("vulns", []):
            holes += 1
            lines.append(f"HOLE  {name} {version}: https://osv.dev/{hole['id']}")
    lines.append(f"{holes} known holes in {len(crates)} crates")
    for name, version in crates:
        if name in WATCHED:
            last = newest(name)
            lines.append(f"{name} {version}" + ("" if number(last) <= number(version) else f", and {last} is out"))
    return lines, holes

def main():
    into = pathlib.Path(sys.argv[2]) if sys.argv[1:2] == ["--into"] else None
    stamp = into and into / "last-good-check"
    if into:
        into.mkdir(parents=True, exist_ok=True)
        # A new lock file is checked at once.
        if stamp.exists() and time.time() - stamp.stat().st_mtime < 20 * 3600 and stamp.stat().st_mtime > (root / "MODULE.bazel.lock").stat().st_mtime:
            return 0
    try:
        lines, holes = check()
        code = 1 if holes else 0
    except Exception as error:
        lines, code = [f"The check failed: {type(error).__name__}: {error}"], 2
    text = "\n".join([f"{datetime.datetime.now():%Y-%m-%d %H:%M}  rattle-tls", *lines, ""])
    print(text, end="")
    if into:
        mark = into / "LOOK-HERE.txt"
        # One failed check is no reason to look, but three days without a good one are.
        if code == 2 and stamp.exists() and time.time() - stamp.stat().st_mtime < 3 * 86400:
            with open(into / "failed.txt", "a") as log: log.write(text)
            return code
        (into / "report.txt").write_text(text)
        if code == 0:
            mark.unlink(missing_ok=True)
            (into / "failed.txt").unlink(missing_ok=True)
        else:
            mark.write_text(text + "\nTo update, build and test: tools/update.sh in this repository. Then rebuild and deploy each program that links it.\n")
        if code != 2: stamp.touch()
    return code

sys.exit(main())
