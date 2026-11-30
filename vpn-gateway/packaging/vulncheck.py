#!/usr/bin/python3
# Roswell VPN Gateway: the build's check for known vulnerabilities (D284).
#
# Everything the product is built from that is not its own code is compiled
# into its programs: the Go standard library and the modules of go.mod.
# Nobody updates that on a gateway but a new release of the product, so the
# build asks the Go vulnerability database (govulncheck) about all of it and
# fails when the product calls code with a known vulnerability.
#
# packaging/vulncheck-accepted.txt lists the findings that are accepted,
# each with the reason: a line "GO-YYYY-NNNN reason". A finding in the Go
# standard library is fixed by building with a newer Go.
#
# Usage: vulncheck.py [govulncheck]; VULNCHECK=report prints and does not fail.
import json, os, subprocess, sys

tool = sys.argv[1] if len(sys.argv) > 1 else "govulncheck"
here = os.path.dirname(os.path.abspath(__file__))
accepted = {}
for line in open(os.path.join(here, "vulncheck-accepted.txt")):
    line = line.strip()
    if line and not line.startswith("#"):
        ident, _, why = line.partition(" ")
        accepted[ident] = why.strip()

try:
    run = subprocess.run([tool, "-format", "json", "./..."], capture_output=True, text=True, timeout=600)
except (OSError, subprocess.TimeoutExpired) as e:
    sys.exit("vulncheck: govulncheck could not be run (%s). The build needs it, and the network for its database." % e)
found, titles, dec, pos, text = {}, {}, json.JSONDecoder(), 0, run.stdout
while True:
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos >= len(text):
        break
    try:
        msg, pos = dec.raw_decode(text, pos)
    except ValueError:
        sys.exit("vulncheck: govulncheck's answer could not be read:\n" + run.stderr[-2000:])
    if "osv" in msg:
        titles[msg["osv"]["id"]] = msg["osv"].get("summary", "")
    f = msg.get("finding")
    # Only what the product calls: a trace that ends in a function.
    if f and f.get("trace") and f["trace"][0].get("function"):
        t = f["trace"][0]
        found.setdefault(f["osv"], (t.get("module", ""), t.get("version", ""), f.get("fixed_version", "")))
if not titles and run.returncode not in (0, 3):
    sys.exit("vulncheck: govulncheck failed:\n" + run.stderr[-2000:])

std = {k: v for k, v in found.items() if v[0] == "stdlib" and k not in accepted}
other = {k: v for k, v in found.items() if v[0] != "stdlib" and k not in accepted}
for k in sorted(found):
    if k in accepted:
        print("vulncheck: accepted %s (%s): %s" % (k, found[k][0], accepted[k]))
for k in sorted(accepted):
    if k not in found:
        print("vulncheck: %s is accepted but no longer found: take it out of vulncheck-accepted.txt" % k)
for k, (mod, ver, fixed) in sorted(other.items()):
    print("vulncheck: %s in %s %s, fixed in %s: %s" % (k, mod, ver, fixed or "no release yet", titles.get(k, "")))
if std:
    def num(v):
        return [int(x) for x in v.lstrip("v").replace("go", "").split("-")[0].split(".") if x.isdigit()]
    need = max((v[2] for v in std.values() if v[2]), key=num, default="")
    print("vulncheck: %d in the Go standard library of %s (%s); a build with Go %s or later has none of them"
          % (len(std), next(iter(std.values()))[1], ", ".join(sorted(std)[:6]) + (" ..." if len(std) > 6 else ""), need.lstrip("v")))
if not std and not other:
    print("vulncheck: nothing known that the product calls")
    sys.exit(0)
if os.environ.get("VULNCHECK") == "report":
    print("vulncheck: VULNCHECK=report, so the build goes on")
    sys.exit(0)
sys.exit("vulncheck: the product calls code with known vulnerabilities; update what has them, or accept one with its reason in packaging/vulncheck-accepted.txt")
