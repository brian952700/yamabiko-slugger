# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fill the package manager files under packaging/<program>/ for one release.

    python -u packaging/render.py VERSION DIST OUT [--src-sha256 SHA] [--date YYYY-MM-DD]

DIST is where deploy/build-release.sh left the archives and SHA256SUMS-VERSION;
the files for each program with archives there are written under OUT, with the
version, the release download URLs and their SHA-256 filled in. What only
exists once the tag is public -- the source tarball's SHA-256 (--src-sha256),
Nix's hashes, a maintainer address -- stays as a {{...}} placeholder, and the
script lists every one left, file by file, so that nothing half-filled is
submitted unnoticed.
"""
import argparse
import datetime
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = "https://github.com/AFK-in-RL/%s"
ARCHIVE = re.compile(r"^(?P<prog>tsubasa|yamabiko)-(?P<ver>.+)-(?P<os>[a-z0-9]+)-(?P<arch>[a-z0-9]+)\.(tar\.gz|zip)$")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("version")
    ap.add_argument("dist")
    ap.add_argument("out")
    ap.add_argument("--src-sha256", default="")
    ap.add_argument("--date", default=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))
    a = ap.parse_args()

    sums = os.path.join(a.dist, "SHA256SUMS-" + a.version)
    if not os.path.exists(sums):
        sys.exit("render: no %s" % sums)
    keys = {}
    for line in open(sums, encoding="utf-8"):
        f = line.split()
        if len(f) != 2:
            continue
        name = f[1].lstrip("*")
        m = ARCHIVE.match(name)
        if not m or m["ver"] != a.version:
            continue
        k = "%s-%s-%s" % (m["prog"], m["os"], m["arch"])
        keys["SHA256:" + k] = f[0]
        keys["URL:" + k] = (REPO % m["prog"]) + "/releases/download/v%s/%s" % (a.version, name)
    progs = sorted({k.split(":")[1].split("-")[0] for k in keys})
    if not progs:
        sys.exit("render: no release archives for %s in %s" % (a.version, sums))

    fill = dict(keys)
    fill["VERSION"] = a.version
    fill["VERSION_CHOCO"] = a.version.replace("-rc.", "-rc")
    fill["VERSION_TERMUX"] = a.version.replace("-", "~", 1)
    fill["DATE"] = a.date
    if a.src_sha256:
        fill["SRC_SHA256"] = a.src_sha256

    left = {}
    missing = []
    for prog in progs:
        src = os.path.join(HERE, prog)
        if not os.path.isdir(src):
            print("render: no packaging/%s here, skipped" % prog)
            continue
        for d, _, files in os.walk(src):
            for fn in sorted(files):
                path = os.path.join(d, fn)
                rel = os.path.relpath(path, HERE)
                text = open(path, encoding="utf-8").read()

                def sub(m):
                    k = m.group(1)
                    if k in fill:
                        return fill[k]
                    if k.startswith(("URL:", "SHA256:")):
                        missing.append("%s: %s (no such archive in %s)" % (rel, k, sums))
                    left.setdefault(rel, []).append(k)
                    return m.group(0)

                text = re.sub(r"\{\{([A-Za-z0-9_:\-]+)\}\}", sub, text)
                dst = os.path.join(a.out, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "w", encoding="utf-8", newline="\n") as w:
                    w.write(text)
    if missing:
        sys.exit("render: archives the files need are not in this release:\n  " + "\n  ".join(missing))
    print("render: %s %s written under %s" % (" and ".join(progs), a.version, a.out))
    if left:
        print("still to fill before submitting:")
        for rel in sorted(left):
            print("  %s: %s" % (rel, ", ".join(sorted(set(left[rel])))))


if __name__ == "__main__":
    main()
