"""Fetch the drawn packages, check their SHA-256, unpack each into its own folder, and pair programs with their debug files.
usage: deb_get.py <picked.json> <work dir> [programs per package]"""
import concurrent.futures as cf, hashlib, json, os, subprocess, sys, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import ntlib
picked, root = json.load(open(sys.argv[1])), sys.argv[2]; per = int(sys.argv[3]) if len(sys.argv) > 3 else 2
def get(url, sha, path):
    if not os.path.exists(path):
        for turn in range(3):
            try:
                with urllib.request.urlopen(url, timeout=60) as r: b = r.read()
                break
            except OSError:
                if turn == 2: raise
        open(path + ".part", "wb").write(b); os.replace(path + ".part", path)
    if hashlib.sha256(open(path, "rb").read()).hexdigest() != sha: raise ValueError("hash mismatch")
def one(p):
    d = os.path.join(root, "pkg", p["package"]); os.makedirs(d, exist_ok=True); rows = []
    try:
        get("https://deb.debian.org/debian/" + p["deb"], p["deb_sha256"], d + "/a.deb"); get("https://deb.debian.org/debian-debug/" + p["dbg"], p["dbg_sha256"], d + "/d.deb")
        for k in "ad":
            os.makedirs(f"{d}/{k}", exist_ok=True); subprocess.run(["dpkg-deb", "-x", f"{d}/{k}.deb", f"{d}/{k}"], check=True, capture_output=True)
        for w, _, names in os.walk(d + "/a"):
            for n in names:
                f = os.path.join(w, n)
                if os.path.islink(f) or not os.path.isfile(f) or open(f, "rb").read(4) != b"\x7fELF": continue
                b = open(f, "rb").read()
                try: lo, hi = ntlib.text(b); bid = ntlib.build_id(b)
                except (ValueError, StopIteration): continue
                if not bid or b[16] not in (2, 3) or hi <= lo: continue
                g = f"{d}/d/usr/lib/debug/.build-id/{bid[:2]}/{bid[2:]}.debug"
                if os.path.exists(g): rows.append((hashlib.sha256(os.path.relpath(f, d).encode()).hexdigest(), f, g, bid))
    except (OSError, ValueError, subprocess.CalledProcessError) as e: return p, [], repr(e)[:200]
    return p, sorted(rows)[:per], None
used, out, bad = set(), [], []
with cf.ThreadPoolExecutor(8) as ex: got = list(ex.map(one, picked))
for p, rows, err in got:
    if err: bad.append((p["package"], err))
    for _, f, g, bid in rows:
        if bid in used: continue
        used.add(bid); b, dbg = open(f, "rb").read(), open(g, "rb").read(); lo, hi = ntlib.text(b)
        if ntlib.text(dbg) != (lo, hi): bad.append((f, "text differs in the debug file")); continue
        try: t = ntlib.truth(dbg, lo, hi)
        except (ValueError, StopIteration) as e: bad.append((f, repr(e))); continue
        name = p["package"] + "__" + os.path.basename(f)
        if any(r["id"] == name for r in out): name += "." + bid[:8]
        row = {"id": name, "unit": p["source"], "text": [lo, hi], "language": ntlib.language(b, dbg), "functions": len(t["starts"]), **t}
        for eh in (True, False):
            s = ntlib.strip(b, eh); ntlib.check_strip(b, s, eh); w = os.path.join(root, "in", "table" if eh else "notable"); os.makedirs(w, exist_ok=True); open(os.path.join(w, name), "wb").write(s)
        out.append(row)
json.dump(out, open(os.path.join(root, "truth.json"), "w")); json.dump(bad, open(os.path.join(root, "skipped.json"), "w"), indent=1)
lang = {}
for r in out: a = lang.setdefault(r["language"], [0, 0]); a[0] += 1; a[1] += r["functions"]
assert len({r["id"] for r in out}) == len(out) == len(os.listdir(os.path.join(root, "in", "table")))
print("programs", len(out), "sources", len({r["unit"] for r in out}), "functions", sum(r["functions"] for r in out), "by language", lang, "skipped", len(bad), bad[:3])
