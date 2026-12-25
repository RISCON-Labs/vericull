"""Unpack the ARM64 programs of the Talos set, key them by their own symbol table and strip them.
usage: talos_prep.py <Dataset-1.zip> <out dir>"""
import json, os, sys, zipfile, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import ntlib
Z, root = sys.argv[1:3]; SEEN = ("openssl", "zlib")  # projects that DomainRE has been measured on before (OracleGT, our own set)
def one(n):
    with zipfile.ZipFile(Z) as z: b = z.read(n)
    project, f = n.split("/")[1:]; config, program = f[len("arm64-"):].split("_", 1); name = f"{project}__{config}__{program}"
    try:
        lo, hi = ntlib.text(b); t = ntlib.truth(b, lo, hi)
        for eh in (True, False):
            s = ntlib.strip(b, eh); ntlib.check_strip(b, s, eh); w = os.path.join(root, "in", "table" if eh else "notable"); os.makedirs(w, exist_ok=True); open(os.path.join(w, name), "wb").write(s)
    except (ValueError, StopIteration, AssertionError) as e: return {"id": name, "error": repr(e)}
    return {"id": name, "unit": f"{project}/{program}", "project": project, "config": config, "seen_project": project in SEEN, "text": [lo, hi], "language": ntlib.language(b), "functions": len(t["starts"]), **t}
if __name__ == "__main__":
    names = sorted(n for n in zipfile.ZipFile(Z).namelist() if "/arm64-" in n)
    with cf.ProcessPoolExecutor(6) as ex: rows = list(ex.map(one, names, chunksize=8))
    bad = [r for r in rows if "error" in r]; rows = [r for r in rows if "error" not in r]
    json.dump(rows, open(os.path.join(root, "truth.json"), "w")); json.dump(bad, open(os.path.join(root, "skipped.json"), "w"), indent=1)
    for k in (False, True): w = [r for r in rows if r["seen_project"] is k]; print("seen project" if k else "new project", len(w), "programs", sum(r["functions"] for r in w), "functions", len({r["unit"] for r in w}), "units")
    print("skipped", len(bad), bad[:3], "largest text", max(r["text"][1] - r["text"][0] for r in rows))
