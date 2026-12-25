"""Score raw answers against the answer key. usage: nt_score.py <truth.json> <out.json> <ours> <holdout units> <name>=<answers folder>... [--ids file] [--where key=value]
A program that a reader could not finish counts as an empty answer. Units are source packages (Debian) or programs (Talos)."""
import json, os, random, sys
from concurrent.futures import ProcessPoolExecutor
DRAWS, READY = 10000, 400
def end_of(s, body, nxt, hi):
    """The rule of GROUND_TRUTH_SPEC.md 4.2, the same for every reader: the last byte of the body before the next start."""
    v = [(a, b) for a, b in body if s <= a < b <= hi]
    if not v: return None
    w = [b for _, b in v if b <= nxt]
    if w: return max(w)
    at = [b for a, b in v if a == s]; return max(at) if at else max(b for _, b in v)
def one(job):
    row, sources = job; lo, hi = row["text"]; truth = set(row["starts"]); ends = {tuple(x) for x in row["bounds"]}; nosize = set(row["nosize"]); cold = set(row["cold"]); out = {}
    for who, where in sources:
        f = os.path.join(where, row["id"] + ".json"); a = json.load(open(f)) if os.path.exists(f) else {"error": "missing"}
        got = sorted({v for v in a.get("s", ()) if lo <= v < hi}); S = set(got); r = a.get("r", {}); E = set()
        for i, s in enumerate(got):
            e = end_of(s, r.get(str(s)) or (), got[i + 1] if i + 1 < len(got) else hi, hi)
            if e and s not in nosize: E.add((s, e))
        out[who] = [len(S & truth), len(S - truth), len(truth - S)] + ([None] * 3 if a.get("starts_only") else [len(E & ends), len(E - ends), len(ends - E)]) + [a.get("error"), a.get("wall", 0), len(S & cold)]
    return row["id"], row["unit"], out
def f1(t, f, n): return 200 * t / (2 * t + f + n) if t else 0.0
def main():
    args = sys.argv[1:]; ids = None; where = []
    while "--ids" in args: i = args.index("--ids"); ids = set(open(args[i + 1]).read().split("\n")); del args[i:i + 2]
    while "--where" in args: i = args.index("--where"); where.append(args[i + 1].split("=", 1)); del args[i:i + 2]
    truth, out, ours, size = args[:4]; sources = [tuple(a.split("=", 1)) for a in args[4:]]
    rows = [r for r in json.load(open(truth)) if (ids is None or r["id"] in ids) and all(str(r.get(k)) == v for k, v in where)]
    with ProcessPoolExecutor(6) as ex: got = list(ex.map(one, [(r, sources) for r in rows], chunksize=4))
    units = sorted({u for _, u, _ in got}); at = {u: i for i, u in enumerate(units)}; n = len(units); names = [w for w, _ in sources]
    cell = {w: [[0] * 6 for _ in units] for w in names}; starts_only = {w: any(o[w][3] is None for *_, o in got) for w in names}
    for _, u, o in got:
        for w in names:
            for k in range(6): cell[w][at[u]][k] += o[w][k] or 0
    def lead(draw, w, k): 
        a = [sum(cell[ours][i][k + j] for i in draw) for j in range(3)]; b = [sum(cell[w][i][k + j] for i in draw) for j in range(3)]; return f1(*a), f1(*b)
    rng = random.Random(20261225); draws = [[rng.randrange(n) for _ in range(n)] for _ in range(DRAWS)]; band = lambda v: [round(sorted(v)[int(len(v) * q)], 4) for q in (.025, .975)]
    res = {"programs": len(got), "units": n, "functions": sum(len(r["starts"]) for r in rows), "ends": sum(len(r["bounds"]) for r in rows), "holdout_units": int(size), "scores": {}}
    for w in names:
        s = res["scores"][w] = {"failed": sum(bool(o[w][6]) for *_, o in got), "failures": [[i, str(o[w][6])[:160]] for i, _, o in got if o[w][6]][:12], "seconds": round(sum(o[w][7] for *_, o in got)), "slowest": max(o[w][7] for *_, o in got), "cold_as_start": sum(o[w][8] for *_, o in got)}
        for label, k in (("start", 0), ("end", 3)):
            if k and starts_only[w]: continue
            t, f, m = (sum(c[k + j] for c in cell[w]) for j in range(3)); pairs = [lead(d, w, k) for d in draws]
            s[label] = {"tp": t, "fp": f, "fn": m, "precision": round(100 * t / (t + f), 4) if t else 0, "recall": round(100 * t / (t + m), 4) if t else 0, "f1": round(f1(t, f, m), 4), "ci95": band([b for _, b in pairs])}
            if w != ours: s[label]["our_lead"] = round(lead(range(n), ours, k)[1] - f1(t, f, m), 4); s[label]["our_lead_ci95"] = band([a - b for a, b in pairs])
        s["worst"] = [[i, *o[w][:3]] for i, _, o in sorted(got, key=lambda g: -(g[2][w][1] + g[2][w][2]))[:12]]
    # readiness: a holdout of the planned size drawn from these units, and every gate asked at once with its own interval
    ready = random.Random(7); size = int(size); passed = 0; broke = {}
    gates = [(w, l, k) for w in names if w != ours and not w.startswith("domainre") for l, k in (("start", 0), ("end", 3)) if not (k and starts_only[w])]
    for _ in range(READY):
        pick = [ready.randrange(n) for _ in range(size)]; ok = True; inner = [[pick[ready.randrange(size)] for _ in range(size)] for _ in range(200)]
        for w, l, k in gates:
            v = sorted(a - b for a, b in (lead(d, w, k) for d in inner))
            if v[5] <= 0: ok = False; broke[w + " " + l] = broke.get(w + " " + l, 0) + 1
        passed += ok
    res["ready"] = {"joint_pass_rate": passed / READY, "draws": READY, "gates": len(gates), "broken_by": broke}
    json.dump(res, open(out, "w"), indent=1)
    print({k: v for k, v in res.items() if k not in ("scores",)})
    for w, s in res["scores"].items():
        for l in ("start", "end"):
            if l in s: x = s[l]; print(f"{w:11} {l:5} F1 {x['f1']:8.4f} {x['ci95']} tp {x['tp']} fp {x['fp']} fn {x['fn']} lead {x.get('our_lead')} {x.get('our_lead_ci95')} failed {s['failed']} cold {s['cold_as_start']} {s['seconds']}s max {s['slowest']}")
if __name__ == "__main__": main()
