"""Draw Debian 13 arm64 source packages at random from the two official lists. Nothing but the lists is read here.
usage: deb_pick.py <Packages.xz> <Packages-debug.xz> <seed> <count> <out.json>"""
import json, lzma, random, re, sys
main_list, debug_list, seed, count, out = sys.argv[1:6]
# projects that DomainRE has already been measured on (OracleGT, FunProbe, our own set) or that the Talos set brings
KNOWN = set("""coreutils binutils findutils diffutils openssl nginx lighttpd mysql mariadb mysql-8.0 busybox vsftpd proftpd proftpd-dfsg exim4
memcached sqlite3 filezilla putty protobuf glibc gzip bzip2 hmmer milc lbm povray soplex mcf gobmk sjeng libquantum h264 x264 omnetpp astar perl gcc
cjson cmark lua5.1 lua5.2 lua5.3 lua5.4 mbedtls tinyxml2 zlib brotli expat libjsoncpp libtommath libyaml pcre2 libzstd clamav curl nmap unrar-nonfree z3""".split())
KNOWN_RE = re.compile(r"^(gcc-|llvm-toolchain|linux|binutils|mysql|mariadb|lua5|openssl|cross-toolchain|gcc-defaults|glibc)")
def records(path):
    r = {}
    with lzma.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line == "\n": yield r; r = {}
            elif line[0] not in " \t" and ": " in line: k, v = line.rstrip("\n").split(": ", 1); r[k] = v
    if r: yield r
debug = {r["Package"][:-7]: r for r in records(debug_list) if r["Package"].endswith("-dbgsym") and r["Architecture"] == "arm64" and r.get("Build-Ids")}
bysource = {}; seen = 0
for r in records(main_list):
    d = debug.get(r["Package"])
    if r["Architecture"] != "arm64" or not d or d["Version"] != r["Version"]: continue
    seen += 1; src = r.get("Source", r["Package"]).split(" ")[0]
    if src in KNOWN or KNOWN_RE.match(src) or int(r["Size"]) + int(d["Size"]) > 40_000_000: continue
    bysource.setdefault(src, []).append((r, d))
rng = random.Random(int(seed)); names = sorted(bysource); rng.shuffle(names); picked = []
for s in names[:int(count)]:
    r, d = rng.choice(sorted(bysource[s], key=lambda x: x[0]["Package"]))
    picked.append({"source": s, "package": r["Package"], "version": r["Version"], "section": r.get("Section"),
                   "deb": r["Filename"], "deb_size": int(r["Size"]), "deb_sha256": r["SHA256"], "dbg": d["Filename"], "dbg_size": int(d["Size"]), "dbg_sha256": d["SHA256"]})
json.dump(picked, open(out, "w"), indent=1)
print("packages with a debug package of the same version", seen, "| sources left after the rules", len(names), "| drawn", len(picked), "| bytes", sum(p["deb_size"] + p["dbg_size"] for p in picked))
