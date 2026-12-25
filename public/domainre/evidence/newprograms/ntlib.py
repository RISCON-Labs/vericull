"""ELF reading, stripping and the answer key for the new-data test. Standard library only.
Answer key (GROUND_TRUTH_SPEC.md 1.0): FUNC and IFUNC symbols inside .text, minus '.cold' parts. An end is start + the
largest nonzero size among the names at that address; a start with no size is scored as a start only."""
import struct
SH = "<IIQQQQIIQQ"
def sections(b):
    if b[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", b, 18)[0] != 183: raise ValueError("not a 64-bit AArch64 ELF")
    off = struct.unpack_from("<Q", b, 40)[0]; size, num, sx = struct.unpack_from("<HHH", b, 58)
    if not off or size != 64 or not num: raise ValueError("no section table")
    H = [list(struct.unpack_from(SH, b, off + i * 64)) for i in range(num)]; s = H[sx][4]
    return [(b[s + h[0]:b.index(b"\0", s + h[0])].decode("latin1"), h) for h in H], sx
def segments(b):
    off = struct.unpack_from("<Q", b, 32)[0]; size, num = struct.unpack_from("<HH", b, 54)
    return [(off + i * size, struct.unpack_from("<IIQQQQQQ", b, off + i * size)) for i in range(num)]
def text(b):
    h = next(h for n, h in sections(b)[0] if n == ".text"); return h[3], h[3] + h[5]
def build_id(b):
    for n, h in sections(b)[0]:
        if n == ".note.gnu.build-id": return b[h[4] + 16:h[4] + h[5]].hex()
def truth(b, lo, hi):
    """Starts and (start, end) pairs named by the .symtab of b, which may be the separate debug file of the program."""
    S, _ = sections(b); sizes, cold, seen = {}, set(), 0
    for n, h in S:
        if h[1] != 2: continue
        names = S[h[6]][1][4]
        for at in range(h[4], h[4] + h[5], 24):
            i, info, _, shn, v, z = struct.unpack_from("<IBBHQQ", b, at)
            if info & 15 not in (2, 10) or not 0 < shn < 0xff00 or not lo <= v < hi: continue
            seen += 1; name = b[names + i:b.index(b"\0", names + i)].decode("latin1")
            if ".cold" in name: cold.add(v)
            else: sizes[v] = max(sizes.get(v, 0), z)
    if not seen: raise ValueError("no function symbols")
    return {"starts": sorted(sizes), "bounds": sorted((v, min(v + z, hi)) for v, z in sizes.items() if z),
            "nosize": sorted(v for v, z in sizes.items() if not z), "cold": sorted(cold - set(sizes))}
DROP = (".symtab", ".strtab", ".gnu_debuglink", ".gnu_debugdata", ".gnu_debugaltlink")
EH = (".eh_frame", ".eh_frame_hdr")
def strip(b, eh=True):
    """The program without symbols and debug data, and without the unwind table when eh is False. Loaded bytes keep their place."""
    S, sx = sections(b); out = bytearray(b)
    gone = {i for i, (n, h) in enumerate(S) if n in DROP or n.startswith((".debug", ".zdebug")) or h[1] == 2 or (not eh and n in EH)}
    for i in gone:
        n, h = S[i]
        if h[2] & 2 and n not in EH: gone = gone - {i}
        elif n in EH: out[h[4]:h[4] + h[5]] = bytes(h[5])
    if not eh:
        for at, p in segments(b):
            if p[0] == 0x6474e550: struct.pack_into("<I", out, at, 0)
    end = max([p[2] + p[5] for _, p in segments(b)] + [h[4] + h[5] for _, h in S if h[2] & 2 and h[1] != 8])
    keep = [i for i in range(len(S)) if i not in gone]; new = {i: k for k, i in enumerate(keep)}; tail = bytearray(); rows = []
    for i in keep:
        n, h = S[i]; h = list(h)
        if i and not h[2] & 2 and h[1] != 8:
            while (end + len(tail)) % max(h[8], 1): tail += b"\0"
            at = end + len(tail); tail += b[h[4]:h[4] + h[5]]; h[4] = at
        if h[1] in (4, 9) and h[2] & 0x40 or h[1] == 17: h[7] = new.get(h[7], 0)
        h[6] = new.get(h[6], 0); rows.append(struct.pack(SH, *h))
    out = out[:end] + tail
    while len(out) % 8: out += b"\0"
    struct.pack_into("<Q", out, 40, len(out)); struct.pack_into("<HH", out, 60, len(rows), new[sx])
    return bytes(out + b"".join(rows))
def check_strip(b, s, eh):
    """Every loaded byte is unchanged except the removed table, and no name or debug section is left."""
    A, B = bytearray(b), bytearray(s); S, _ = sections(b); names = [n for n, _ in sections(s)[0]]
    for at, p in segments(b):
        if p[0] == 0x6474e550 and not eh: A[at:at + 4] = bytes(4)
    for n, h in S:
        if n in EH and not eh: A[h[4]:h[4] + h[5]] = bytes(h[5])
    for x in (A, B): x[40:48] = bytes(8); x[60:64] = bytes(4)
    loads = [p for _, p in segments(b) if p[0] == 1]
    assert all(A[p[2]:p[2] + p[5]] == B[p[2]:p[2] + p[5]] for p in loads), "loaded bytes changed"
    assert not [n for n, h in sections(s)[0] if not h[2] & 2 and (n in DROP or n.startswith((".debug", ".zdebug")))] and all(h[1] != 2 for _, h in sections(s)[0])
    assert eh or not [n for n in names if n in EH]; assert text(b) == text(s)
def language(b, syms=b""):
    S, _ = sections(b); names = {n for n, _ in S}; c = next((b[h[4]:h[4] + h[5]] for n, h in S if n == ".comment"), b"")
    if names & {".gopclntab", ".note.go.buildid"}: return "go"
    if b"GHC " in c: return "haskell"
    if b"caml_startup" in syms or b"caml_startup" in b: return "ocaml"
    if b"rustc version" in c or b"/rustc/" in b: return "rust"
    return "c/c++"
