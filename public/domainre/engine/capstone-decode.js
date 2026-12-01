// Capstone (WebAssembly) decoding one arm64 code section, for the analysis running in Pyodide.
// The same file is loaded by the browser worker (importScripts) and by the Node test server
// (require), so what is measured on a desk is the code that runs in a visitor's browser.
//
// Text comes back as one line per four bytes, "mnemonic\toperands", empty where Capstone reads no
// instruction. The Python side asks for a run of lines at a time: one call across the
// JavaScript boundary per instruction would cost more than the decoding.
(function (root) {
  "use strict";
  const INSN = 240;        // sizeof(cs_insn) in this build: id +0, size +16, mnemonic +42, op_str +74
  const CHUNK = 1 << 16;

  function createCapstoneDecoder(cs) {
    const handlePtr = cs._malloc(4);
    const opened = cs.ccall("cs_open", "number", ["number", "number", "pointer"], [cs.ARCH_ARM64, cs.MODE_LITTLE_ENDIAN, handlePtr]);
    if (opened !== 0) throw new Error("cs_open failed with code " + opened);
    const handle = cs.getValue(handlePtr, "i32");
    // Without this Capstone stops at the first word it cannot read; with it the word comes back as ".byte".
    cs.ccall("cs_option", "number", ["number", "number", "number"], [handle, cs.OPT_SKIPDATA, cs.OPT_ON]);
    const buffer = cs._malloc(CHUNK), out = cs._malloc(4);
    const packed = cs.ccall("cs_version", "number", ["pointer", "pointer"], [0, 0]);
    let lines = [];

    // One line per whole four-byte word of `bytes`, placed by where each instruction starts, so that
    // whatever length Capstone gives a stretch it cannot read, line N is always the word at byte 4N.
    function decode(bytes, address, into) {
      cs.writeArrayToMemory(bytes, buffer);
      const count = cs._cs_disasm(handle, buffer, bytes.length, BigInt(address), 0, out);
      const first = cs.getValue(out, "i32");
      const words = bytes.length >> 2;
      const found = new Array(words).fill("");
      let done = 0;
      for (let i = 0; i < count; i++) {
        const at = first + i * INSN;
        const size = cs.getValue(at + 16, "i16");
        if (cs.getValue(at, "i32") !== 0 && size === 4 && (done & 3) === 0 && (done >> 2) < words) {
          found[done >> 2] = cs.UTF8ToString(at + 42) + "\t" + cs.UTF8ToString(at + 74);
        }
        done += size;
      }
      if (count) cs._cs_free(first, count);
      for (let i = 0; i < words; i++) into.push(found[i]);
    }

    return {
      version: (packed >> 8) + "." + (packed & 255),
      /** Decode a whole section. `bytes` is a Uint8Array, `base` the address of its first byte. */
      prepare(bytes, base, progress) {
        lines = [];
        const start = BigInt(base);
        for (let at = 0; at < bytes.length; at += CHUNK) {
          decode(bytes.subarray(at, Math.min(bytes.length, at + CHUNK)), start + BigInt(at), lines);
          if (progress) progress(Math.min(bytes.length, at + CHUNK), bytes.length);
        }
        return lines.length;
      },
      /** Lines `first` to `first + count - 1` of the prepared section, joined by newlines. */
      lines(first, count) {
        return lines.slice(first, first + count).join("\n");
      },
      /** One word that does not sit on a four-byte boundary of the section. */
      one(bytes, address) {
        const found = [];
        decode(bytes.subarray(0, 4), address, found);
        return found.length ? found[0] : "";
      },
      release() {
        lines = [];
      },
    };
  }

  if (typeof module === "object" && module.exports) module.exports = { createCapstoneDecoder };
  else root.createCapstoneDecoder = createCapstoneDecoder;
})(typeof self !== "undefined" ? self : globalThis);
