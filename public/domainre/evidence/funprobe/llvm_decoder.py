"""LLVM's instruction decoder, called in this process through its C interface (llvm-c/Disassembler.h).

Decoding one instruction at an address of our choosing is what lets an analysis follow control flow
instead of reading a section from top to bottom and hoping to stay aligned. On macOS the interface is
exported by the toolchain's libLTO; elsewhere by libLLVM. When neither loads, `available()` is false
and callers fall back to reading objdump's listing.
"""

import ctypes
import ctypes.util
import glob
import os

TRIPLES = {"arm64": b"arm64-apple-darwin", "x86_64": b"x86_64-apple-darwin"}
ELF_TRIPLES = {"arm64": b"aarch64-unknown-linux-gnu", "x86_64": b"x86_64-unknown-linux-gnu"}
# Without "+all" the arm64 decoder knows only the base instruction set: pacibsp prints as a hint and
# retab or ldapr do not decode at all.
FEATURES = {"arm64": b"+all", "x86_64": b""}
CANDIDATES = (
    "/Library/Developer/CommandLineTools/usr/lib/libLTO.dylib",
    "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libLTO.dylib",
)
BRANCH = 1  # LLVMDisassembler_ReferenceType_In_Branch
_LOOKUP = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64),
                           ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p))
_library = None


def _load():
    global _library
    if _library is not None:
        return _library or None
    paths = [os.environ["DOMAINRE_LLVM"]] if os.environ.get("DOMAINRE_LLVM") else []
    paths += list(CANDIDATES) + sorted(glob.glob("/usr/lib/llvm-*/lib/libLLVM*.so*"), reverse=True)
    found = ctypes.util.find_library("LLVM")
    if found:
        paths.append(found)
    for path in paths:
        try:
            library = ctypes.CDLL(path)
            library.LLVMCreateDisasmCPUFeatures.restype = ctypes.c_void_p
            library.LLVMCreateDisasmCPUFeatures.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
                                                            ctypes.c_int, ctypes.c_void_p, _LOOKUP]
            library.LLVMDisasmInstruction.restype = ctypes.c_size_t
            library.LLVMDisasmInstruction.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64,
                                                      ctypes.c_char_p, ctypes.c_size_t]
            library.LLVMDisasmDispose.argtypes = [ctypes.c_void_p]
            if hasattr(library, "lto_initialize_disassembler"):
                library.lto_initialize_disassembler()
            else:
                for part in ("TargetInfo", "TargetMC", "Disassembler"):
                    for target in ("X86", "AArch64"):
                        getattr(library, f"LLVMInitialize{target}{part}")()
        except (OSError, AttributeError):
            continue
        _library = library
        return library
    _library = False
    return None


def available(arch):
    return arch in TRIPLES and _load() is not None


class Decoder:
    """Decode single instructions of one architecture out of a byte string."""

    def __init__(self, arch, fmt="mach-o"):
        library = _load()
        triples = ELF_TRIPLES if fmt == "elf" else TRIPLES
        if library is None or arch not in triples:
            raise ValueError(f"no in-process decoder for {arch} ({fmt})")
        self._library = library
        self._target = None
        # LLVM calls this back only from inside LLVMDisasmInstruction, which returns before decode() does.
        # The object is held here for the decoder's whole life and the context is disposed of first (close).
        self._lookup = _LOOKUP(self._branch)
        self._context = library.LLVMCreateDisasmCPUFeatures(triples[arch], b"", FEATURES[arch], None, 0, None, self._lookup)
        if not self._context:
            raise ValueError(f"LLVM has no disassembler for {arch} ({fmt})")
        self._text = ctypes.create_string_buffer(256)

    def _branch(self, _info, value, kind, _pc, name):
        # LLVM asks what a referenced address is called. For a branch operand the value is the target.
        if kind[0] == BRANCH:
            self._target = value
        kind[0] = 0
        name[0] = None
        return None

    def decode(self, code, offset, address):
        """(length, mnemonic, operands, direct branch target or None), or None where the bytes are not an instruction."""
        if offset < 0 or offset >= len(code):
            return None
        window = code[offset:offset + 16]   # a bytes object: ctypes passes a pointer to its buffer for a void* parameter
        self._target = None
        length = self._library.LLVMDisasmInstruction(self._context, window, len(window), address, self._text, len(self._text))
        if not length:
            return None
        mnemonic, _, operands = self._text.value.decode("ascii", "replace").strip().partition("\t")
        return length, mnemonic.strip(), operands.strip(), self._target

    def close(self):
        if self._context:
            self._library.LLVMDisasmDispose(self._context)
            self._context = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass
