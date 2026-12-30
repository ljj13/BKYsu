#!/usr/bin/env python3
"""Re-layout an out-of-tree kernel module for a Clang-CFI target kernel.

A module built out-of-tree can carry a different ``struct module`` layout than
the one the target kernel was compiled with.  This helper copies the
``.gnu.linkonce.this_module`` section, its relocation offsets and its symbol
size from a reference module that the target kernel accepts (the template)
into the freshly built module, optionally rewriting the embedded module name.

Usage:
    make_cfi_compatible.py <built.ko> <template.ko> <out.ko> [module_name]

Requires pyelftools.  Only the module metadata section is changed; code and
data sections of <built.ko> are kept byte for byte.
"""
import struct
import sys

try:
    from elftools.elf.elffile import ELFFile
except ImportError:  # pragma: no cover
    sys.stderr.write("error: pyelftools is required (pip install pyelftools)\n")
    raise SystemExit(2)

SECTION = ".gnu.linkonce.this_module"
RELA_SECTION = ".rela.gnu.linkonce.this_module"

# struct module.name is a 56-byte array at offset 0x18 in this ABI.
NAME_OFFSET = 0x18
NAME_SIZE = 56


def usage(rc):
    sys.stderr.write(__doc__.split("\n\n")[2] + "\n" if rc == 2 else "")
    raise SystemExit(rc)


def main(argv):
    if len(argv) < 4 or len(argv) > 5 or argv[1] in ("-h", "--help"):
        usage(0 if len(argv) == 2 and argv[1] in ("-h", "--help") else 2)
    src, tmpl, out = argv[1], argv[2], argv[3]
    modname = argv[4] if len(argv) > 4 else None

    with open(tmpl, "rb") as f:
        te = ELFFile(f)
        ts = te.get_section_by_name(SECTION)
        if ts is None:
            raise SystemExit("error: template %s has no %s section" % (tmpl, SECTION))
        tdata = ts.data()
        tsize = ts["sh_size"]
        tr = te.get_section_by_name(RELA_SECTION)
        toffs = [r["r_offset"] for r in tr.iter_relocations()] if tr is not None else []
        print("template", hex(tsize), [hex(x) for x in toffs])

    if modname is not None:
        oldname = tdata[NAME_OFFSET:NAME_OFFSET + NAME_SIZE].split(b"\0", 1)[0]
        encoded = modname.encode("ascii")
        assert 0 < len(encoded) < NAME_SIZE
        tdata = (tdata[:NAME_OFFSET] + encoded.ljust(NAME_SIZE, b"\0")
                 + tdata[NAME_OFFSET + NAME_SIZE:])
        print("patched template module name", oldname, "->", encoded)

    with open(src, "rb") as f:
        buf = bytearray(f.read())
    with open(src, "rb") as f:
        el = ELFFile(f)
        sec = el.get_section_by_name(SECTION)
        if sec is None:
            raise SystemExit("error: %s has no %s section" % (src, SECTION))
        off = sec["sh_offset"]
        size = sec["sh_size"]
        print("original", hex(size), "offset", hex(off))
        if not (tsize == 0x380 and size == 0x3C0):
            raise SystemExit(
                "error: unexpected %s sizes: template=0x%x built=0x%x "
                "(expected 0x380 and 0x3c0)" % (SECTION, tsize, size))
        buf[off:off + tsize] = tdata
        buf[off + tsize:off + size] = b"\0" * (size - tsize)
        # ELF64 little-endian section header sh_size at +32.
        eh = el.header
        shentsize = eh["e_shentsize"]
        shoff = eh["e_shoff"]
        idx = None
        for i, s in enumerate(el.iter_sections()):
            if s.name == SECTION:
                idx = i
        assert idx is not None
        struct.pack_into("<Q", buf, shoff + idx * shentsize + 32, tsize)
        # Patch relocation entries to the template offsets.
        rs = el.get_section_by_name(RELA_SECTION)
        if rs is not None or toffs:
            roff = rs["sh_offset"]
            entsz = rs["sh_entsize"]
            n = rs["sh_size"] // entsz
            assert n == len(toffs)
            for i, to in enumerate(toffs):
                struct.pack_into("<Q", buf, roff + i * entsz, to)
        # Optional symbol st_size for __this_module.
        symtab = el.get_section_by_name(".symtab")
        if symtab is not None:
            for i, sym in enumerate(symtab.iter_symbols()):
                if sym.name == "__this_module":
                    so = symtab["sh_offset"] + i * symtab["sh_entsize"]
                    struct.pack_into("<Q", buf, so + 16, tsize)  # st_size at +16 in Elf64_Sym
                    print("patched sym", i, hex(sym["st_size"]), "->", hex(tsize))
    with open(out, "wb") as f:
        f.write(buf)
    print("wrote", out, len(buf), "bytes")


if __name__ == "__main__":
    main(sys.argv)
