from dataclasses import dataclass
import subprocess
import sys
import re
from pathlib import Path
import logging
from typing import List

log = logging.getLogger(__name__)

@dataclass
class QseeReloc:
    name: str
    offset: int
    symbol_value: int
    r_type: str
    addend: int = 0
    # Whether the dynamic symbol is defined in the image. An undefined symbol
    # may still carry a nonzero value (a PLT address some linkers leave), and
    # that value is not the function's code.
    defined: bool = True

    def __repr__(self):
        return f"QseeReloc('{self.name}', {(self.offset):#016x}, {(self.symbol_value):#016x}, {(self.addend):#016x})"

def _undefined_dynamic_symbols(ta_path: Path) -> set:
    raw = subprocess.check_output(
        ["readelf", "-s", "--use-dynamic", "--wide", ta_path.as_posix()]
    ).decode()
    undefined = set()
    for l in raw.split("\n"):
        fields = l.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(fields) >= 8 and fields[0].endswith(":") and fields[6] == "UND":
            undefined.add(fields[7].split("@")[0])
    return undefined


def qsee_read_relocs(ta_path: Path) -> List[QseeReloc]:
    undefined = _undefined_dynamic_symbols(ta_path)
    raw = subprocess.check_output(
        ["readelf", "-r","--use-dynamic", "--wide", ta_path.as_posix()]
    ).decode()
    plt_off = raw.find("'PLT' relocation section")
    plt = raw[plt_off:]
    plt_lines = plt.split("\n")
    plt_lines = plt_lines[2:]
    out: List[QseeReloc] = []
    for l in plt_lines:
        mtch = re.match(
            # A symbol name may hold digits (TEE_CloseAndDeletePersistentObject1);
            # `[a-zA-Z_]+` dropped every such import and left its slot at 0.
            r"([0-9a-f]+) +([0-9a-f]+) +(R_AARCH64_JUMP_SLOT|[a-zA-Z_0-9]+) +([0-9a-f]{16}) +([a-zA-Z_][a-zA-Z_0-9]*) \+",
            l,
        )
        if not mtch:
            log.warning("qsee_read_relocs no match %s", l)
            continue
        offset_value = int(mtch.group(1), 16)
        r_type = mtch.group(3)
        if r_type != "R_AARCH64_JUMP_SLOT":
            log.warning("qsee_read_relocs non-jump-slot relocation type %s %s", r_type, l)
            continue
        symbol_value = int(mtch.group(4), 16)
        name = mtch.group(5)

        if symbol_value != 0:
            log.debug("qsee_read_relocs symbol-value non-zero %s %x", name, symbol_value)

        out.append(QseeReloc(name, offset_value, symbol_value, r_type,
                             defined=name not in undefined))

    # A function the TA calls through a pointer -- `blr` on a GOT entry --
    # is reached through a GLOB_DAT (or ABS64) relocation in the RELA
    # section, not a JUMP_SLOT. Reading the PLT section alone left those
    # slots at 0, and the TA jumped to 0 where it called, e.g.,
    # qsee_cipher_encrypt. They are returned with their type, so the binder
    # can tell a code pointer from a data symbol it must leave alone.
    rela_off = raw.find("'RELA' relocation section")
    if rela_off != -1:
        rela = raw[rela_off:plt_off if plt_off > rela_off else len(raw)]
        for l in rela.split("\n")[2:]:
            mtch = re.match(
                r"([0-9a-f]+) +([0-9a-f]+) +(R_AARCH64_GLOB_DAT|R_AARCH64_ABS64) +([0-9a-f]{16}) +([a-zA-Z_][a-zA-Z_0-9]*) \+ ([0-9a-f]+)",
                l,
            )
            if not mtch:
                continue
            name = mtch.group(5)
            out.append(QseeReloc(name, int(mtch.group(1), 16), int(mtch.group(4), 16),
                                 mtch.group(3), addend=int(mtch.group(6), 16),
                                 defined=name not in undefined))
    return out


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("ta_path", type=Path, nargs="+", help="Path to the QSEE TA ELF file")
    args = parser.parse_args()
    print("TA Name, Reloc Name, Reloc Offset, Reloc Symbol Value, Reloc Type, Reloc Addend", file=sys.stderr)
    for ta_path in args.ta_path:
        print(f"Reading relocations for {ta_path}", file=sys.stderr)
        for reloc in qsee_read_relocs(ta_path):
            print("%s %s %#016x %#016x %s %#016x" % (ta_path.name, reloc.name, reloc.offset, reloc.symbol_value, reloc.r_type, reloc.addend))
