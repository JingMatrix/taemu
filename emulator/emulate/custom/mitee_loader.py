import subprocess
import sys
import re
from pathlib import Path


def mitee_read_relocs(ta_path:Path):
    raw = subprocess.check_output(
        f"readelf -r --use-dynamic --wide {ta_path}", shell=True
    ).decode()
    plt_off = raw.find("'PLT' relocation section")
    relr_off = raw.find("'RELR' relocation section")
    rela_off = raw.find("'RELA' relocation section")
    plt = raw[plt_off:]
    relr = raw[relr_off:plt_off]
    rela = raw[rela_off:relr_off]
    plt_lines = plt.split("\n")
    plt_lines = plt_lines[2:]
    out = []
    for l in plt_lines:
        # offset  info  R_AARCH64_JUMP_SLOT  <symvalue>  <name> + <addend>
        mtch = re.match(
            r"([0-9a-fA-F]+) +([0-9a-fA-F]+) +R_AARCH64_JUMP_SLOT +([0-9a-fA-F]+) +([a-zA-Z_][a-zA-Z0-9_]*) \+",
            l,
        )
        if not mtch:
            continue
        # group 3 is the symbol VALUE, group 4 the name (the regex gained the
        # value capture; the name moved along with it)
        out.append((mtch.group(4), int(mtch.group(1), 16)))
    rela_lines = rela.split("\n")
    rela_lines = rela_lines[2:]
    for l in rela_lines:
        mtch = re.match(
            r"([0-9a-z]+) +([0-9a-z]+) +(R_AARCH64_GLOB_DAT|R_AARCH64_ABS64) +0000000000000000 +([a-zA-Z_]+) \+",
            l,
        )
        if not mtch:
            continue
        # group 3 is the relocation TYPE, group 4 the symbol name. Appending
        # group 3 hooked every GLOB_DAT/ABS64 import under the literal name
        # "R_AARCH64_GLOB_DAT", so none of them ever resolved to a model.
        out.append((mtch.group(4), int(mtch.group(1), 16)))
    return out


def mitee_relr_relocs(ta_path):
    """Every offset the image's DT_RELR table relocates, decoded as the gABI
    states it: an even entry is an address, an odd one a bitmap of the 63
    words after the last address (bit i+1 set relocates word i).

    The table is read from the image rather than from readelf's text: the
    text parse this replaces took only the first column of each line, so it
    dropped every word a bitmap entry relocates and left those pointers
    unrelocated. The MiTEE applications this loads then faulted in
    TA_CreateEntryPoint dereferencing an image-relative pointer.
    """
    import struct
    from elftools.elf.elffile import ELFFile

    with open(ta_path, "rb") as f:
        elf = ELFFile(f)
        dyn = next((s for s in elf.iter_segments() if s["p_type"] == "PT_DYNAMIC"), None)
        if dyn is None:
            return []
        tags = {}
        for t in dyn.iter_tags():
            tags[t.entry.d_tag] = t.entry.d_val
        addr = tags.get("DT_RELR") or tags.get(36)
        size = tags.get("DT_RELRSZ") or tags.get(35)
        if not addr or not size:
            return []
        off = None
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= addr < seg["p_vaddr"] + seg["p_filesz"]:
                off = seg["p_offset"] + addr - seg["p_vaddr"]
        if off is None:
            raise ValueError(f"DT_RELR {addr:#x} lies in no loaded segment of {ta_path}")
        f.seek(off)
        raw = f.read(size)
    out, where = [], None
    for (w,) in struct.iter_unpack("<Q", raw):
        if w & 1 == 0:
            out.append(w)
            where = w + 8
        else:
            if where is None:
                raise ValueError("RELR bitmap before any address")
            for i in range(63):
                if (w >> (i + 1)) & 1:
                    out.append(where + 8 * i)
            where += 8 * 63
    return out

def mitee_rela_relocs(ta_path:Path):
    raw = subprocess.check_output(
        f"readelf -r --use-dynamic --wide {ta_path}", shell=True
    ).decode()
    plt_off = raw.find("'PLT' relocation section")
    relr_off = raw.find("'RELA' relocation section")
    relr = raw[relr_off:plt_off]
    relr_lines = relr.split("\n")
    relr_lines = relr_lines[2:]
    out = []
    for l in relr_lines:
        mtch = re.match(r"([0-9a-z]+)", l)
        if not mtch:
            continue
        out.append(int(mtch.group(1), 16))
    return out

if __name__ == "__main__":
    mitee_read_relocs(sys.argv[1])
