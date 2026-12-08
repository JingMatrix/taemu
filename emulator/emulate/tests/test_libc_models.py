"""The libc and loader models a TA's own code depends on.

Each runs against a small stand-in for Qiling: guest memory is a set of mapped
pages, and an access outside them raises the UcError Unicorn would.
"""
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from unicorn import UcError
from unicorn.unicorn_const import UC_ERR_READ_UNMAPPED

from emulate import gp_api, teegris_api
from emulate.common import CRASH_PC

PAGE = 0x1000
LR = 0x4000_0000


class Memory:
    def __init__(self, pointersize):
        self.pages = {}
        self.pointersize = pointersize

    def map(self, addr, size, info=None):
        for page in range(addr & ~0xFFF, addr + size, PAGE):
            self.pages.setdefault(page, bytearray(PAGE))

    def map_anywhere(self, size, minaddr=0, info=None, **_):
        addr = max([minaddr, *[p + PAGE for p in self.pages]])
        self.map(addr, size)
        return addr

    def _page(self, addr):
        page = self.pages.get(addr & ~0xFFF)
        if page is None:
            raise UcError(UC_ERR_READ_UNMAPPED)
        return page

    def read(self, addr, size):
        return bytearray(self._page(a)[a & 0xFFF] for a in range(addr, addr + size))

    def write(self, addr, data):
        for i, b in enumerate(bytes(data)):
            self._page(addr + i)[(addr + i) & 0xFFF] = b

    def write_ptr(self, addr, value):
        self.write(addr, value.to_bytes(self.pointersize, "little"))


class Registers:
    def __init__(self):
        object.__setattr__(self, "values", {"lr": LR, "arch_pc": 0})

    def __getattr__(self, name):
        return self.values.get(name, 0)

    def __setattr__(self, name, value):
        self.values[name] = value

    def write(self, name, value):
        self.values[name] = value


class FakeQl:
    """Arguments in, a return value out, as the calling convention has them."""

    def __init__(self, bits=64):
        self.mem = Memory(bits // 8)
        self.arch = SimpleNamespace(bits=bits, pointersize=bits // 8, regs=Registers())
        self.log = SimpleNamespace(critical=lambda *a, **k: None, info=lambda *a, **k: None)
        self.args = {}
        self.returned = None
        cc = SimpleNamespace(setReturnValue=self._set_return)
        self.os = SimpleNamespace(
            fcall=SimpleNamespace(cc=cc),
            resolve_fcall_params=lambda spec: {k: self.args[k] for k in spec},
        )

    def _set_return(self, value):
        self.returned = value
        self.arch.regs.write("r0" if self.arch.bits == 32 else "x0", value)

    def string(self, addr, text):
        self.mem.map(addr, len(text) + 1)
        self.mem.write(addr, text + b"\0")
        return addr


def hook(name):
    asan = SimpleNamespace(is_access_valid=lambda *a: True)
    emu = SimpleNamespace(update_shm=lambda *a: None, asan=asan, HEAP=None)
    return SimpleNamespace(func_name=name, emu=emu)


def strto(model, text, base, bits=64):
    ql = FakeQl(bits)
    s = ql.string(0x10000, text)
    end = 0x20000
    ql.mem.map(end, 8)
    ql.args = {"str": s, "endptr": end, "base": base}
    model(ql, hook(model.__name__))
    parsed_to = int.from_bytes(ql.mem.read(end, ql.arch.pointersize), "little")
    return ql, parsed_to - s


@pytest.mark.parametrize("text,base,value,used", [
    (b"  -42x", 10, -42, 5),
    (b"0x1f", 0, 0x1F, 4),
    (b"0x", 16, 0, 1),          # "0" parses; the x is not a prefix without a digit
    (b"017", 0, 0o17, 3),
    (b"z", 36, 35, 1),
    (b"", 0, 0, 0),
    (b"+", 10, 0, 0),           # no digits: endptr is the start
])
def test_strtol_reads_what_c_reads(text, base, value, used):
    ql, consumed = strto(gp_api.strtol, text, base)
    assert ql.returned == value & (2**64 - 1)
    assert consumed == used


def test_an_empty_string_at_the_end_of_a_mapping_is_not_a_crash():
    ql = FakeQl()
    s = 0x10FFF                  # the NUL is the last mapped byte
    ql.mem.map(0x10000, PAGE)
    ql.args = {"str": s, "endptr": 0, "base": 16}
    gp_api.strtol(ql, hook("strtol"))
    assert ql.arch.regs.arch_pc == LR
    assert ql.returned == 0


def test_strtoul_overflow_sets_the_errno_the_ta_reads():
    ql, _ = strto(gp_api.strtoul, b"99999999999999999999999", 10)
    assert ql.returned == 2**64 - 1
    # The TA reads errno through get_errno_addr: the same cell.
    teegris_api.get_errno_addr(ql, hook("get_errno_addr"))
    assert int.from_bytes(ql.mem.read(ql.returned, 4), "little") == gp_api.ERANGE


def test_strtoll_on_arm_returns_the_high_word_in_r1():
    ql, _ = strto(gp_api.strtoll, b"-2", 10, bits=32)
    assert ql.arch.regs.r0 == 0xFFFFFFFE
    assert ql.arch.regs.r1 == 0xFFFFFFFF


def test_memchr_finds_a_match_before_the_end_of_a_mapping():
    ql = FakeQl()
    ql.mem.map(0x10000, PAGE)
    s = 0x10FF0
    ql.mem.write(s, b"abcdefghijklmno\0")
    ql.args = {"s": s, "c": 0, "n": 0x1000}
    gp_api.memchr(ql, hook("memchr"))
    assert ql.arch.regs.arch_pc != CRASH_PC
    assert ql.returned == s + 15


def test_memchr_past_a_mapping_without_a_match_is_a_crash():
    ql = FakeQl()
    ql.mem.map(0x10000, PAGE)
    ql.args = {"s": 0x10FF0, "c": ord("z"), "n": 0x100}
    gp_api.memchr(ql, hook("memchr"))
    assert ql.arch.regs.arch_pc == CRASH_PC


RELR_TA = Path(__file__).resolve().parents[3] / "mitee/tas/123af5d1-d6f5-cc54-f78fa19030b2e76a.ta"


@pytest.mark.skipif(not RELR_TA.exists() or shutil.which("readelf") is None,
                    reason="needs the MiTEE TA and binutils' readelf")
def test_relr_decode_agrees_with_readelf():
    from emulate.custom.mitee_loader import mitee_relr_relocs

    out = subprocess.check_output(["readelf", "-r", "--use-dynamic", "--wide", str(RELR_TA)],
                                  text=True)
    relr = out[out.index("'RELR' relocation section"):]
    relr = relr[:relr.index("'PLT' relocation section")] if "'PLT' relocation section" in relr else relr
    expected = []
    for line in relr.splitlines()[2:]:
        fields = line.split()
        if fields and all(c in "0123456789abcdef" for c in fields[0]):
            expected.append(int(fields[0], 16))
    decoded = mitee_relr_relocs(RELR_TA)
    assert decoded and set(expected) <= set(decoded)
