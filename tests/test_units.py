"""Unit tests on small made-up inputs: no firmware needed. Run: python3 -m pytest tests"""
import struct

from preflash_mn103 import container as C
from preflash_mn103.checks import guard_level, ranges
import pytest

from preflash_mn103.isa import disasm, parse_lines, static_accesses


def block(addr, stored, fix=True):
    """a test block from made-up stored bytes: the checksum is computed over their decoded form (no encoder needed)"""
    plain = C.decode(stored)
    h = C.MAGIC + struct.pack('<7I', 0, addr, len(stored), 1, 2, 3, 0)
    s = C.sum32(h + plain + h[:28] + b'\0\0\0\0')
    return h + stored + h[:28] + struct.pack('<I', (-s) & 0xffffffff if fix else 0), plain


def test_container_parse_and_checksum():
    good, plain = block(0x1000, bytes(range(64)))
    blocks, probs = C.parse(good)
    assert probs == [] and blocks[0]['payload'] == plain
    blocks, probs = C.parse(block(0x1000, bytes(range(64)), fix=False)[0])
    assert any('checksum' in p for p in probs)


def test_objdump_continuation_lines_join():
    lines = ['60021000:\tfc dc 00 00 \tmov\t1618673664,a0', '60021004:\t7b 60 ', '60021006:\tf0 f4       \tjmp\t(a0)']
    ins = parse_lines(lines)
    assert [(a, len(b), mn) for a, b, mn, ops in ins] == [(0x60021000, 6, 'mov'), (0x60021006, 2, 'jmp')]


def test_static_store_through_constant_register():
    ins = [(0x100, b'\xfc\xdc' + b'\0' * 4, 'mov', '0x6002ad80,a0'), (0x106, b'\x60', 'mov', 'd0,(a0)')]
    acc = static_accesses(ins)
    assert acc and acc[0][3] == 0x6002ad80 and acc[0][6]


def test_guard_level_reads_ready_bit():
    run = [(0x10, b'\0' * 6, 'mov', '(0xa26565c0),d1'), (0x16, b'\0' * 3, 'btst', '8,d1'), (0x19, b'\0' * 2, 'beq', '0x30')]
    assert guard_level(run, 0x20)[0] == 4
    run = [(0x10, b'\0' * 6, 'mov', '(0xa26565c4),d1')]
    assert guard_level(run, 0x20)[2]


def test_ranges():
    assert ranges([1, 2, 3, 10, 11], gap=0) == [(1, 4), (10, 12)]


def test_failed_objdump_stops_the_run(tmp_path):
    f = tmp_path / 'b0.bin'
    f.write_bytes(bytes(64))
    with pytest.raises(RuntimeError):
        disasm('false', str(f), 0x60021020, 0x60021060)
