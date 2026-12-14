"""Self-test: every check must be able to fail.

A check that never fails proves nothing. The self-test edits your own stock file in memory in ways known to be wrong
("mutants"), runs the checks on each, and confirms that the named check fails and that the named others do not. It
never writes an update file. Copies of block0 go to a temporary folder for objdump and are deleted at the end.

usage: python3 -m preflash_mn103.selftest STOCK.BIN OUTDIR [--objdump PATH] [--listing STOCK.dis] [--cache DIR]
                                          [--only NAME,...]
Writes OUTDIR/SELFTEST.md. Exit code 0 = every case behaved as expected, 1 = a case missed, 2 = could not run.
"""
import os
import shutil
import struct
import sys
import tempfile

from . import body as E
from . import container as C
from .__main__ import run
from .isa import disasm, listing as make_listing, scan_listing

B0 = E.B0
STUBS = 0x6056bf80        # 96 bytes in the section-2 tail: loaded, unused by stock
SEC1_SITE = 0x6010283c    # section 1, runs at every start: mov 65536,d0 (6 bytes)
SEC2_SITES = [0x602a6c76, 0x602acfc1, 0x602acfdf, 0x602acff2]   # section 2, run at every start: mov imm32,d0 (6 bytes)


def jmp(pc, to):
    return b'\xdc' + struct.pack('<i', to - pc)


class Mutant:
    """stock blocks with an editable copy of block0"""

    def __init__(self, blocks):
        self.blocks = [dict(b) for b in blocks]
        self.stock = C.block0(blocks)
        self.b0 = bytearray(self.stock)

    def rd(self, a):
        return struct.unpack_from('<I', self.stock, a - B0)[0]

    def put(self, a, data):
        self.b0[a - B0:a - B0 + len(data)] = data

    def hook(self, site, body=b'', n=6, stub=STUBS):
        """jump from site to stub; the stub runs body, the displaced bytes, then jumps back"""
        orig = self.stock[site - B0:site - B0 + n]
        self.put(site, jmp(site, stub) + b'\xcb' * (n - 5))
        code = bytes(body) + orig
        self.put(stub, code + jmp(stub + len(code), site + n))

    def parsed(self):
        out = [dict(b, payload=bytes(self.b0)) if b['addr'] == C.BLOCK0 else b for b in self.blocks]
        return out, []


def mutants(sdata, blocks, scan, objdump, work):
    """yield (name, what, must_fail, must_not_fail, build, manifest)"""
    tk = {'code': [[hex(STUBS), hex(STUBS + 0x60)]]}
    m = Mutant(blocks)
    yield 'stock', 'stock 1.7 itself (nothing may FAIL)', [], ['F1', 'F2', 'B1', 'X1', 'S1', 'B2', 'C1', 'S2', 'H1', 'A1', 'A2', 'A3', 'T1'], m.parsed(), {}

    raw = bytearray(sdata)
    raw[0x1000] ^= 0xff
    yield 'flip-byte', 'one payload byte flipped in the file, checksum left as it was', ['F1'], [], bytes(raw), {}

    raw = bytearray(sdata)
    n = struct.unpack_from('<I', raw, 12)[0]
    struct.pack_into('<I', raw, 16, struct.unpack_from('<I', raw, 16)[0] + 1)
    struct.pack_into('<I', raw, 32 + n + 16, struct.unpack_from('<I', raw, 32 + n + 16)[0] + 1)
    yield 'component-version', 'the first block\'s version raised in header and trailer', ['F2'], [], bytes(raw), {}

    m = Mutant(blocks)
    m.put(m.rd(E.END_JT + 4 * 3) + 2, struct.pack('<I', m.rd(E.SECT_TABLE + 12 * 4) + 0x1000))
    yield 'section-overlap', 'section 4 end raised past the start of section 5', ['B1'], ['F1'], m.parsed(), {}

    m = Mutant(blocks)
    m.put(m.rd(E.END_JT + 4 * 9) + 2, struct.pack('<I', 0x61483000))
    yield 'sec10-flush', 'section 10 end raised flush against the other CPUs\' boot buffer', ['X1'], ['F1'], m.parsed(), {}

    m = Mutant(blocks)
    m.put(0x60021030, bytes([m.stock[0x30 - 0x20] ^ 0x10]))
    yield 'boot-stub', 'one byte of the boot stub changed', ['B1'], [], m.parsed(), {}

    s4 = min(e for e in scan.entries if m.rd(E.SECT_TABLE + 12 * 3) <= e < m.rd(E.SECT_TABLE + 12 * 3) + 0x10000)
    m = Mutant(blocks)
    m.put(SEC1_SITE, jmp(SEC1_SITE, 0x613e0000) + b'\xcb')
    yield 'unloaded-hook', 'section-1 hook jumps past the end of section 9 (never loaded)', ['S2'], ['B1'], m.parsed(), {}

    m = Mutant(blocks)
    m.put(SEC1_SITE, jmp(SEC1_SITE, s4) + b'\xcb')
    yield 'race-direct', f'section-1 hook jumps straight into section 4 ({s4:#x}) with no READY test', ['S2'], ['B1'], m.parsed(), {}

    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], b'\xfc\xa5' + struct.pack('<I', E.LOADED_WORD) + jmp(STUBS + 6, s4))
    yield 'race-loaded-guard', 'stub reads the LOADED word, then jumps into section 4', ['S2'], ['C1', 'A3'], m.parsed(), tk

    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], b'\xfc\xdc' + struct.pack('<I', s4) + b'\xf0\xf4')
    yield 'race-indirect', 'stub jumps into section 4 through jmp (a0)', ['S2'], ['C1', 'A3'], m.parsed(), tk

    def guarded(bit):    # mov (READY),d1; btst bit,d1; beq over the jump; jmp section 4
        return b'\xfc\xa5' + struct.pack('<I', E.READY_WORD) + b'\xf8\xed' + bytes([bit]) + b'\xc8\x07' + jmp(STUBS + 11, s4)
    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], guarded(0x02))
    yield 'race-wrong-bit', 'stub tests section 2\'s READY bit, then jumps into section 4', ['S2'], ['C1'], m.parsed(), tk
    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], guarded(0x08))
    yield 'race-guarded', 'the same stub testing section 4\'s bit (must pass S2)', [], ['S2', 'C1', 'A1'], m.parsed(), tk

    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], b'\xfc\x81' + struct.pack('<I', 0x60027c10))
    yield 'code-write', 'stub stores a word into the always-loaded code through the cached view', ['C1'], ['S2', 'A3'], m.parsed(), tk

    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], b'\xfc\xdc' + struct.pack('<I', 0x6040abc1))
    yield 'dangling-ref', 'stub loads an address stock code never uses', ['A1'], ['S2'], m.parsed(), tk

    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], b'\xf7\x20\x00\x00')
    yield 'am33-only', 'stub holds an AM33-only instruction', ['A2'], ['S2'], m.parsed(), tk

    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], b'\xfc\x81' + struct.pack('<I', 0xa25c3cc6))
    yield 'misaligned', 'stub stores a word to an address that is not 4-aligned', ['A3'], ['S2'], m.parsed(), tk

    m = Mutant(blocks)
    m.hook(SEC2_SITES[0], b'\xfa\xfc\xff\xf7' + b'\x2c\x20\x4e' + b'\x28\xff' + b'\xc9\xfe' + b'\xfa\xfd\x00\x08')
    yield 'irq-off-loop', 'stub turns interrupts off and loops 20,000 times', ['T1:WARN'], ['S2'], m.parsed(), tk

    m = Mutant(blocks)
    m.hook(SEC2_SITES[2])
    yield 'hook-line-split', 'hook jump crosses a 16-byte line and is patched at run time', ['H1'], ['S2'], m.parsed(), dict(tk, runtime_patch=True)

    st = branch_inside_site(m.stock, scan, objdump, work)
    if st:
        m = Mutant(blocks)
        m.hook(st[0], n=5)
        yield 'hook-branch-inside', f'hook jump at {st[0]:#x} covers {st[1]:#x}, where stock code branches', ['H1'], [], m.parsed(), tk

    m = Mutant(blocks)
    lo = 0x600210f9 + 8                                 # boot stub main: first function on the recovery path
    m.put(lo, bytes([m.stock[lo - B0] ^ 1]))
    yield 'recovery-path', 'one byte changed in a recovery-path function', ['B2'], [], m.parsed(), {}


def branch_inside_site(stock_b0, scan, objdump, work):
    """(site, target): an instruction start in section 2 whose 5-byte jump would cover a stock branch target"""
    p = os.path.join(work, 'stock_b0.bin')
    open(p, 'wb').write(stock_b0)
    for t in sorted(x for x in scan.targets - scan.entries if 0x602a7000 <= x < 0x602b0000):
        starts = [a for a, *_ in disasm(objdump, p, t - 8, t + 2)]
        site = next((a for a in starts if t - 4 <= a < t), None)
        if site and t in starts:
            return site, t
    return None


def main(argv):
    work = tempfile.mkdtemp(prefix='preflash-selftest-')
    try:
        return _main(argv, work)
    except Exception as e:  # a failed tool run means the self-test could not run, not that a case missed
        print(f'could not run: {e}')
        return 2
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _main(argv, work):
    pos, opt, i = [], {}, 0
    while i < len(argv):
        if argv[i].startswith('--'):
            opt[argv[i][2:]] = argv[i + 1]
            i += 2
        else:
            pos.append(argv[i])
            i += 1
    if len(pos) != 2:
        print(__doc__)
        return 2
    stock_p, outdir = pos
    objdump = opt.get('objdump') or os.environ.get('MN103_OBJDUMP') or shutil.which('mn10300-elf-objdump')
    cache = opt.get('cache', os.path.expanduser('~/.cache/preflash-mn103'))
    os.makedirs(cache, exist_ok=True)
    os.makedirs(outdir, exist_ok=True)
    sdata = open(stock_p, 'rb').read()
    blocks, prob = C.parse(sdata)
    if prob:
        print('the stock file does not parse:', prob)
        return 2
    lst = opt.get('listing')
    if not lst:
        p = os.path.join(work, 'stock_block0.bin')
        open(p, 'wb').write(C.block0(blocks))
        lst = make_listing(objdump, p, cache)
    scan = scan_listing(lst, cache)
    only = set(opt['only'].split(',')) if 'only' in opt else None
    rows, bad = [], []
    for name, what, fail, ok, build, man in mutants(sdata, blocks, scan, objdump, work):
        if only and name not in only:
            continue
        ctx = run(sdata, build, dict(man, objdump=objdump, listing=lst, cache=cache, work=work))
        lv = {r.id: r.level for r in ctx.results}
        missed = [x for x in fail if lv.get(x.split(':')[0]) != (x.split(':') + ['FAIL'])[1]]
        wrong = [x for x in ok if lv.get(x) == 'FAIL']
        status = 'OK' if not missed and not wrong else 'MISSED'
        failed = sorted(k for k, v in lv.items() if v == 'FAIL')
        note = (f'did not FAIL: {missed} ' if missed else '') + (f'FAILed but must not: {wrong}' if wrong else '')
        print(f'{status:6} {name:20} FAIL: {failed} {note}', flush=True)
        rows.append(f'| {name} | {what} | {" ".join(fail)} | {" ".join(ok)} | **{status}** | {" ".join(failed)} | {note} |')
        if status != 'OK':
            bad.append(name)
    md = ['# preflash-mn103 self-test', '', 'Each case changes the stock file in memory in a way we know is wrong. OK means the check in '
          '"must FAIL" failed and none of "must not FAIL" did.', '',
          '| case | what is wrong | must FAIL | must not FAIL | result | FAILed | note |', '|---|---|---|---|---|---|---|'] + rows
    open(os.path.join(outdir, 'SELFTEST.md'), 'w').write('\n'.join(md) + '\n')
    print(f'\n{len(rows)} cases, {len(bad)} missed {bad} -> {os.path.join(outdir, "SELFTEST.md")}')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
