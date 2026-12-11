"""The checks. Each takes the Context and adds one result: PASS, INFO, WARN or FAIL with its lines."""
import bisect
import csv
import hashlib
import os
import struct

import numpy as np

from . import body as E
from . import container as C
from .isa import XFER, NUMV, REGS, am33_only, disasm, immediates, number, static_accesses, target

LEVELS = ['PASS', 'INFO', 'WARN', 'FAIL']


def worse(a, b):
    return a if LEVELS.index(a) >= LEVELS.index(b) else b


def hx(a):
    return f'{a & 0xffffffff:#010x}'


class Result:
    def __init__(self, cid, title):
        self.id, self.title, self.level, self.lines = cid, title, 'PASS', []

    def add(self, level, text):
        self.lines.append(text + (f'  <- {level}' if level in ('WARN', 'FAIL') else ''))
        self.level = worse(self.level, level)


class Spans:
    def __init__(self, rows):
        self.rows = sorted(rows)
        self.starts = [r[0] for r in self.rows]

    def at(self, a):
        i = bisect.bisect_right(self.starts, a) - 1
        return self.rows[i] if i >= 0 and self.rows[i][0] <= a < self.rows[i][1] else None


def ranges(addrs, gap=0):
    r = []
    for a in addrs:
        if r and a <= r[-1][1] + gap:
            r[-1][1] = a + 1
        else:
            r.append([a, a + 1])
    return [tuple(x) for x in r]


def section_map(b0):
    """[(n, start, end, end_operand_address)] and the always-ready copy end"""
    rd = lambda a: struct.unpack_from('<I', b0, a - E.B0)[0]
    secs = []
    for n in range(1, 11):
        tgt = rd(E.END_JT + 4 * (n - 1))
        if b0[tgt - E.B0:tgt - E.B0 + 2] != b'\xfc\xcc':
            raise ValueError(f'section {n}: end case at {hx(tgt)} is not mov imm32,d0')
        secs.append((n, rd(E.SECT_TABLE + 12 * (n - 1)), rd(tgt + 2), tgt + 2))
    return secs, rd(E.COPY_END_AT + 2)


class Context:
    """everything the checks share: both files, the changed bytes, the build's sections and our code"""

    def __init__(self, stock_data, build_data, opts):
        self.opts = opts
        self.sb, self.sprob = C.parse(stock_data)
        # the build: file bytes, or (blocks, problems) already parsed (the self-test edits blocks in memory)
        self.bb, self.bprob = build_data if isinstance(build_data, tuple) else C.parse(build_data)
        self.results = []

    def result(self, cid, title):
        r = Result(cid, title)
        self.results.append(r)
        return r

    def prepare(self, objdump, scan):
        """after the container checks pass: block0 diff, sections, groups of changed bytes, our instructions"""
        self.objdump, self.scan = objdump, scan
        self.sblk, self.bblk = C.block0(self.sb), C.block0(self.bb)
        work = self.opts['work']
        self.spath, self.bpath = os.path.join(work, 'stock_block0.bin'), os.path.join(work, 'build_block0.bin')
        open(self.spath, 'wb').write(self.sblk)
        open(self.bpath, 'wb').write(self.bblk)
        d = np.flatnonzero(np.frombuffer(self.sblk, np.uint8) != np.frombuffer(self.bblk, np.uint8))
        self.changed = [E.B0 + int(o) for o in d]
        self.changed_set = set(self.changed)
        self.ssecs, self.scopy = section_map(self.sblk)
        self.secs, self.copy = section_map(self.bblk)
        self.ready = [(E.B0, self.copy, 0)] + [(s, e, n) for n, s, e, _ in self.secs]
        self.entries = sorted(scan.entries) if scan else []
        self.regions = Spans(load_regions(self.opts.get('regions')))
        self.code = [(number(a), number(b)) for a, b in self.opts.get('code', [])]
        self.runtime_patch = bool(self.opts.get('runtime_patch'))
        cuts = sorted(set(self.entries) | {r[0] for r in self.regions.rows} | {r[1] for r in self.regions.rows}
                      | {lo for lo, hi, _ in E.CRITICAL} | {hi for lo, hi, _ in E.CRITICAL})
        self.groups = []
        for lo, hi in ranges(self.changed, gap=16):
            a = lo
            for c in [c for c in cuts[bisect.bisect_right(cuts, lo):bisect.bisect_left(cuts, hi)]] + [hi]:
                sub = [x for x in range(a, c) if x in self.changed_set]
                if sub:
                    self.groups.append((sub[0], sub[-1] + 1, self.classify(sub[0], sub[-1] + 1)))
                a = c
        self.insns = self.our_instructions()

    def sec_of(self, a):
        if E.ONCHIP[0] <= a < E.ONCHIP[1]:
            return 0
        for lo, hi, n in self.ready:
            if lo <= a < hi:
                return n
        return None

    @staticmethod
    def ready_pos(n):
        return -1 if n == 0 else E.READY_ORDER.index(n)

    def function_at(self, a):
        i = bisect.bisect_right(self.entries, a) - 1
        return self.entries[i] if i >= 0 else None

    def classify(self, lo, hi):
        if any(clo <= lo < chi for clo, chi, _ in E.CRITICAL):
            return 'critical'
        if self.regions.at(lo):
            return 'region'
        orig = self.sblk[lo - E.B0:hi - E.B0]
        if any(clo <= lo < chi for clo, chi in self.code):
            return 'ours'
        if orig.count(0xff) + orig.count(0) == len(orig):
            return 'free'
        f = self.function_at(lo)
        return 'stock' if f is not None and lo - f < 0x4000 else 'stockdata'

    def our_instructions(self):
        """(addr, bytes, mnemonic, operands, kind, group): hooks in stock code (decoded from the function entry so the
        bytes line up) and our own code in free space or declared code ranges"""
        out = []
        for lo, hi, kind in self.groups:
            g = (lo, hi)
            if kind == 'stock':
                f = self.function_at(lo)
                for ins in disasm(self.objdump, self.bpath, f, hi):
                    if ins[0] + len(ins[1]) > lo:
                        out.append(ins + ('hook', g))
            elif kind in ('free', 'ours', 'region'):
                for ins in disasm(self.objdump, self.bpath, lo, hi):
                    if self.code and not any(clo <= ins[0] < chi for clo, chi in self.code):
                        continue
                    out.append(ins + ('code' if self.code else 'guess', g))
        return sorted(out, key=lambda i: i[0])

    def ours(self):
        return [(lo, hi) for lo, hi, k in self.groups if k != 'stock'] + self.code


def load_regions(path):
    """regions file: start,end,owner,note (free space you or others use). Optional."""
    if not path or not os.path.exists(path):
        return []
    return [(int(r['start'], 16), int(r['end'], 16), r['owner'], r.get('note', '')) for r in csv.DictReader(open(path))]


# ---------------------------------------------------------------- container
def container(ctx):
    r = ctx.result('F1', 'container: magic, header = trailer, every block checksum')
    for p in ctx.bprob:
        r.add('FAIL', p)
    r = ctx.result('F2', 'blocks, addresses, types, ids, sizes and versions are the stock ones')
    sk, bk = [C.key(b) for b in ctx.sb], [C.key(b) for b in ctx.bb]
    for k in bk:
        if k not in sk:
            r.add('FAIL', f'not in stock: block {hx(k[0])} type {k[1]} id {k[2]} size {k[3]:#x} version {k[4]:#x}')
    for k in sk:
        if k not in bk:
            r.add('FAIL', f'missing: block {hx(k[0])}')
    if ctx.bprob or sk != bk:
        return False
    r = ctx.result('F4', 'blocks other than block0 are stock')
    for s, b in zip(ctx.sb, ctx.bb):
        if s['addr'] != C.BLOCK0 and s['payload'] != b['payload']:
            n = int(np.count_nonzero(np.frombuffer(s['payload'], np.uint8) != np.frombuffer(b['payload'], np.uint8)))
            r.add('WARN', f'block {hx(s["addr"])}: {n} bytes differ')
    r = ctx.result('F5', 'nested sub-block checksums (the camera\'s update check does not look at them)')
    for p in C.nested_problems(ctx.bb):
        r.add('FAIL', p)
    return True


# ---------------------------------------------------------------- boot
def boot_critical(ctx):
    r = ctx.result('B1', 'boot stub, always-ready copy end, section table and section ends')
    cap = {n: (ctx.secs[k + 1][1] if k + 1 < len(ctx.secs) else E.B0_END) for k, (n, s, e, _) in enumerate(ctx.secs)}
    for lo, hi, name in E.CRITICAL:
        hit = [a for a in ctx.changed if lo <= a < hi]
        for at, tested in E.SECTION_END_TESTED.items():
            if lo <= at < hi and any(at <= a < at + 6 for a in hit):
                v = struct.unpack_from('<I', ctx.bblk, at + 2 - E.B0)[0]
                n = next((n for n, s, e, c in ctx.secs if c == at + 2), 0)
                if n and v > cap[n]:
                    r.add('FAIL', f'{name} at {hx(at)} = {hx(v)}: overlaps section {n + 1}')
                elif v in tested:
                    r.add('INFO', f'{name} at {hx(at)} = {hx(v)}: a value that booted on our camera')
                else:
                    r.add('FAIL' if n == 0 else 'WARN', f'{name} at {hx(at)} = {hx(v)}: no camera has booted with this value yet')
                hit = [a for a in hit if not at <= a < at + 6]
        if hit:
            r.add('FAIL', f'{name} {hx(lo)}-{hx(hi)}: {len(hit)} bytes changed, first at {hx(hit[0])}')


def other_cpu_buffer(ctx, line=32, page=0x1000):
    r = ctx.result('X1', "sections and changed bytes keep at least a cache line, better 4 KB, from the other CPUs' boot buffer")
    b = ctx.bblk
    vals = {}
    for at, reg, role in E.OTHER_CPU_SITES:
        o = at - E.B0
        v = struct.unpack_from('<h', b, o + 1)[0] & 0xffff if b[o] == 0x2c else (
            struct.unpack_from('<I', b, o + 2)[0] if b[o] == 0xfc and b[o + 1] in (0xcc, 0xdc, 0xdd) else None)
        if v is None:
            r.add('FAIL', f'{hx(at)}: the boot copy of the buffer was changed (not the stock mov to {reg})')
            return
        vals.setdefault(role, set()).add(v)
    if len(vals['ram']) != 1:
        r.add('FAIL', f'the boot copy and the CPU 1/2 copies name different buffers: {sorted(map(hx, vals["ram"]))}')
        return
    ram, size, flash = vals['ram'].pop(), vals['size'].pop(), vals['flash'].pop()
    cram = (ram & 0x1fffffff) | 0x60000000
    guarded = [(cram, cram + size, f'buffer {hx(ram)}'), (flash, flash + size, f'its flash source {hx(flash)}')]
    mine = [(s, e, f'section {n} RAM {hx(s)}-{hx(e)}') for n, s, e, _ in ctx.secs]
    mine += [(s - E.FLASH_TO_RAM, e - E.FLASH_TO_RAM, f'section {n} flash') for n, s, e, _ in ctx.secs]
    mine += [(lo, hi, f'changed bytes {hx(lo)}-{hx(hi)}') for lo, hi in ranges(ctx.changed, gap=16)]
    for plo, phi, pname in guarded:
        for lo, hi, name in mine:
            gap = plo - hi if hi <= plo else lo - phi if lo >= phi else -1
            if gap < line:
                r.add('FAIL', f'{name} {"overlaps" if gap < 0 else f"is {gap} B from"} the {pname}')
            elif gap < page:
                r.add('WARN', f'{name} is {gap} B from the {pname}')
    if r.level == 'PASS':
        r.add('PASS', f'everything is at least 4 KB from the {guarded[0][2]} ({size} B) and {guarded[1][2]}')


def loaded(ctx):
    r = ctx.result('S1', 'new code and data lie in the always-ready copy or a loaded section')
    for lo, hi, kind in ctx.groups:
        un = [a for a in range(lo, hi) if a in ctx.changed_set and ctx.sec_of(a) is None]
        if not un:
            continue
        orig = ctx.sblk[lo - E.B0:hi - E.B0]
        if orig.count(0xff) + orig.count(0) < len(orig):
            r.add('INFO', f'{hx(lo)}-{hx(hi)}: stock bytes outside the loaded sections changed (stock reads them some other way)')
        else:
            r.add('FAIL', f'{hx(lo)}-{hx(hi)} ({hi - lo} B) is outside every loaded section: raise that section\'s end or move it')
    for (n, s, e, _), ss in zip(ctx.secs, ctx.ssecs):
        r.lines.append(f'section {n}: {hx(s)}-{hx(e)}' + ('' if e == ss[2] else f' (stock end {hx(ss[2])})'))


def recovery_path(ctx, table):
    r = ctx.result('B2', 'functions on the recovery path (boot, card updater, file system, watchdog) are unchanged')
    if not table:
        r.add('WARN', 'no recovery-path list')
        return
    t = Spans(table)
    for lo, hi, kind in ctx.groups:
        hit = [a for a in range(lo, hi) if a in ctx.changed_set and t.at(a)]
        if hit and kind not in ('critical',):
            f = t.at(hit[0])
            r.add('FAIL', f'{hx(hit[0])} ({len(hit)} B) in {hx(f[0])}-{hx(f[1])}, reached from {f[2]}')


def regions(ctx):
    r = ctx.result('R1', 'free space used by this build is declared')
    feats = set(ctx.opts.get('features', []))
    for lo, hi, kind in ctx.groups:
        if kind == 'region':
            own = ctx.regions.at(lo)[2]
            r.add('INFO' if own in feats else 'FAIL', f'{hx(lo)}-{hx(hi)} ({hi - lo} B) is in a region of "{own}"'
                  + ('' if own in feats else ', which the manifest does not name'))
        elif kind == 'free':
            r.add('WARN', f'{hx(lo)}-{hx(hi)} ({hi - lo} B) was empty in stock and is in no region: record it in your regions file')
        elif kind == 'stockdata':
            r.add('INFO', f'{hx(lo)}-{hx(hi)} ({hi - lo} B) stock data edit')


# ---------------------------------------------------------------- code
def code_zones(ctx):
    """always-loaded code: FAIL; loaded sections 1-9: WARN (stock 1.7's access monitor has no valid program-code
    channel, so a store there is not known to reset this program)"""
    zones = [(E.B0, ctx.secs[0][1], 'always-loaded code', 'FAIL')]
    zones += [(s, e, f'section {n}', 'WARN') for n, s, e, _ in ctx.secs if n < 10]
    return zones


def code_writes(ctx):
    r = ctx.result('C1', 'no new store into program code (a cached store into code resets the camera)')
    zones = code_zones(ctx)
    zone = lambda c: next(((n, lv) for lo, hi, n, lv in zones if lo <= c < hi), None)
    cache = os.path.join(ctx.opts['cache'], 'c1-stock-' + hashlib.sha256(ctx.sblk).hexdigest()[:16] + '.npy')
    if os.path.exists(cache):
        stock = set(np.load(cache).tolist())
    else:
        stock = {(ea & 0x1fffffff) | 0x60000000 for a, mn, ops, ea, size, how, st in
                 static_accesses(disasm(ctx.objdump, ctx.spath, E.B0, ctx.secs[8][2])) if st and ea >= 0x60000000}
        np.save(cache, np.array(sorted(stock), dtype=np.uint64))
    insns = disasm(ctx.objdump, ctx.bpath, E.B0, ctx.secs[0][1]) + [i[:4] for i in ctx.insns]
    seen, own = set(), 0
    for a, mn, ops, ea, size, how, st in static_accesses(sorted(set(insns), key=lambda i: i[0])):
        c = (ea & 0x1fffffff) | 0x60000000
        z = zone(c)
        if not st or ea < 0x60000000 or not z or c in stock or (a, c) in seen:
            continue
        seen.add((a, c))
        lv = 'WARN' if ea >= 0xa0000000 else z[1]
        if lv == 'WARN' and any(lo <= c < hi for lo, hi in ctx.ours()):
            own += 1
            continue
        via = ('the uncached view (no reset, but check it is meant)' if ea >= 0xa0000000 else
               'the cached view: the camera resets' if lv == 'FAIL' else 'the cached view: check it is data, not code')
        r.add(lv, f'{hx(a)} {mn} {ops}: stores to {hx(ea)} ({how}) in {z[0]} through {via}')
    if own:
        r.add('INFO', f'{own} new stores land in the build\'s own bytes (its data)')


def guard_level(run, upto):
    """what the instructions of run before upto guarantee: (highest section known READY, guard with an unknown
    argument, LOADED references)"""
    level, unknown, loaded_refs, regs, word_regs = None, False, [], {}, set()
    for a, b, mn, ops, *_ in run:
        if a >= upto:
            break
        o = ops.replace(' ', '')
        parts = o.split(',')
        if mn == 'mov' and len(parts) == 2 and parts[1] in REGS and number(parts[0]) is not None:
            regs[parts[1]] = number(parts[0])
        elif mn == 'clr' and o in REGS:
            regs[o] = 0
        refs = immediates(ops)
        loaded_refs += [(a, x) for x in refs & set(E.READY_BAD)]
        if E.READY_WORD in refs and mn.startswith('mov') and parts[-1] in REGS:
            word_regs.add(parts[-1])
            continue
        if refs & {E.READY_TEST, E.READY_WAIT} and XFER.match(mn):
            n = regs.get('d0')
            if n is None or not 1 <= n <= 10:
                unknown = True
            else:
                level = max(level or 0, n)
            continue
        if mn in ('btst', 'and') and len(parts) == 2 and parts[1] in word_regs:
            v = number(parts[0])
            if v is None or not v & 0x3ff:
                unknown = True
            else:
                level = max(level or 0, max(k + 1 for k in range(10) if v >> k & 1))
        elif parts and parts[-1] in regs and mn not in ('mov', 'clr', 'cmp', 'btst'):
            regs.pop(parts[-1], None)
    return level, unknown, loaded_refs


def boot_race(ctx):
    r = ctx.result('S2', 'no hook reaches a section that becomes ready later without a READY guard for that section')
    groups = {}
    for ins in ctx.insns:
        groups.setdefault(ins[5], []).append(ins)
    own = lambda t: next((g for g in groups if g[0] <= t < g[1] and groups[g][0][4] != 'hook'), None)

    def transfers(run):
        areg = {}
        for a, b, mn, ops, *_ in run:
            o = ops.replace(' ', '')
            parts = o.split(',')
            if mn == 'mov' and len(parts) == 2 and parts[1].startswith('a') and number(parts[0]) is not None:
                areg[parts[1]] = number(parts[0])
            if not XFER.match(mn):
                continue
            if o.startswith('(a') and o[1:3] in areg:
                yield a, mn, areg[o[1:3]], f'through {o[1:3]}'
            elif target(ops) is not None:
                yield a, mn, target(ops), ''

    seen = set()

    def walk(g, src, origin, guard, via):
        if (g, src, guard) in seen or len(via) > 8:
            return
        seen.add((g, src, guard))
        run = groups[g]
        for a, mn, t, how in transfers(run):
            if g[0] <= t < g[1] + 16 and not how:
                continue
            lvl, unk, lref = guard_level(run, a)
            lvl = max([x for x in (lvl, guard[0]) if x is not None], default=None)
            unk = unk or guard[1]
            for at, x in lref:
                r.add('FAIL' if origin else 'WARN', f'{hx(at)} reads {hx(x)}, the {E.READY_BAD[x]}: test the READY word instead')
            g2 = own(t)
            if g2 is not None and g2 != g and ctx.sec_of(t) is None:
                r.add('FAIL' if origin else 'WARN', f'{hx(a)} {mn} {hx(t)}: our code at the target is never loaded')
                continue
            if g2 is not None and g2 != g:
                walk(g2, src, origin, (lvl, unk), via + [hx(a)])
                continue
            ts, ss = ctx.sec_of(t), src if src is not None else ctx.sec_of(a)
            desc = f'{hx(a)} {mn} {hx(t)}' + (f' ({how})' if how else '') + (f' via {" -> ".join(via)}' if via else '')
            if ts is None:
                if run[0][4] != 'guess' or E.B0 <= t < E.B0_END:
                    r.add('FAIL' if run[0][4] != 'guess' else 'WARN', f'{desc}: the target is never loaded')
            elif ss is not None and ctx.ready_pos(ts) > ctx.ready_pos(ss) and not (lvl and lvl >= ts):
                if origin is None:
                    r.add('WARN' if ss == 0 else 'INFO', f'{desc}: our code in section {ss} calls section {ts}: fine only if it never runs before section {ts} is ready')
                elif unk:
                    r.add('WARN', f'{desc}: hook at {hx(origin)} in section {ss} reaches section {ts}; it has a READY guard but its section is not visible: check it tests section {ts}')
                else:
                    r.add('FAIL', f'{desc}: hook at {hx(origin)} in section {ss} reaches section {ts}, which is ready later; '
                          + (f'its guard covers only sections up to {lvl}' if lvl else 'no READY guard'))

    for g, run in groups.items():
        if run[0][4] == 'hook':
            walk(g, ctx.sec_of(g[0]), g[0], (None, False), [])
    reached = {k[0] for k in seen}
    for g, run in groups.items():
        if run[0][4] != 'hook' and g not in reached:
            walk(g, None, None, (None, False), [])
    for lo, hi, kind in ctx.groups:          # pointers written into stock data tables
        if kind != 'stockdata':
            continue
        for a in range((lo + 3) & ~3, hi, 4):
            v = struct.unpack_from('<I', ctx.bblk, a - E.B0)[0]
            ts, ss = ctx.sec_of(v), ctx.sec_of(a)
            if ts and ss is not None and E.B0 <= v < E.B0_END and ctx.ready_pos(ts) > ctx.ready_pos(ss):
                r.add('WARN', f'{hx(a)} now holds {hx(v)}, a pointer into section {ts}, in section {ss} data: whoever calls through it must not run before section {ts} is ready')


def hook_jumps(ctx):
    """(site, length, kind, end of the changed run): a jmp (dc, 5 B) or call (dd, 7 B) written over stock code at the
    start of a run of changed bytes, read from the bytes themselves (a hook can cross a function boundary)"""
    out = []
    for lo, hi in ranges(ctx.changed, gap=0):
        if ctx.classify(lo, hi) not in ('stock', 'stockdata'):
            continue
        for a in (lo - 1, lo):
            op = ctx.bblk[a - E.B0]
            if op in (0xdc, 0xdd) and ctx.sblk[a - E.B0:a - E.B0 + 2] != ctx.bblk[a - E.B0:a - E.B0 + 2] or (a == lo and op in (0xdc, 0xdd)):
                n = 5 if op == 0xdc else 7
                t = (a + struct.unpack_from('<i', ctx.bblk, a - E.B0 + 1)[0]) & 0xffffffff
                if any(l2 <= t < h2 for l2, h2 in ctx.ours()) or ctx.sec_of(t) is not None:
                    out.append((a, n, 'jmp' if op == 0xdc else 'call', max(hi, a + n)))
                    break
    return out


def hook_sites(ctx):
    r = ctx.result('H1', 'hook jumps stay inside one 16-byte line, and no stock branch lands inside the replaced bytes')
    targets = ctx.scan.targets if ctx.scan else set()
    for a, n, what, end in hook_jumps(ctx):
        if a // 16 != (a + n - 1) // 16:
            r.add('FAIL' if ctx.runtime_patch else 'INFO', f'{hx(a)} {what} ({n} B) crosses the 16-byte line at {hx((a + n - 1) & ~15)}: '
                  + ('it is written while code runs, so another core may fetch half of it: move the site' if ctx.runtime_patch
                     else 'fine in a flashed build, but never patch this site while the camera runs'))
        inside = sorted(t for t in targets if a < t < end)
        if inside:
            r.add('FAIL', f'{hx(a)}: stock code branches to {", ".join(hx(t) for t in inside[:4])}, inside the replaced bytes {hx(a)}-{hx(end)}')
        for sa, sb, smn, sops in disasm(ctx.objdump, ctx.spath, a, end):
            if XFER.match(smn) or smn.startswith(('ret', 'rti', 'setlb')) or 'pc' in sops:
                r.add('WARN' if ctx.runtime_patch else 'INFO', f'{hx(a)}: the replaced stock bytes hold {hx(sa)} {smn} {sops}, '
                      'which a stub cannot re-run as it is')


def isa(ctx):
    r = ctx.result('A2', 'plain MN10300 code only (no AM33-only encodings)')
    for a, b, mn, ops, kind, g in ctx.insns:
        if am33_only((a, b, mn, ops)):
            r.add('INFO' if kind == 'guess' else 'FAIL', f'{hx(a)} {b.hex()} {mn} {ops} ({kind})')


def alignment(ctx):
    r = ctx.result('A3', 'word and halfword accesses with a known address are aligned (MN103 traps otherwise)')
    groups = {}
    for ins in ctx.insns:
        groups.setdefault(ins[5], []).append(ins)
    for g, run in groups.items():
        for a, mn, ops, ea, size, how, st in static_accesses(run):
            if size in (2, 4) and ea % size:
                r.add('INFO' if run[0][4] == 'guess' else 'FAIL', f'{hx(a)} {mn} {ops}: {size}-byte access at {hx(ea)} ({how})')


def provenance(ctx):
    r = ctx.result('A1', 'every absolute address in changed code is one stock code uses, or a function entry')
    if not ctx.scan:
        r.add('WARN', 'no stock listing')
        return
    nat, seen = ctx.scan.operands | ctx.scan.entries, set()
    hooked = {ctx.function_at(lo) for lo, hi, k in ctx.groups if k == 'stock'}
    ours = ctx.ours()
    for a, b, mn, ops, kind, g in ctx.insns:
        for v in immediates(ops):
            alias = v ^ 0xc0000000 if 0xa0000000 <= v < 0xa2000000 else v
            if v in seen or any(lo <= x < hi for lo, hi in ours for x in (v, alias)):
                continue
            seen.add(v)
            if v in nat or alias in nat:
                continue
            if XFER.match(mn) and ctx.function_at(v) in hooked:
                continue                     # return into a hooked function
            r.add('WARN' if kind == 'guess' else 'FAIL', f'{hx(v)} at {hx(a)} ({mn} {ops}) is not used by stock code')


T_LOOP = 'a loop'


def masked_time(ctx):
    """static part of the interrupt and critical-section budget: no loop while interrupts are off or the kernel
    critical section is held, in our own code"""
    r = ctx.result('T1', 'no loop in our code while interrupts are off or the critical section is held')
    groups = {}
    for ins in ctx.insns:
        if ins[4] in ('code', 'hook', 'guess'):
            groups.setdefault(ins[5], []).append(ins)
    for g, run in groups.items():
        off = lock = None
        for a, b, mn, ops, kind, _ in run:
            o = ops.replace(' ', '')
            t = target(ops)
            if o.endswith(',psw') and mn == 'and':
                m = NUMV.match(o.split(',')[0])
                if m and not number(o.split(',')[0]) & 0x800:
                    off = a
            elif o.endswith(',psw') and mn in ('or', 'mov'):
                if mn == 'or' and off is None and kind != 'guess':
                    r.add('WARN', f'{hx(a)} or {o.split(",")[0]},psw sets IE without turning it off first: if the caller had '
                          'interrupts off, this turns them on inside its window. Save PSW and restore it')
                off = None
            elif mn.startswith('call') and t == E.CS_ENTER:
                lock = a
            elif mn.startswith('call') and t == E.CS_LEAVE:
                lock = None
            elif (off or lock) and XFER.match(mn) and t is not None and (off or lock) <= t <= a:
                what = 'interrupts off' if off else 'the critical section held'
                r.add('INFO' if kind == 'guess' else 'WARN', f'{hx(a)} {mn} {hx(t)}: {T_LOOP} with {what} (from {hx(off or lock)}): keep it to a few hundred instructions')
            elif (off or lock) and mn.startswith('call') and t is not None:
                what = 'interrupts off' if off else 'the critical section held'
                r.add('INFO', f'{hx(a)} {mn} {hx(t)}: a call with {what}: it must not wait, block or touch files')
