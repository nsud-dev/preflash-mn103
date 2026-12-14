"""Reading MN103 code: objdump, instruction patterns, and what a run of instructions stores where."""
import json
import os
import re
import subprocess

from .body import ADDR_SPACES, B0

INS = re.compile(r'^\s*([0-9a-f]{8}):\t((?:[0-9a-f]{2} )+)\s*(?:\t(\S+)\s*(.*))?$')
XFER = re.compile(r'^(call|calls|jmp|bra|b(eq|ne|lt|gt|le|ge|cs|cc|hi|ls|vc|vs|nc|ns)|l(eq|ne|lt|gt|le|ge|cs|cc|hi|ls|ra))$')
MEMOP = re.compile(r'\(([^()]*)\)')
NUMV = re.compile(r'^(?:0x([0-9a-f]+)|(-?\d+))$')
DEC = re.compile(r'(?<![0-9a-fx])(-?\d{9,10})(?!\d)')
REGS = ('d0', 'd1', 'd2', 'd3', 'a0', 'a1', 'a2', 'a3')
STORE_SIZE = {'mov': 4, 'movhu': 2, 'movh': 2, 'movbu': 1, 'movb': 1}


def parse_lines(lines):
    """objdump lines -> [(addr, bytes, mnemonic, operands)]. objdump puts bytes past the fourth on a second line with
    no mnemonic: those are joined to their instruction."""
    out = []
    for line in lines:
        m = INS.match(line)
        if not m:
            continue
        b = bytes.fromhex(m.group(2).replace(' ', ''))
        if m.group(3) is None:
            if out and out[-1][0] + len(out[-1][1]) == int(m.group(1), 16):
                a, b0, mn, ops = out[-1]
                out[-1] = (a, b0 + b, mn, ops)
            continue
        out.append((int(m.group(1), 16), b, m.group(3), (m.group(4) or '').strip()))
    return out


def disasm(objdump, path, lo, hi):
    """instructions of the raw block0 file at path between run-time addresses lo and hi"""
    p = subprocess.run([objdump, '-D', '-b', 'binary', '-m', 'am33-2', f'--adjust-vma={B0:#x}', f'--start-address={lo}',
                        f'--stop-address={hi}', path], capture_output=True, text=True)
    out = parse_lines(p.stdout.splitlines())
    if p.returncode != 0 or (hi - lo >= 8 and not out):
        # a failed or empty disassembly must stop the run, never let the checks pass on nothing
        raise RuntimeError(f'objdump gave no instructions for {lo:#x}-{hi:#x} (exit {p.returncode})')
    return out


def listing(objdump, path, cache_dir):
    """full listing of a block0 file, made once (about a minute, about 480 MB) and kept in cache_dir"""
    import hashlib
    h = hashlib.sha256(open(path, 'rb').read()).hexdigest()[:16]
    out = os.path.join(cache_dir, f'block0-{h}.dis')
    if not os.path.exists(out):
        with open(out + '.tmp', 'w') as fh:
            subprocess.run([objdump, '-D', '-b', 'binary', '-m', 'am33-2', f'--adjust-vma={B0:#x}', path], stdout=fh, check=True)
        os.replace(out + '.tmp', out)
    return out


class Scan:
    def __init__(self, operands, targets, entries, after_psw, rti):
        self.operands, self.targets, self.entries, self.after_psw, self.rti = operands, targets, entries, after_psw, rti


def scan_listing(path, cache_dir):
    """one pass over a full listing: every absolute operand, every branch target, every call target (function entries),
    the instruction after each PSW write and each rti. Cached as JSON."""
    cp = os.path.join(cache_dir, os.path.basename(path) + '.scan.json')
    if os.path.exists(cp):
        j = json.load(open(cp))
        return Scan(set(j['operands']), set(j['targets']), set(j['entries']), {int(k): v for k, v in j['after_psw'].items()}, j['rti'])
    operands, targets, entries, after_psw, rti, prev = set(), set(), set(), {}, [], None
    with open(path, errors='replace') as fh:
        for line in fh:
            m = INS.match(line)
            if not m or m.group(3) is None:
                continue
            a, mn, ops = int(m.group(1), 16), m.group(3), m.group(4) or ''
            if prev is not None:
                after_psw[a] = prev
                prev = None
            for x in re.findall(r'0x([0-9a-f]+)', ops):
                operands.add(int(x, 16) & 0xffffffff)
            for x in DEC.findall(ops):
                operands.add(int(x) & 0xffffffff)
            if XFER.match(mn):
                t = re.search(r'0x([0-9a-f]+)', ops)
                if t:
                    targets.add(int(t.group(1), 16))
                    if mn.startswith('call'):
                        entries.add(int(t.group(1), 16))
            if ops.strip().endswith(',psw') and mn in ('and', 'or', 'mov'):
                prev = a
            elif mn == 'rti':
                rti.append(a)
    json.dump({'operands': sorted(operands), 'targets': sorted(targets), 'entries': sorted(entries), 'after_psw': after_psw,
               'rti': rti}, open(cp, 'w'))
    return Scan(operands, targets, entries, after_psw, rti)


def immediates(ops):
    """the addresses an operand string names (hex, or 9-10 digit decimals as objdump prints mov imm32)"""
    v = {int(x, 16) for x in re.findall(r'0x([0-9a-f]+)', ops)}
    v |= {int(x) & 0xffffffff for x in DEC.findall(ops)}
    return {x for x in v if any(lo <= x < hi for lo, hi in ADDR_SPACES)}


def number(t):
    m = NUMV.match(t.strip())
    return None if not m else (int(m.group(1), 16) if m.group(1) else int(m.group(2))) & 0xffffffff


def target(ops):
    m = re.search(r'0x([0-9a-f]+)', ops)
    return int(m.group(1), 16) if m else None


def _plain_udf(b):
    op, p = b[0], (b[1] if len(b) > 1 else 0)
    if op in (0xf9, 0xfb, 0xfd):
        nn, tt = p >> 4, (p >> 2) & 3
        return (nn == 0 and tt == 0) or (nn == 1 and tt == 1) or (nn == 14 and tt == 0)
    if op == 0xf6:
        return (p >> 4) in (0, 1, 2, 3, 4, 5, 6, 12, 13, 15)
    if op == 0xf5:
        return (p >> 4) in (0, 1)
    return True


def am33_only(ins):
    """an encoding the stock program never uses: AM33-only forms, extended registers, or bytes objdump can't decode"""
    a, b, mn, ops = ins[:4]
    return b[0] in (0xf7, 0xfe) or not _plain_udf(b) or bool(re.search(r'\bx?r[0-7]\b', ops)) or mn.startswith('.')


def static_accesses(insns):
    """every data access whose address is known without running: (addr, mnemonic, operands, ea, size, how, is_store).
    Known means an absolute operand, a register loaded with a constant earlier in the same straight run, or an sp
    displacement."""
    out, known, last_end = [], {}, None
    for ins in insns:
        a, b, mn, ops = ins[:4]
        if last_end is not None and a != last_end:
            known = {}
        last_end = a + len(b)
        size = STORE_SIZE.get(mn)
        parts = [p.strip() for p in re.split(r',(?![^()]*\))', ops)] if ops else []
        if size and len(parts) == 2:
            for k, p in enumerate(parts):
                m = MEMOP.fullmatch(p)
                if not m:
                    continue
                inner = [x.strip() for x in m.group(1).split(',')]
                ea = how = None
                if len(inner) == 1 and number(inner[0]) is not None:
                    ea, how = number(inner[0]), 'absolute'
                elif len(inner) == 1 and inner[0] in known:
                    ea, how = known[inner[0]], f'{inner[0]} = constant'
                elif len(inner) == 2 and inner[1] == 'sp' and number(inner[0]) is not None:
                    ea, how = number(inner[0]), 'sp displacement'
                elif len(inner) == 2 and number(inner[0]) is not None and inner[1] in known:
                    ea, how = (known[inner[1]] + number(inner[0])) & 0xffffffff, f'{inner[1]} = constant + displacement'
                if ea is not None:
                    out.append((a, mn, ops, ea, size, how, k == 1))
        dst = parts[-1] if parts else None
        if XFER.match(mn) or mn.startswith(('call', 'ret', 'rti', 'trap')):
            known = {}
        elif mn == 'mov' and len(parts) == 2 and dst in REGS:
            v = number(parts[0])
            if v is None:
                v = known.get(parts[0])
            if v is None:
                known.pop(dst, None)
            else:
                known[dst] = v
        elif mn == 'add' and len(parts) == 2 and dst in known and number(parts[0]) is not None:
            known[dst] = (known[dst] + number(parts[0])) & 0xffffffff
        elif mn == 'movm':
            known = {k: v for k, v in known.items() if k not in ops}
        elif dst in REGS:
            known.pop(dst, None)
    return out
