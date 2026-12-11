"""preflash-mn103: check an E-M5 Mark III 1.7 firmware build against stock before you flash it.

usage: python3 -m preflash_mn103 STOCK.BIN BUILD.BIN OUTDIR [--manifest M.json] [--objdump PATH] [--listing STOCK.dis]
                                 [--regions regions.csv] [--cache DIR]

Writes OUTDIR/REPORT.md and OUTDIR/report.json. Exit code 0 = PASS (warnings listed), 1 = FAIL, 2 = could not run.
Temporary copies of block0 (for objdump) are deleted when the run ends.
"""
import csv
import hashlib
import json
import os
import shutil
import sys
import tempfile

from . import checks, container
from .isa import listing as make_listing, scan_listing

HERE = os.path.dirname(os.path.abspath(__file__))
ORDER = ['F1', 'F2', 'F4', 'F5', 'B1', 'X1', 'S1', 'B2', 'R1', 'C1', 'S2', 'H1', 'A1', 'A2', 'A3', 'T1']


def recovery_table():
    p = os.path.join(HERE, '..', 'data', 'recovery-path-e137.csv')
    if not os.path.exists(p):
        return []
    return [(int(r['start'], 16), int(r['end'], 16), r['reached_from']) for r in csv.DictReader(open(p))]


def run(stock_data, build_data, opts):
    """all checks on two files already in memory; returns the Context with its results"""
    ctx = checks.Context(stock_data, build_data, opts)
    if ctx.sprob:
        ctx.result('F0', 'the stock file does not parse').lines += ctx.sprob
        ctx.results[-1].level = 'FAIL'
        return ctx
    if container.block0(ctx.sb) is None or not checks.container(ctx):
        return ctx
    scan = None
    if opts.get('listing'):
        scan = scan_listing(opts['listing'], opts['cache'])
    ctx.prepare(opts['objdump'], scan)
    checks.boot_critical(ctx)
    checks.other_cpu_buffer(ctx)
    checks.loaded(ctx)
    checks.recovery_path(ctx, recovery_table())
    checks.regions(ctx)
    checks.code_writes(ctx)
    checks.boot_race(ctx)
    checks.hook_sites(ctx)
    checks.provenance(ctx)
    checks.isa(ctx)
    checks.alignment(ctx)
    checks.masked_time(ctx)
    return ctx


def verdict(results):
    lv = 'PASS'
    for r in results:
        lv = checks.worse(lv, r.level)
    return 'FAIL' if lv == 'FAIL' else 'PASS with warnings' if lv == 'WARN' else 'PASS'


def write_report(ctx, outdir, name, sha):
    os.makedirs(outdir, exist_ok=True)
    res = sorted(ctx.results, key=lambda r: ORDER.index(r.id) if r.id in ORDER else 99)
    v = verdict(res)
    md = [f'# Pre-flash check: {name}', '', f'**{v}**', '', f'SHA-256 `{sha}`', '', '| check | result | what |', '|---|---|---|']
    md += [f'| {r.id} | {r.level} | {r.title} |' for r in res]
    for r in res:
        if r.lines:
            md += ['', f'## {r.id} {r.level}: {r.title}', ''] + [f'- {x}' for x in r.lines[:200]]
            if len(r.lines) > 200:
                md.append(f'- ... {len(r.lines) - 200} more lines in report.json')
    open(os.path.join(outdir, 'REPORT.md'), 'w').write('\n'.join(md) + '\n')
    json.dump({'build': name, 'sha256': sha, 'verdict': v,
               'checks': [{'id': r.id, 'level': r.level, 'title': r.title, 'lines': r.lines} for r in res]},
              open(os.path.join(outdir, 'report.json'), 'w'), indent=1)
    return v


def main(argv):
    pos, opt, i = [], {}, 0
    while i < len(argv):
        if argv[i].startswith('--'):
            if i + 1 >= len(argv):
                print(f'{argv[i]} needs a value')
                return 2
            opt[argv[i][2:]] = argv[i + 1]
            i += 2
        else:
            pos.append(argv[i])
            i += 1
    if len(pos) != 3:
        print(__doc__)
        return 2
    tmpdirs = []
    try:
        return _main(pos, opt, tmpdirs)
    except Exception as e:                 # could not run: a missing file, an objdump error, a file it can't read
        print(f'could not run: {type(e).__name__}: {e}')
        return 2
    finally:
        for d in tmpdirs:
            shutil.rmtree(d, ignore_errors=True)


def _main(pos, opt, tmpdirs):
    stock_p, build_p, outdir = pos
    man = json.load(open(opt['manifest'])) if opt.get('manifest') else {}
    objdump = opt.get('objdump') or os.environ.get('MN103_OBJDUMP') or shutil.which('mn10300-elf-objdump')
    if not objdump:
        print('mn10300-elf-objdump not found: pass --objdump or set MN103_OBJDUMP')
        return 2
    cache = opt.get('cache', os.path.expanduser('~/.cache/preflash-mn103'))
    os.makedirs(cache, exist_ok=True)
    sdata, bdata = open(stock_p, 'rb').read(), open(build_p, 'rb').read()
    sb, prob = container.parse(sdata)
    if prob or container.block0(sb) is None:
        print('the stock file does not parse or has no block0:', prob)
        return 2
    lst = opt.get('listing')
    if not lst:
        tmpdirs.append(tempfile.mkdtemp(prefix='preflash-'))
        tmp = os.path.join(tmpdirs[-1], 'stock_block0.bin')
        open(tmp, 'wb').write(container.block0(sb))
        print('making the stock listing once (a minute or two)...', flush=True)
        lst = make_listing(objdump, tmp, cache)
    tmpdirs.append(tempfile.mkdtemp(prefix='preflash-'))
    opts = dict(man, objdump=objdump, listing=lst, cache=cache, work=tmpdirs[-1],
                regions=opt.get('regions') or man.get('regions'))
    if opts['regions'] and not os.path.exists(opts['regions']):
        print(f'regions file not found: {opts["regions"]}')
        return 2
    ctx = run(sdata, bdata, opts)
    if not ctx.results:
        print('no check ran')
        return 2
    sha = hashlib.sha256(bdata).hexdigest()
    v = write_report(ctx, outdir, os.path.basename(build_p), sha)
    for r in ctx.results:
        print(f'[{r.level}] {r.id} {r.title}')
    print(f'\nVERDICT: {v}  -> {os.path.join(outdir, "REPORT.md")}')
    return 1 if v == 'FAIL' else 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
