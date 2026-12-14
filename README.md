# preflash-mn103

Checks for an Olympus E-M5 Mark III firmware 1.7 build, run on your PC before you flash it.

preflash-mn103 compares your modified update file with your own stock 1.7 file. It looks for the mistakes that have
stopped cameras from starting, made them restart, or made them hang. Each check comes from a fault we saw on our own
camera or read about in other people's work. It writes a short report that says what passed, what to look at and what
must be fixed.

## Key points

- The repo holds no firmware. You give it your own stock file and your own build.
- It never writes an update file, and nothing it does touches a camera. Temporary copies of block0 for objdump are
  deleted when a run ends.
- It checks the program block (block0) in detail and the other blocks for changes.
- A self-test breaks your stock file in memory in known ways and confirms that the checks catch them. It covers 12 of
  the 16 checks. F4 and T1 only ever warn, and F5, S1 and R1 have no case yet.

## Requirements

- Python 3.9 or later with NumPy.
- `mn10300-elf-objdump` from GNU binutils. Distributions don't package it, so build binutils from source with
  `./configure --target=mn10300-elf && make`. Put it on your PATH, or pass `--objdump PATH` or set `MN103_OBJDUMP`.
- Your own copy of the stock update file `OLY_E_137_1700_0000_0000.BIN`.

## Quick start

Run from the repo folder. There is nothing to install apart from NumPy.

```sh
git clone https://github.com/nsud-dev/preflash-mn103 && cd preflash-mn103
pip install numpy
python3 -m preflash_mn103 OLY_E_137_1700_0000_0000.BIN MY_BUILD.BIN out/
python3 -m preflash_mn103.selftest OLY_E_137_1700_0000_0000.BIN out/selftest
```

The first run makes a listing of the stock program and keeps it in `~/.cache/preflash-mn103` (a minute or two, and
about 500 MB). Later runs take a few seconds. `--cache DIR` puts the cache somewhere else.

The exit code is 0 for PASS (warnings are listed), 1 for FAIL and 2 when it could not run, for example when objdump fails or gives no instructions. `out/REPORT.md` lists
each check that ran with its lines. If the container checks (F1, F2) fail, the other checks don't run.
`out/report.json` has the same for scripts. The self-test writes `out/selftest/SELFTEST.md` and exits 1 if a case
missed, or 2 if it could not run. The unit tests run with `pip install pytest` and `python3 -m pytest tests`.

## The checks

| check | what it looks for |
|---|---|
| F1 | a block with a wrong checksum, or a trailer that differs from its header |
| F2 | a block added, removed or changed in address, type, id, size or version |
| F4 | changes in blocks other than block0 (a warning) |
| F5 | a nested sub-block with a wrong checksum, which the camera's own update check does not look at |
| B1 | a change to the boot stub or section table, or a section end that overlaps the next section or has not booted |
| X1 | a section or changed byte within 4 KB of the buffer the other CPUs read at start-up |
| S1 | new bytes outside every section the camera loads |
| B2 | a change in a function on the recovery path (boot, card updater, file system, watchdog) |
| R1 | free space used without a record in your regions file |
| C1 | a new store into program code |
| S2 | a hook that reaches a section before the camera has made it ready |
| H1 | a hook jump that splits a 16-byte line, or that a stock branch lands inside |
| A1 | an address in new code that stock code never uses |
| A2 | an instruction encoding the stock program never uses |
| A3 | a word or halfword access at an address that is not aligned |
| T1 | a loop in new code while interrupts are off or the kernel lock is held |

*What each check looks for.*

[docs/checks.md](docs/checks.md) explains each check, why it exists and how to fix what it finds.
[docs/hook-sites.md](docs/hook-sites.md) explains how to choose a safe place for a hook.

## Manifest

A manifest is an optional JSON file that tells the checks what the build means to do.

```json
{
  "code": [["0x6056bf80", "0x6056bfe0"]],
  "features": ["my-feature"],
  "runtime_patch": false
}
```

- `code` lists the address ranges that hold your own code. Inside them, A1, A2 and A3 report a FAIL. Outside them A1
  warns, and A2 and A3 only note what they find. If you declare code ranges, list all of them, because new bytes in
  free space outside them are not checked as code and R1 does not report them.
- `features` names the owners in your regions file that this build may use.
- `runtime_patch` says that your hooks are written while the camera runs, by a loader or a card mod. H1 is stricter
  then.

Pass it with `--manifest`. Pass your regions file with `--regions`, a CSV with the columns `start,end,owner,note` and
hex start and end addresses.

## Limits

- It reads code without running it. An address the code works out at run time is not followed.
- B2's list of recovery-path functions follows direct calls only, so it is a lower bound.
- T1 finds loops, not their length. A short, bounded loop with interrupts off can be fine.
- It knows only stock 1.7. Other bodies and versions have other addresses.

## Corrections

If a check is wrong, too strict or too weak, please open an issue with the report lines and what the camera did.

## Licence

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md).
