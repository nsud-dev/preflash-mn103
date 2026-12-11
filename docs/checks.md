# The checks

Each check reports PASS, INFO (worth knowing), WARN (look at it before you flash) or FAIL (fix it first).

## Container (F1, F2, F4, F5)

An update file is a run of blocks. Each block has a header, an obscured payload and a trailer that repeats the header
and ends with a checksum. The camera's own update check refuses a file whose blocks don't sum to zero.

- **F1** fails when a block's checksum is wrong or its trailer differs from its header.
- **F2** fails when a block was added or removed, or changed its address, type, id, size or version.
- **F4** warns when a block other than block0 changed. preflash-mn103 checks block0 only in detail.
- **F5** fails when a sub-block nested inside a block has a wrong checksum. The camera's update check looks only at
  the outer blocks, so such a file installs and the fault shows up later.

## Boot-critical bytes (B1)

The program starts with a boot stub. It copies the first part of block0 (the always-ready part) and then loads ten
sections, each to its own address. A table holds each section's start. A small function returns each section's end,
one `mov imm32,d0` per section.

B1 fails when a byte of the boot stub, the section table or that function changes, except for the end values. An end
value that runs into the next section fails. A section end that no camera has booted with is a warning. An untested
end for the always-ready copy fails, because the boot stub uses it before anything else runs. The stock values, and
the raised values that booted on our camera, are listed in `body.py`.

## The other CPUs' boot buffer (X1)

At start-up the first CPU reads 6 KB from flash `0x41be2000` into `0xa1483000`. The other two CPUs copy it again
when they start. A section 10 end that finishes right at that buffer boots once, then restarts the camera at every
power-on.

X1 fails when a section, its flash copy or any changed byte comes closer to the buffer than one cache line (32 bytes).
It warns when they are closer than 4 KB. It also fails when the boot code that names the buffer no longer has its
stock form, or names two different buffers.

## Loaded sections (S1)

S1 fails when new bytes lie outside every section the camera loads. They will not be in memory when your code needs
them. Raise that section's end (see B1) or move the bytes.

## Recovery path (B2)

The camera's way back from a bad build is its card updater. It needs the boot stub, the section loader, the file
system, the update check and writer, and the watchdog. B2 fails when a byte changes in any of the 2,579 functions on
those paths (`data/recovery-path-e137.csv`). If they break, flashing stock again may not work.

## Free space (R1)

R1 warns when the build puts bytes in space that was empty in stock and that your regions file doesn't name. It fails
when it uses a region whose owner the manifest doesn't list. Bytes inside the manifest's `code` ranges are yours and
are not reported. Keeping a regions file stops two features from using the same space.

## Code writes (C1)

The camera protects its code. A store into program code through the cached view (`0x6…` addresses) resets the camera.
Writes through the uncached view (`0xa…`) are how a loader patches code safely.

C1 lists every store in the build whose address is known without running it: an absolute address, a register loaded
with a constant just before, or a stack offset. It compares them with stock.

- A new cached store into the always-ready code fails.
- A new cached store into one of sections 1 to 9 is a warning. Stock 1.7 has no valid protection range for those
  sections, so a store there is not known to reset this program. It may still overwrite code.
- A new store through the uncached view is a warning.
- A store into the build's own bytes that would otherwise be a warning is your own data, and is listed only as a
  count. A cached store into the always-ready code still fails.

## Boot race (S2)

Sections are read in one order but only become ready, copied and set up, in index order. A hook in section 2 that
jumps into section 4 can run before section 4 is ready. That causes a boot loop.

The loader keeps a READY word at `0xa26565c0`. Bit n-1 is set once section n is ready. A LOADED word at `0xa26565c4`
is set earlier, when the bytes have only been read. A guard on LOADED still races.

S2 follows every hook through your own code, up to eight steps, and also follows `mov imm32,aN` followed by `jmp (aN)`
or `calls (aN)`. It fails when a path reaches a section that becomes ready later, unless a guard before it covers that
section. A guard is either:

- a read of the READY word followed by `btst` or `and` with the target section's bit, or
- a call to the READY test `0x60045d92` or the wait loop `0x60045dab` with the section number in d0.

It also fails when the path reads the LOADED word or calls its wait loop `0x60045eb3`, and when it jumps to an
address that no section loads. It warns when a pointer into a later section is written into a stock data table,
because whoever calls through it may run too early, and when a guard's section number can't be read. New code that
is not reached from a hook but reaches a later section is a warning.

## Hook sites (H1)

See [hook-sites.md](hook-sites.md). In short, H1 fails when a stock branch lands inside the bytes your hook jump
replaced. When the manifest says `runtime_patch`, it also fails when the jump crosses a 16-byte line, and warns when
the replaced bytes held a branch, call, return or loop.

## Addresses (A1)

Every absolute address in new code must be one stock code already uses, or a function entry, or a return into the
function you hooked. An address with no such evidence is usually a typo or an address from another body or version.
A1 fails in hooks and declared code and warns in bytes that may be data.

## Instruction set (A2)

The camera's CPU runs plain MN10300 code. `objdump -m am33-2` also accepts AM33 encodings, which the stock program
never uses. A2 fails when new code contains one.

## Alignment (A3)

A word or halfword access at an address that is not a multiple of its size traps on the camera. A3 fails when such an
access has an address known without running it.

## Interrupts and the kernel lock (T1)

Code that keeps interrupts off, or holds the kernel's critical section (enter `0x60069e11`, leave `0x60069e5a`), stops
everything else on that CPU. A loader that held the lock for about 14 ms made a camera restart or hang on some
starts.

T1 warns when new code loops while interrupts are off or the lock is held. Keep such loops to a few hundred
instructions. It notes each call made there, because such a call must not wait, block or touch files. It warns when
new code sets PSW bits with `or`, such as `or 0x800,psw` to turn interrupts on, without clearing them first. If the caller had interrupts off, that turns them
on in the middle of its window. Save PSW and restore it instead.

## The self-test

`python3 -m preflash_mn103.selftest STOCK.BIN OUTDIR` makes up to 20 cases from your stock file, two of them
known-good, and checks that each check gives the result it must. The cases are built in memory, and the copies of
block0 that objdump reads are deleted at the end. It covers 12 of the 16 checks. F4 and T1 only ever warn, and F5, S1
and R1 have no case yet. Run it after any change to the checks.
