"""Facts about the E-M5 Mark III firmware 1.7 program that the checks need.

Every address here is in the stock program. [code] means read from the program, [camera] means seen on our camera.
"""
B0 = 0x60021020                      # run-time address of block0's first byte (the program is copied here)
B0_END = 0x61800fe0                  # end of the address range the program and its sections use
ONCHIP = (0x47000000, 0x47010000)    # on-chip RAM library (memcpy and friends), copied by the boot stub

# The section table (10 rows of RAM start, flash start, size) and the jump table of the function that returns each
# section's end: each case is "mov imm32,d0" (fc cc) followed by the end address [code].
SECT_TABLE = 0x600272a4
END_JT = 0x600472dc
COPY_END_AT = 0x600211af             # "mov imm32,d0": the end of the always-ready copy the boot stub makes [code]

# Sections are read in this order, but become ready in index order [code, camera]
LOAD_ORDER = [1, 7, 2, 3, 4, 5, 6, 8, 9, 10]
READY_ORDER = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]

# The loader sets bit n-1 of the READY word once section n is copied, relocated and initialised. The LOADED word is set
# earlier, when the bytes have only been read: a guard on it still races [code].
READY_WORD, READY_TEST, READY_WAIT = 0xa26565c0, 0x60045d92, 0x60045dab   # test and wait take the section number in d0
LOADED_WORD, LOADED_WAIT = 0xa26565c4, 0x60045eb3
READY_GOOD = {READY_WORD: 'READY word', READY_TEST: 'READY test', READY_WAIT: 'READY wait loop'}
READY_BAD = {LOADED_WORD: 'LOADED word (set before the section is ready)', LOADED_WAIT: 'LOADED wait loop'}

# Bytes that decide whether the camera starts at all
CRITICAL = [(0x60021020, 0x600210f9, 'boot stub entry'), (0x600211af, 0x600211b5, 'always-ready copy end'),
            (0x600272a4, 0x6002732c, 'section table'), (0x600472dc, 0x60047304, 'section end jump table'),
            (0x60045dc5, 0x60045e2e, 'section end switch')]

# Section end values that booted on our camera. A raise to any other value that stays clear of the next section is a
# warning until a camera boots with it. Keys are the "mov imm32,d0" of each case [camera].
SECTION_END_TESTED = {
    0x60045ddb: {0x6022d800},                          # section 1
    0x60045de3: {0x6056c000, 0x60582000},              # section 2
    0x60045e1b: {0x605d4000, 0x605da000},              # section 3
    0x60045deb: {0x6079d800, 0x607b6800},              # section 4
    0x60045df3: {0x60bef800, 0x60c04000},              # section 5
    0x60045dfb: {0x61124000},                          # section 6 (stock)
    0x60045e03: {0x611d4800},                          # section 7
    0x60045e0b: {0x61208800},                          # section 8 (stock)
    0x60045e13: {0x613bb000, 0x613d4000, 0x613fe800},  # section 9
    0x60045e24: {0x61478000, 0x61480000},              # section 10 (0x61483000 booted but reset the camera: see X1)
    0x600211af: {0x600d0800},                          # always-ready copy end
}

# The other CPUs' boot buffer. CPU 0's reset code reads 6 KB from flash 0x41be2000 into 0xa1483000; CPU 1 and CPU 2
# copy it again when they start. A section 10 end raised flush against it booted, then reset the camera at every
# power-on [camera]. Each site is a "mov imm32" (or mov imm16,d0) that names the buffer: (address, register, role).
OTHER_CPU_SITES = [(0x60021246, 'a0', 'flash'), (0x6002124c, 'a1', 'ram'), (0x60021252, 'd0', 'size'),
                   (0x6002126b, 'a1', 'ram'), (0x60027445, 'a1', 'ram'), (0x60027840, 'a1', 'ram')]
FLASH_TO_RAM = 0x61483000 - 0x41be2000   # a section loads from flash at its RAM address minus this

# Kernel critical section: enter returns a token in d0, leave takes it [code]
CS_ENTER, CS_LEAVE = 0x60069e11, 0x60069e5a

ADDR_SPACES = [(0x40000000, 0x48000000), (0x60000000, 0x62000000), (0x80000000, 0x88000000), (0x90000000, 0xb0000000)]
