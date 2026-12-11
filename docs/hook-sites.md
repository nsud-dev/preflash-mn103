# Choosing a hook site

A hook replaces a few bytes of stock code with a jump to your code. Your code runs the replaced instructions and
jumps back. Three rules decide whether a site is safe.

## Rule 1: the jump stays inside one 16-byte line

The CPU fetches code in 16-byte lines. A 5-byte `jmp` that starts at an address ending in `c` to `f` crosses into the
next line.

In a flashed build this is fine. The camera copies the program before any of it runs, so no CPU ever sees half a jump.

It is not fine when the jump is written while the camera runs, by a mod loader or a card mod. The writer changes one
line and then the other. Another CPU can fetch in between and run one line of old bytes with one line of new bytes.
That is a crash that happens only sometimes.

The test is simple. For a jump of n bytes at address a, `a // 16` must equal `(a + n - 1) // 16`. A 5-byte jump fits
when its address ends in `0` to `b`.

A real case shows why the rule must be checked per firmware and not carried over by address. On the OM-5 Mark II 1.1,
the card-read function starts at `0x606aa54e`. A jump there crosses the line at `0x606aa550`. The same function on the
E-M5 Mark III 1.7 starts at `0x606320f2`, where a jump fits. A hook moved from one body to the other by its address
would break the rule (desk check of the stock OM-5 Mark II 1.1 program). The safe way on that body is to hook two points inside the function instead.

## Rule 2: no stock branch lands inside the replaced bytes

Stock code may branch to the second or third instruction you replaced. It would then run the middle of your jump as
if it were an instruction. Check every branch, jump and call in the whole program, not only in the hooked function.

## Rule 3: the replaced instructions can run somewhere else

Your stub runs the replaced instructions at another address. A relative branch, a call, a return, a loop
instruction (`setlb`, `lcc`) or anything that reads `pc` behaves differently there. Choose a site where the replaced
instructions are plain moves and arithmetic, or rewrite those instructions by hand in the stub.

## How H1 reports these

| rule | flashed build | written while the camera runs (`runtime_patch`) |
|---|---|---|
| 1: one 16-byte line | INFO: don't reuse the site for a run-time patch | FAIL |
| 2: no branch inside | FAIL | FAIL |
| 3: replaced instructions | INFO | WARN |

*H1 levels by rule.*

Credit for rule 1 goes to OMKit (necrostaz), whose loader writes hooks by the same rule.
