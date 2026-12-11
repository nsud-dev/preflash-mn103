# Credits

Each check here has its own reasons, and several came from other people's work. No code from these projects is
included.

- **OMKit by necrostaz.** The rule that a hook jump must sit inside one 16-byte line when it is written while the
  camera runs (check H1). The idea of checking code writes against the whole range the camera protects (check C1).
- **EPM2Mod by cfu288.** Following a hook through the code it reaches, not only its first jump, when checking the
  order sections become ready in (check S2).
- **fenykl by atx.** The rule that code must never spin while it blocks everything else (check T1).
- **caduceus-om5 by xulfr.** Their write-up of a loader that held the kernel lock for about 14 ms and made the camera
  restart or hang on some starts, which led to the interrupts-off and lock budget (check T1).
- **The OM Firmware Atlas.** Its hazard note that a guard must test "ready", not "requested" (check S2).
- **om10mi-mods by Meghnus.** Proving that each check can fail, with deliberately broken inputs (the self-test).
- **The GNU toolchain.** binutils, whose `objdump` reads MN10300 code for every check here.
