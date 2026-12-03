---
name: manual-hardware-test
description: Guide a user through an existing SUF2 board hardware test plan one manual step at a time, and record only the evidence they report.
---

# Manual SUF2 hardware testing

Use this skill when the user wants help preparing for or performing a physical
SUF2 update and recovery test. The authoritative procedures are:

- ESP32-S3: [hardware test plan](../../../docs/tests/esp32s3-hardware-test-plan.md)
- Pico / Pico 2: [RP2 hardware test plan](../../../docs/tests/rp2-hardware-test-plan.md)
- Black Pill / NUCLEO-H753ZI: [STM32 hardware test plan](../../../docs/tests/stm32-hardware-test-plan.md)

Follow the selected plan and its linked board guide. Do not copy its procedure
into a new document or substitute an unverified procedure.

## Conduct the test

1. Establish the exact board and target, which package case(s) the user wants
   to run, and whether the installed loader is released or a matching local
   development build. Read the selected plan and relevant board guide before
   giving instructions. If the board or loader is uncertain, resolve that
   before proceeding.
2. Explain any prerequisites and risks, including USB connections, power,
   test-key limitations and required local artifacts. A released demo loader
   has encryption disabled; run an encrypted case only with a matching local
   development loader. Never request or expose private/product keys.
3. Guide the user one physical step at a time. Ask them to report the
   observation before moving to the next step. Distinguish host-side checks
   from observations made on the physical board.
4. Do not flash a board, provision firmware, or copy a package to a mounted
   device unless the user explicitly authorizes that specific action. Before
   any authorized write, confirm the exact target, interface and artifact
   against the selected plan. Never perform irreversible provisioning or
   flash the ESP32-S3 blink project's generated bootloader.
5. Do not infer success from a build, package verification, dry run, simulated
   output, reset, or unverified user report. Record only observations the user
   explicitly provides. Follow the plan's criteria for Pass, Fail and
   Confirmed; results apply only to the exact board and cases exercised.
6. Create or edit a dated test record only when requested or clearly needed
   to complete the user's requested run. Preserve existing worktree changes,
   include the board identity, package hashes and relevant observations, and
   omit private/master-key contents. If a criterion was not observed, leave
   it Not run rather than filling in an assumed result.

At each pause, state the next manual action and the specific observation
needed. If a failure occurs, stop the sequence, capture the exact status and
console/USB evidence available, and do not mark the case as passed.
