# SUF2 bootloader

This folder contains the RP2040/RP2350 boot flow, hardware flash adapter,
TinyUSB callbacks and USB descriptors. It uses the portable block-processing,
manifest-authentication and FAT16 APIs in [firmware/suf2](../../../suf2).
Collection and installation are private to this demo, not library APIs.

Implementation files and private headers live under [src/](src/).
Project CMake configuration and this guide stay at the top level.

- [main.c](src/main.c): top-level boot/update flow and status reporting.
- [app_handoff.c](src/boot/app_handoff.c): vector-table checks and application
  handoff.
- [update/](src/update/): receiver collection, duplicate/coverage checks,
  [image verification](src/update/image_verify.c), region hashing and private
  [update internals](src/update/internal.h).
- [flash_store.c](src/storage/flash_store.c): direct hardware writes, retained-manifest
  journal and commit. The demo streams into its single application slot;
  there is no generic storage configuration or buffered copy-install path.
- [usb/](src/usb/): TinyUSB configuration, descriptors and mass-storage integration.
  [msc.c](src/usb/msc.c) binds the virtual drive to TinyUSB;
  [descriptors.c](src/usb/descriptors.c) defines USB device identity and interfaces.
- [port/](src/port/): the reusable example Mbed TLS backend and RP2
  [bundled-key implementation](src/port/suf2_key_port.c), plus the
  [disk-write implementation](src/port/suf2_disk_port.c).

[msc.h](src/usb/msc.h) is the private contract between the main loop and USB
mass storage. Only [main.c](src/main.c) remains at the source root.
The loader uses one explicit CMake source list; these folders do not introduce
additional libraries or change update/boot behavior.
Port source names match their external contract headers; `update_types.h`
keeps the name used by generated key headers.

Runtime validation belongs to the board or product integrator and is manual on
real hardware. See the [manual checklist](../../../README.md#manual-bootloader-validation).
System tests exercise the portable library, not this demo's boot or storage code.

Configure through the [RP2 project](../README.md), then build the loader:

```sh
cmake --build build/rp2040 --target suf2_loader
```

The deployable loader is `build/<board>/<board>.uf2`, for example
`build/rp2040/rp2040.uf2`. Debug intermediates are under
`build/<board>/suf2-boot/`.
See the [firmware guide](../../../README.md) for keys, flash layout and
security limits. This example does not configure hardware secure boot or OTP.

The bootloader reads each region through its local storage mapping and feeds
the library's [incremental region API](../../../suf2/include/suf2/suf2_region.h).
The library owns hash length and provider lifecycle; the bootloader compares
the digest with the authenticated manifest and makes the boot decision.

Shared layout and update-request definitions live in the board-level
[configuration template](../suf2_board_config.h.in). The reboot sequence belongs
to the [blink application](../blink/blink.c), not a bootloader helper library.

The image contains one verification public key and, when enabled, one
encryption master key. Both occupy internal slot zero in their separate
namespaces; their wire IDs remain nonzero provisioning labels. The key port
compares the requested ID directly with the bundled entry, copies the public
key, and rejects other IDs. The crypto backend validates the P-256 point during
signature verification, rather than repeating that work during lookup.
There is no generic key-table lookup in the main loop or image policy.
Signing private keys are never embedded. Native tests keep their configurable
key provider in [test fixtures](../../../../tests/firmware/native/key_port.c), not this
bootloader.

Protection of the loader, bundled keys and policy is a platform responsibility:
the verifier must be immutable or authenticated by an earlier trusted stage.
This demo does not establish that protection with a loader CRC or SHA self-check.
RP2040 has no ROM secure boot; RP2350 provisioning is separate and is not
automated. See the [platform requirements](../../../../docs/implementers/platform-integration.md).

The main loop finalizes a complete collection in one serialized operation,
authenticating the manifest once and checking staged and installed region
digests before journaling and commit. Pending recovery and every boot still
authenticate the retained manifest and hash installed bytes afresh.
