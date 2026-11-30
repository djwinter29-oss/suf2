# ESP32-S3 SUF2 boot and recovery

See the [board guide](../README.md) for setup, image semantics, layout and limits.

Implementation files and private headers live under [src/](src/).
The project CMake entry point and this guide stay at the top level.

- `src/bootloader_components/main/` overrides ESP-IDF's second-stage entry point.
  It checks the expected factory/candidate partition positions, consumes a
  one-shot update request, and verifies committed SUF2 metadata and installed
  bytes before parsing the native application image.
- Only the selected authorized candidate or the trusted recovery application is
  passed to IDF as a factory partition. Other factory/test/OTA fallback entries
  are removed. The candidate's declared partition length is bounded by its
  signed image length. There is no deep-sleep fast-boot path.
- `src/main/` is the USB MSC recovery application. Its private
  [receiver](src/main/receiver.c) uses the SUF2 block and manifest APIs, caches the
  candidate in PSRAM, and exposes the optional `suf2_disk` drive. It resumes pending installs, serializes receiver/store access with a
  FreeRTOS mutex, and reports errors on UART and the virtual drive.
- `src/port/` contains bounded flash access, aligned bootloader read adapters,
  ROM SHA/micro-ecc verification and the RTC update-request helper. Its private
  [image checks](src/image_check.c) and [slot store](src/slot_store.c) live directly
  under `src/` and are used by this demo's recovery application and second stage, not
  by a shared board-common bootloader layer.

The recovery application reuses the existing RP2 Mbed TLS source with IDF's
Mbed TLS library, rather than maintaining a duplicate backend. The second-stage
bootloader uses IDF's ROM SHA implementation and micro-ecc to avoid a heap-based
crypto port. Both stages include the same generated public-key table and product
policy and implement the authorized key-port getters. The SUF2 public APIs
remain in [include/suf2/](../../../suf2/include/suf2/); collection, image checks
and installation belong to this demo. Collection state is directly owned by
the recovery application; image checks borrow authenticated region views from
the retained manifest rather than decoding a second manifest structure.

Port source basenames match their SUF2 contract headers:
[suf2_crypto_port.c](src/port/suf2_crypto_port.c) and
[suf2_key_port.c](src/port/suf2_key_port.c) provide the second-stage backends.
Recovery reuses RP2's Mbed TLS crypto adapter and private point validator, not
RP2's single-bundled-key backend. Its authorized key getters remain in the
ESP32-S3 integration.
[suf2_disk_port.c](src/port/suf2_disk_port.c) implements recovery host writes,
retaining partial-sector state and forwarding complete sectors to its receiver.
The private [usb.h](src/main/usb.h) helpers bind the receive callback
and reset incomplete writes. USB callbacks and disconnect/eject handling stay
in [usb.c](src/main/usb.c); this write port is not linked into the second stage.

Recovery finalizes a complete collection while holding its mutex. It
authenticates the manifest and checks PSRAM coverage and digests once, preflights
the destination, copies the candidate, then hashes the installed regions before
journaling. The authenticated views remain backed by unchanged session bytes
throughout this operation; installation does not repeat signature verification.
Pending-journal recovery and the second-stage boot path authenticate the retained
manifest afresh rather than trusting a previous session.
