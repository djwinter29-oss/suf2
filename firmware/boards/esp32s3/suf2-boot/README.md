# ESP32-S3 SUF2 boot and recovery

See the [board guide](../README.md) for setup, image semantics, layout and limits.

The custom SUF2 bootloader is the ESP32-S3 second stage, replacing ESP-IDF's
default boot entry and selection policy while reusing IDF platform services.
There is no additional ESP-IDF bootloader stage before it. The USB installer
is a separate recovery application. See
[SUF2 as the second-stage
bootloader](../../../../docs/implementers/secure-boot/esp32s3.md#4-suf2-as-the-esp32-s3-second-stage-bootloader)
for the proposed hardware-protected chain; the demo does not enable it.

Recovery implementation files and shared private helpers live under [src/](src/),
with the recovery entry point in [main.c](src/main.c).
The second-stage entry and its component CMake file live under [boot/main/](boot/main/).
[main/CMakeLists.txt](main/CMakeLists.txt) only registers the recovery component;
the project CMake entry point and this guide stay at the top level.

- `boot/main/` overrides ESP-IDF's second-stage entry point.
  It checks the expected factory/candidate partition positions, consumes a
  one-shot update request, and verifies committed SUF2 metadata and installed
  bytes before parsing the native application image.
  The component is named `main` to replace IDF's default boot entry. Its CMake
  file is separate because IDF links the second-stage bootloader and recovery
  application as different executables, with different libraries and linker
  scripts.
- Only the selected authorized candidate or the trusted recovery application is
  passed to IDF as a factory partition. Other factory/test/OTA fallback entries
  are removed. The candidate's declared partition length is bounded by its
  signed image length. There is no deep-sleep fast-boot path.
- [main.c](src/main.c) coordinates the USB MSC recovery application. Its private
  [receiver](src/update/receiver.c) uses the SUF2 block and manifest APIs, caches the
  candidate in PSRAM, and exposes the optional `suf2_disk` drive. It resumes pending installs, serializes
  receiver/store access with a
  FreeRTOS mutex, and reports errors on UART and the virtual drive.
- [usb/](src/usb/) groups TinyUSB configuration, descriptors, mass-storage
  integration and callbacks other than disk writes. [msc.c](src/usb/msc.c) implements the
  single-function mass-storage device, including its descriptors and USB task.
- [update_request.h](src/boot/update_request.h) is the private RTC recovery-request
  helper shared by boot selection and blink, not a SUF2 library port.
- [port/](src/port/) contains ROM SHA/micro-ecc verification and authorized key
  access, plus the recovery disk-write adapter. Bounded flash access and aligned
  bootloader reads belong to the flash store.
- [update/](src/update/) groups collection, private update types/helpers and
  [image verification](src/update/image_verify.c) and
  [update internals](src/update/internal.h).
- [storage/](src/storage/) contains the [flash store](src/storage/flash_store.c).
  The image checks and flash store implement
  the fixed single-region native-image profile and fixed flash layout, without
  generic storage configuration or an unused flash-streaming receiver.
  Bootloader builds include only the store's read operations; recovery owns
  installation, journaling and commit.

The default build creates `build/esp32s3/esp32s3.bin`, merging this project's
custom second stage, partition table and recovery app for serial provisioning
at `0x0`. Intermediate BIN/ELF files stay under `build/esp32s3/suf2-boot/`.

The recovery application reuses the existing RP2 Mbed TLS source with IDF's
Mbed TLS library, rather than maintaining a duplicate backend. The second-stage
bootloader uses IDF's ROM SHA implementation and micro-ecc to avoid a heap-based
crypto port. Both stages use the same generated public-key table and product
policy; their authorized key getters live in the key adapter, not in image
policy structures or either main loop. The SUF2 public APIs
remain in [include/suf2/](../../../suf2/include/suf2/); collection, image checks
and installation belong to this demo. Collection state is directly owned by
the recovery application; image checks borrow authenticated region views from
the retained manifest rather than decoding a second manifest structure.
Both stages retain their own storage mappings and region-read loops, using the
library's [incremental region API](../../../suf2/include/suf2/suf2_region.h) for
exact-length plaintext hashing. Authenticated digest comparisons and complete
image authorization remain in the demo.

Port source basenames match their SUF2 contract headers:
[suf2_crypto_port.c](src/port/suf2_crypto_port.c) and
[suf2_key_port.c](src/port/suf2_key_port.c) provide the second-stage backends.
The same key adapter implements recovery lookup and package-key derivation
from the generated tables; no key-port entry points remain in either main loop.
Recovery reuses RP2's Mbed TLS crypto adapter, not
RP2's single-bundled-key backend. Its authorized key getters remain in the
ESP32-S3 integration.
Public-key lookup only matches the requested ID and copies the bundled bytes.
Mbed TLS and the second-stage micro-ecc adapter validate the P-256 point during
signature verification; lookup does not repeat that validation.
[suf2_disk_port.c](src/port/suf2_disk_port.c) implements recovery host writes,
retaining partial-sector state and forwarding complete sectors to its receiver.
The private [msc.h](src/usb/msc.h) helpers bind the receive callback
and reset incomplete writes. The USB write callback lives with the write port;
other USB callbacks and disconnect/eject handling stay in [msc.c](src/usb/msc.c).
This write port is not linked into the second stage.
Port source names match their external contract headers; `update_types.h`
keeps the name used by generated key headers.
Only the matching adapter sources include the
[port contracts](../../../suf2/include/port/); ordinary demo code uses the
public APIs.

Protection of both the second-stage loader and recovery application, including
their bundled keys and policy, belongs to platform integration. Each mutable
stage must be authenticated by an earlier trusted stage or protected as the
root of trust. The demo does not enable secure boot or provision eFuses, and
does not substitute a loader CRC or SHA self-check for that protection.
See the [platform requirements](../../../../docs/implementers/platform-integration.md).

Recovery finalizes a complete collection while holding its mutex. It
authenticates the manifest and checks PSRAM coverage and digests once, preflights
the destination, copies the candidate, then hashes the installed regions before
journaling. The authenticated views remain backed by unchanged session bytes
throughout this operation; installation does not repeat signature verification.
Pending-journal recovery and the second-stage boot path authenticate the retained
manifest afresh rather than trusting a previous session.
