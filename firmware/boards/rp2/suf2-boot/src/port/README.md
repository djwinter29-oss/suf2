# RP2 SUF2 ports

This folder contains the RP2 board example's crypto, key and disk-write adapters.
The Mbed TLS adapter implements the declaration-only
[crypto port contract](../../../../../suf2/include/port/suf2_crypto_port.h). The portable
SUF2 core does not provide these cryptographic implementations.
The public SUF2 API remains in
[suf2.h](../../../../../suf2/include/suf2/suf2.h).
Collection, flash access and installation are private demo responsibilities.

[suf2_crypto_port.c](suf2_crypto_port.c) matches the crypto port header and
implements SHA-256, P-256 verification and streaming
AES-256-GCM decryption with constant-time tag comparison.
[suf2_key_port.c](suf2_key_port.c) implements the key port for one bundled
verification public key and at most one master key. It compares the requested
nonzero wire ID directly with the sole entry, copies the public key, rejects
other IDs, and derives
package keys without returning master-key bytes. Failed operations leave
outputs unchanged and erase temporary derived keys.
The loader main loop uses generated provisioning metadata, not key-material
tables.
The crypto adapter validates P-256 points during signature verification;
lookup does not repeat that validation. The crypto adapter does not depend on
boot policy or storage types.
`suf2_mbedtls_config.h` selects the minimal verification/decryption Mbed TLS build.
The CMake project produces `suf2_crypto_mbedtls` and `suf2_mbedtls` targets;
the board integration links the crypto target to `suf2`.
Native verifier tests and ESP32-S3 recovery
reuse the crypto adapter. The configurable native test-key provider
is test-only; it is not linked into the RP2 loader.

[suf2_disk_port.c](suf2_disk_port.c) implements the
[disk-write contract](../../../../../suf2/include/port/suf2_disk_port.h). It owns
partial-sector assembly and forwards complete sectors to the demo receiver.
The USB write callback lives with this adapter; the remaining USB callbacks
stay in [msc.c](../usb/msc.c). The reset declared in
private [msc.h](../usb/msc.h) discards incomplete writes on
initialization, eject and disconnect. This source is linked into the loader
only, not the portable disk or crypto libraries. USB runtime validation is
manual on the board.

For a different platform, select and link a suitable maintained crypto
provider, platform ROM service, or hardware-accelerated implementation, then
adapt it to the functions declared in `suf2_crypto_port.h`. If you write the
adapter, use an established cryptographic library rather than custom
primitives. Implement authorized key lookup through
[suf2_key_port.h](../../../../../suf2/include/port/suf2_key_port.h) and link
your backend through the firmware build. Storage callbacks belong to your
bootloader integration. Do not put implementation files or
platform headers in `firmware/suf2/include/`.
Include port contracts only in the matching adapter sources; ordinary
bootloader code uses the public APIs without importing those contracts.

The RP2 demo always links this Mbed TLS adapter. To use another provider in a
product integration, replace that build wiring and link your adapter/provider.
The linker must resolve all required crypto functions, including signature
verification that rejects invalid public keys.
