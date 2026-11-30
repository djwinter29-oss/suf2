# RP2 crypto port

This is the RP2 board example's Mbed TLS adapter for the declaration-only
[crypto port contract](../../../../suf2/include/suf2/suf2_crypto_port.h). The portable
SUF2 core does not provide these cryptographic implementations.
The public SUF2 API remains in
[suf2.h](../../../../suf2/include/suf2/suf2.h).
Collection, flash access and installation are private demo responsibilities.

`suf2_crypto_mbedtls.c` implements SHA-256, P-256 verification and streaming
AES-256-GCM decryption with constant-time tag comparison.
`suf2_key_mbedtls.c` separately validates public-key points for the demo's
authorized key lookup; the cryptographic adapter does not depend on boot policy
or storage types.
`suf2_mbedtls_config.h` selects the minimal verification/decryption Mbed TLS build.
The CMake project produces `suf2_crypto_mbedtls` and `suf2_mbedtls` targets;
the board integration links the crypto target to `suf2`.
Native verifier tests and RP2 simulation tests reuse this port.

For a different platform, select and link a suitable maintained crypto
provider, platform ROM service, or hardware-accelerated implementation, then
adapt it to the functions declared in `suf2_crypto_port.h`. If you write the
adapter, use an established cryptographic library rather than custom
primitives. Implement authorized key lookup through
[suf2_key_port.h](../../../../suf2/include/suf2/suf2_key_port.h) and link
your backend through the firmware build. Storage callbacks belong to your
bootloader integration. Do not put implementation files or
platform headers in `firmware/suf2/include/`.

To replace the crypto port in the RP2 example, configure with
`-DSUF2_CRYPTO_MBEDTLS=OFF` and link your adapter/provider. Disabling the port
alone is not a working build: the linker must resolve all required crypto
functions and the demo's public-key validation helper.
