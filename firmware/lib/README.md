# Third-party libraries

Nothing here is committed except this file. CMake downloads each library at its
pinned commit on first use; the pins live in
[suf2_dependencies.cmake](../boards/cmake/suf2_dependencies.cmake), and each demo
requests only what it needs. The folders are Git-ignored.

| Library | Version | Used for |
| --- | --- | --- |
| `pico-sdk` | 2.3.1 | RP2040/RP2350 builds; only its `lib/tinyusb` submodule is fetched |
| `mbedtls` | 3.6.8 | SHA-256 and ECDSA P-256 verification in the default crypto backend |
| `esp-idf` | v5.5.6 | ESP32-S3 builds, flash/boot support, ROM SHA, micro-ecc and application Mbed TLS |
| `tinyusb` | 0.19.0 | STM32 and ESP32-S3 native USB MSC; independent of Pico SDK's own TinyUSB pin |
| `CMSIS_5`, `cmsis_device_f4`, `cmsis_device_h7` | 5.9.0, v2.6.12, pinned commit | STM32 register definitions |

Prefetch manually with:

```sh
cmake -DSUF2_FETCH="mbedtls;tinyusb" -P firmware/boards/cmake/suf2_dependencies.cmake
```

Set `-DSUF2_FETCH_OFFLINE=ON` to fail instead of using the network. Mbed TLS's
own `framework` submodule is not needed. For ESP32-S3, run
`firmware/lib/esp-idf/install.sh esp32s3` once after fetching ESP-IDF.
