get_filename_component(_repo "${CMAKE_CURRENT_LIST_DIR}/../../../../../.." REALPATH)
get_filename_component(_generated "${SDKCONFIG}" DIRECTORY)
idf_component_register(
    SRCS "boot_select.c"
    INCLUDE_DIRS "${CMAKE_CURRENT_LIST_DIR}" "${_generated}/generated"
    REQUIRES bootloader bootloader_support micro-ecc spi_flash)
target_compile_features(${COMPONENT_LIB} PRIVATE c_std_11)

# Needs the ESP Rust toolchain (espup); the crate targets xtensa-esp32s3-none-elf.
set(_rust_dir "${_repo}/firmware-rs/boards/esp32s3")
set(_rust_target "${CMAKE_BINARY_DIR}/rust")
set(_rust_lib "${_rust_target}/xtensa-esp32s3-none-elf/release/libsuf2_boot_esp32s3.a")
set(_rust_env CARGO_TARGET_DIR=${_rust_target})
if (SUF2_TRUSTED_KEYS)
    list(APPEND _rust_env SUF2_SIGNING_KEY=${SUF2_TRUSTED_KEYS})
endif()
if (SUF2_PRODUCTION)
    list(APPEND _rust_env SUF2_PRODUCTION=1)
endif()
add_custom_command(OUTPUT "${_rust_lib}"
    COMMAND ${CMAKE_COMMAND} -E env ${_rust_env} cargo +esp build --release -p suf2-boot-esp32s3
    WORKING_DIRECTORY "${_rust_dir}"
    COMMENT "Building the Rust SUF2 boot check"
    VERBATIM)
add_custom_target(suf2_rust_boot DEPENDS "${_rust_lib}")
add_dependencies(${COMPONENT_LIB} suf2_rust_boot)
target_link_libraries(${COMPONENT_LIB} INTERFACE "${_rust_lib}")
# The Rust archive is linked last; keep the micro-ecc objects it needs.
target_link_libraries(${COMPONENT_LIB} INTERFACE
    "-Wl,-u,uECC_secp256r1" "-Wl,-u,uECC_valid_public_key" "-Wl,-u,uECC_verify_antifault")
idf_build_get_property(_scripts BOOTLOADER_LINKER_SCRIPT)
target_linker_script(${COMPONENT_LIB} INTERFACE "${_scripts}")
