# Shared build logic for the SUF2 loader on RP2040 and RP2350.
#
# A board CMakeLists.txt sets these, then includes this file after
# pico_sdk_init():
#   SUF2_BOARD_NAME             e.g. rp2040
#   SUF2_DEFAULT_FLASH_SIZE     flash size of the default board, in bytes
#   SUF2_APP_VECTOR_OFFSET      vector table offset inside the app slot
#   SUF2_DEFAULT_PRODUCT_NAME   product name used for development builds
#   SUF2_DEFAULT_FAMILY_ID      UF2 family ID the loader accepts by default
#
# It provides:
#   suf2_rp2_add_loader(TARGET)  the loader executable
#   suf2_rp2_add_app(TARGET)     links an application for the app slot and,
#                                when SUF2_SIGNING_KEY is set, packs it into
#                                TARGET.suf2

include_guard(GLOBAL)

set(SUF2_RP2_DIR ${CMAKE_CURRENT_LIST_DIR})
get_filename_component(SUF2_REPO_DIR "${CMAKE_CURRENT_LIST_DIR}/../../.." REALPATH)
set(SUF2_LOADER_VERSION "0.1.0")

# ---- Options ---------------------------------------------------------------

set(SUF2_FLASH_SIZE ${SUF2_DEFAULT_FLASH_SIZE} CACHE STRING "Flash size in bytes")
set(SUF2_LOADER_SIZE 0x10000 CACHE STRING "Flash reserved for the loader, in bytes (multiple of 4096)")
option(SUF2_PRODUCTION "Refuse test keys and the default product name" OFF)
set(SUF2_PRODUCT_NAME "" CACHE STRING "Product name, 1 to 12 printable ASCII characters (default: ${SUF2_DEFAULT_PRODUCT_NAME})")
set(SUF2_FAMILY_ID "" CACHE STRING "UF2 family ID the loader accepts (default: ${SUF2_DEFAULT_FAMILY_ID})")
set(SUF2_MAX_IMAGE_SIZE 0x100000 CACHE STRING "Largest accepted image in bytes; sizes the receiver RAM tables")
set(SUF2_TRUSTED_KEYS "" CACHE STRING "One ID:PATH entry: a nonzero signing-key ID and a PEM public key or certificate")
set(SUF2_SIGNING_KEY "" CACHE FILEPATH "Private key used to pack example apps at build time (development only)")
set(SUF2_USB_VID 0x1209 CACHE STRING "USB vendor ID (default: pid.codes test VID)")
set(SUF2_USB_PID 0x0001 CACHE STRING "USB product ID (default: pid.codes test PID)")
set(SUF2_USB_MANUFACTURER "SUF2 project" CACHE STRING "USB manufacturer string")
set(SUF2_USB_PRODUCT "SUF2 loader (${SUF2_BOARD_NAME})" CACHE STRING "USB product string")
set(SUF2_MAX_PACKAGE_BLOCKS 4200 CACHE STRING "Maximum package blocks retained by the receiver")
option(SUF2_LOADER_UF2 "Also produce loader.uf2 (the SDK fetches and builds picotool)" ON)
if (NOT SUF2_MAX_PACKAGE_BLOCKS MATCHES "^[0-9]+$")
    message(FATAL_ERROR "SUF2_MAX_PACKAGE_BLOCKS must be an integer of at least 2")
endif()
if (SUF2_MAX_PACKAGE_BLOCKS LESS 2 OR SUF2_MAX_PACKAGE_BLOCKS GREATER 4294967295)
    message(FATAL_ERROR "SUF2_MAX_PACKAGE_BLOCKS must fit in the receiver's uint32_t capacity")
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)

# ---- Flash layout ----------------------------------------------------------
#
#   [0, L)            loader
#   [L, L+4K)         META: install journal and commit record
#   [L+4K, end)      application slot
#
# Blocks are programmed into the slot as they arrive; there is no staging area.

math(EXPR _rem "${SUF2_LOADER_SIZE} % 4096")
if (NOT _rem EQUAL 0)
    message(FATAL_ERROR "SUF2_LOADER_SIZE must be a multiple of 4096")
endif()
math(EXPR SUF2_META_OFFSET "${SUF2_LOADER_SIZE}" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR SUF2_APP_OFFSET "${SUF2_LOADER_SIZE} + 4096" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR SUF2_SLOT_SIZE "(${SUF2_FLASH_SIZE} - ${SUF2_APP_OFFSET}) / 4096 * 4096" OUTPUT_FORMAT HEXADECIMAL)
if (SUF2_MAX_IMAGE_SIZE GREATER SUF2_SLOT_SIZE)
    set(SUF2_MAX_IMAGE_SIZE ${SUF2_SLOT_SIZE})
endif()
math(EXPR SUF2_MAX_IMAGE_SIZE "${SUF2_MAX_IMAGE_SIZE} / 4096 * 4096" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR SUF2_APP_BASE "0x10000000 + ${SUF2_APP_OFFSET}" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR SUF2_SLOT_KB "${SUF2_SLOT_SIZE} / 1024")
message(STATUS "SUF2 ${SUF2_BOARD_NAME}: loader ${SUF2_LOADER_SIZE}, app ${SUF2_APP_BASE} (${SUF2_SLOT_KB} KB slot)")

# ---- Product name and family -----------------------------------------------

if (SUF2_PRODUCT_NAME)
    set(_name "${SUF2_PRODUCT_NAME}")
else()
    set(_name "${SUF2_DEFAULT_PRODUCT_NAME}")
endif()
string(LENGTH "${_name}" _len)
if (_len LESS 1 OR _len GREATER 12 OR NOT _name MATCHES "^[ -~]+$" OR _name MATCHES "[\\\"]")
    message(FATAL_ERROR "SUF2_PRODUCT_NAME must be 1 to 12 printable ASCII characters without quotes or backslashes")
endif()
set(SUF2_PRODUCT_NAME_C "\"${_name}\"")
if (SUF2_FAMILY_ID)
    set(SUF2_FAMILY_ID_VALUE "${SUF2_FAMILY_ID}")
else()
    set(SUF2_FAMILY_ID_VALUE "${SUF2_DEFAULT_FAMILY_ID}")
endif()

# ---- Trusted keys ----------------------------------------------------------

set(_shared "${SUF2_REPO_DIR}/tools/keys")
set(_dev_keys "${SUF2_REPO_DIR}/secret")
set(_keys ${SUF2_TRUSTED_KEYS})
if (SUF2_PRODUCTION)
    if (NOT _keys)
        message(FATAL_ERROR "SUF2_PRODUCTION needs SUF2_TRUSTED_KEYS (your release public keys)")
    endif()
    if (_name STREQUAL SUF2_DEFAULT_PRODUCT_NAME)
        message(FATAL_ERROR "SUF2_PRODUCTION needs your own SUF2_PRODUCT_NAME, not the development default")
    endif()
elseif (NOT _keys)
    if (EXISTS "${_dev_keys}/signing-public.pem")
        set(_keys "1:${_dev_keys}/signing-public.pem")
        message(STATUS "SUF2: trusting the published development test key ${_keys}")
    else()
        message(FATAL_ERROR "SUF2: published development keys are missing from ${_dev_keys}")
    endif()
endif()

list(LENGTH _keys _key_count)
if (NOT _key_count EQUAL 1)
    message(FATAL_ERROR "RP2 requires exactly one SUF2_TRUSTED_KEYS ID:PATH entry")
endif()
list(GET _keys 0 _signing_key)
string(REGEX REPLACE ":.*$" "" SUF2_SIGNING_KEY_ID "${_signing_key}")
string(REGEX REPLACE "^0+" "" SUF2_SIGNING_KEY_ID "${SUF2_SIGNING_KEY_ID}")

set(SUF2_GENERATED_DIR "${CMAKE_BINARY_DIR}/generated")
set(_keys_args)
if (SUF2_PRODUCTION)
    list(APPEND _keys_args --production --forbid-dir "${_dev_keys}"
        --forbid-dir "${_shared}" --forbid-dir "${SUF2_REPO_DIR}/host/shared")
endif()
execute_process(
    COMMAND ${Python3_EXECUTABLE} "${SUF2_REPO_DIR}/tools/firmware/suf2_keys_header.py"
            --output "${SUF2_GENERATED_DIR}/suf2_keys.h" ${_keys_args} ${_keys}
    RESULT_VARIABLE _rc ERROR_VARIABLE _err)
if (NOT _rc EQUAL 0)
    message(FATAL_ERROR "SUF2: could not build the trusted key table:\n${_err}")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${SUF2_REPO_DIR}/tools/firmware/suf2_keys_header.py")
foreach (_entry ${_keys})
    string(REGEX REPLACE "^[0-9]+:" "" _entry_path "${_entry}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_entry_path}")
endforeach()
list(LENGTH SUF2_DECRYPTION_KEYS _master_key_count)
if (_master_key_count GREATER 1)
    message(FATAL_ERROR "RP2 supports at most one SUF2_DECRYPTION_KEYS ID:PATH entry")
endif()
include("${SUF2_REPO_DIR}/tools/firmware/suf2_decryption_keys.cmake")
list(LENGTH SUF2_DECRYPTION_KEYS _master_key_count)

configure_file("${SUF2_RP2_DIR}/suf2-boot/src/suf2_board_config.h.in" "${SUF2_GENERATED_DIR}/suf2_board_config.h")

# ---- Libraries -------------------------------------------------------------

add_subdirectory("${SUF2_REPO_DIR}/firmware/suf2" "${CMAKE_BINARY_DIR}/suf2")
option(SUF2_CRYPTO_MBEDTLS "Use the RP2 example's Mbed TLS crypto port" ON)
if (SUF2_CRYPTO_MBEDTLS)
    add_subdirectory("${SUF2_RP2_DIR}/suf2-boot/src/port" "${CMAKE_BINARY_DIR}/suf2-port")
    target_link_libraries(suf2_core PUBLIC suf2_crypto_mbedtls)
endif()

add_library(suf2_app INTERFACE)
target_sources(suf2_app INTERFACE "${SUF2_RP2_DIR}/suf2-boot/src/app/suf2_app.c")
target_include_directories(suf2_app INTERFACE "${SUF2_RP2_DIR}/suf2-boot/src/app")
target_link_libraries(suf2_app INTERFACE hardware_watchdog hardware_sync)

# Point the linker's FLASH region at [ORIGIN, ORIGIN + LENGTH).
function(suf2_rp2_flash_region TARGET ORIGIN LENGTH)
    set(dir "${CMAKE_CURRENT_BINARY_DIR}/${TARGET}_ld")
    file(CONFIGURE OUTPUT "${dir}/pico_flash_region.ld"
        CONTENT "FLASH(rx) : ORIGIN = ${ORIGIN}, LENGTH = ${LENGTH}\n")
    pico_add_linker_script_override_path(${TARGET} "${dir}" FILES pico_flash_region.ld)
    target_compile_definitions(${TARGET} PRIVATE PICO_FLASH_SIZE_BYTES=${SUF2_FLASH_SIZE})
endfunction()

function(suf2_rp2_add_loader TARGET)
    set(src "${SUF2_RP2_DIR}/suf2-boot/src")
    add_executable(${TARGET}
        ${src}/loader_main.c ${src}/flash_store.c ${src}/boot_jump.c
        ${src}/msc_disk.c ${src}/usb_descriptors.c ${src}/port/suf2_disk_port.c
        ${src}/receiver.c ${src}/image_check.c ${src}/slot_store.c ${src}/port/suf2_key_port.c)
    if (SUF2_CRYPTO_MBEDTLS)
        target_sources(${TARGET} PRIVATE ${src}/key_validation.c)
        target_link_libraries(${TARGET} PRIVATE suf2_mbedtls)
    endif()
    # The SDK uses the archive directory for UF2 and the runtime directory for ELF/BIN.
    set_target_properties(${TARGET} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
        ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    target_include_directories(${TARGET} PRIVATE ${src} "${src}/app"
        "${SUF2_GENERATED_DIR}")
    target_link_libraries(${TARGET} PRIVATE
        pico_stdlib pico_unique_id hardware_flash hardware_watchdog tinyusb_device suf2)
    target_compile_options(${TARGET} PRIVATE -Wall -Wextra)
    # The status files only print integers.
    target_compile_definitions(${TARGET} PRIVATE
        PICO_STACK_SIZE=0x1000
        PICO_PRINTF_SUPPORT_FLOAT=0 PICO_PRINTF_SUPPORT_EXPONENTIAL=0 PICO_PRINTF_SUPPORT_LONG_LONG=0)
    pico_enable_stdio_uart(${TARGET} 0)
    pico_enable_stdio_usb(${TARGET} 0)
    pico_set_program_name(${TARGET} "SUF2 loader")
    pico_set_program_version(${TARGET} "${SUF2_LOADER_VERSION}")
    suf2_rp2_flash_region(${TARGET} 0x10000000 ${SUF2_LOADER_SIZE})
    pico_add_hex_output(${TARGET})
    pico_add_bin_output(${TARGET})
    pico_add_dis_output(${TARGET})
    pico_add_map_output(${TARGET})
    if (SUF2_LOADER_UF2)
        pico_add_uf2_output(${TARGET})
    endif()
endfunction()

function(suf2_rp2_add_app TARGET)
    target_link_libraries(${TARGET} PRIVATE suf2_app)
    suf2_rp2_flash_region(${TARGET} ${SUF2_APP_BASE} ${SUF2_SLOT_SIZE})
    pico_add_bin_output(${TARGET})
    pico_add_dis_output(${TARGET})
    pico_add_map_output(${TARGET})
    if (SUF2_SIGNING_KEY)
        if (SUF2_PRODUCTION)
            message(FATAL_ERROR "Do not pack with SUF2_SIGNING_KEY in a production build; sign releases offline")
        endif()
        set(out "${CMAKE_CURRENT_BINARY_DIR}/${TARGET}.suf2")
        add_custom_command(TARGET ${TARGET} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E rm -f "${out}"
            COMMAND ${Python3_EXECUTABLE} "${SUF2_REPO_DIR}/tools/firmware/suf2_region_pack.py"
                --region "${SUF2_APP_BASE}:${CMAKE_CURRENT_BINARY_DIR}/${TARGET}.bin"
                --output "${out}" --key "${SUF2_SIGNING_KEY}" --key-id "${SUF2_SIGNING_KEY_ID}"
                --product "${_name}" --family ${SUF2_FAMILY_ID_VALUE}
            COMMENT "Packing ${TARGET}.suf2"
            VERBATIM)
    endif()
endfunction()
