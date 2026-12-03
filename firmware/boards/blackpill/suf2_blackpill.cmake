# Build the WeAct STM32F411CEU6 Black Pill V2 demo with CMSIS and TinyUSB.
include_guard(GLOBAL)

set(SUF2_BLACKPILL_DIR ${CMAKE_CURRENT_LIST_DIR})
get_filename_component(SUF2_REPO_DIR "${CMAKE_CURRENT_LIST_DIR}/../../.." REALPATH)
set(SUF2_SHARED_LOADER_SRC "${SUF2_REPO_DIR}/firmware/boards/rp2/suf2-boot/src")
set(SUF2_LOADER_VERSION "0.1.0")

set(SUF2_FLASH_BASE 0x08000000)
set(SUF2_SECTOR_SIZE 0x20000)
set(SUF2_FLASH_SIZE ${SUF2_DEFAULT_FLASH_SIZE} CACHE STRING "Flash size in bytes")
set(SUF2_LOADER_SIZE 0x20000 CACHE STRING "Flash reserved for the loader, in bytes")
option(SUF2_PRODUCTION "Refuse test keys and the default product name" OFF)
option(SUF2_UPDATE_BUTTON "KEY button enters update mode at reset and from blink" ON)
set(SUF2_PRODUCT_NAME "" CACHE STRING "Product name, 1 to 12 printable ASCII characters")
set(SUF2_FAMILY_ID "" CACHE STRING "UF2 family ID the loader accepts")
set(SUF2_MAX_IMAGE_SIZE "" CACHE STRING "Largest accepted image in bytes")
set(SUF2_TRUSTED_KEYS "" CACHE STRING "One ID:PATH entry for a PEM public key or certificate")
set(_default_signing_key "")
if (NOT SUF2_PRODUCTION)
    set(_default_signing_key "${SUF2_REPO_DIR}/secret/signing-private.pem")
endif()
set(SUF2_SIGNING_KEY "${_default_signing_key}" CACHE FILEPATH "Private key used to pack example apps (development only)")
set(SUF2_USB_VID 0x1209 CACHE STRING "USB vendor ID")
set(SUF2_USB_PID 0x0001 CACHE STRING "USB product ID")
set(SUF2_USB_MANUFACTURER "SUF2 project" CACHE STRING "USB manufacturer string")
set(SUF2_USB_PRODUCT "SUF2 loader (${SUF2_BOARD_NAME})" CACHE STRING "USB product string")
set(SUF2_MAX_PACKAGE_BLOCKS 1100 CACHE STRING "Maximum package blocks retained by the receiver")
if (NOT SUF2_MAX_PACKAGE_BLOCKS MATCHES "^[0-9]+$" OR
    SUF2_MAX_PACKAGE_BLOCKS LESS 2 OR SUF2_MAX_PACKAGE_BLOCKS GREATER 4294967295)
    message(FATAL_ERROR "SUF2_MAX_PACKAGE_BLOCKS must be an integer from 2 through 4294967295")
endif()

find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)

math(EXPR _rem "${SUF2_LOADER_SIZE} % ${SUF2_SECTOR_SIZE}")
if (NOT _rem EQUAL 0 OR SUF2_LOADER_SIZE LESS SUF2_SECTOR_SIZE)
    message(FATAL_ERROR "SUF2_LOADER_SIZE must be a nonzero multiple of 128 KiB")
endif()
math(EXPR SUF2_META_OFFSET "${SUF2_LOADER_SIZE}" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR SUF2_APP_OFFSET "${SUF2_LOADER_SIZE} + ${SUF2_SECTOR_SIZE}" OUTPUT_FORMAT HEXADECIMAL)
if (NOT SUF2_APP_OFFSET LESS SUF2_FLASH_SIZE)
    message(FATAL_ERROR "SUF2_LOADER_SIZE leaves no application slot")
endif()
math(EXPR SUF2_SLOT_SIZE "(${SUF2_FLASH_SIZE} - ${SUF2_APP_OFFSET}) / ${SUF2_SECTOR_SIZE} * ${SUF2_SECTOR_SIZE}"
    OUTPUT_FORMAT HEXADECIMAL)
if (NOT SUF2_MAX_IMAGE_SIZE OR SUF2_MAX_IMAGE_SIZE GREATER SUF2_SLOT_SIZE)
    set(SUF2_MAX_IMAGE_SIZE_VALUE ${SUF2_SLOT_SIZE})
else()
    set(SUF2_MAX_IMAGE_SIZE_VALUE ${SUF2_MAX_IMAGE_SIZE})
endif()
math(EXPR SUF2_MAX_IMAGE_SIZE_VALUE "${SUF2_MAX_IMAGE_SIZE_VALUE} / 32 * 32" OUTPUT_FORMAT HEXADECIMAL)
math(EXPR SUF2_APP_BASE "${SUF2_FLASH_BASE} + ${SUF2_APP_OFFSET}" OUTPUT_FORMAT HEXADECIMAL)
if (SUF2_SLOT_SIZE GREATER 0x40000)
    message(FATAL_ERROR "The Black Pill flash layout supports at most two 128 KiB app sectors")
endif()
message(STATUS "SUF2 blackpill: loader ${SUF2_LOADER_SIZE}, app ${SUF2_APP_BASE} (${SUF2_SLOT_SIZE} bytes)")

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

set(_shared "${SUF2_REPO_DIR}/tools/keys")
set(_dev_keys "${SUF2_REPO_DIR}/secret")
set(_keys ${SUF2_TRUSTED_KEYS})
if (SUF2_PRODUCTION)
    if (NOT _keys)
        message(FATAL_ERROR "SUF2_PRODUCTION needs SUF2_TRUSTED_KEYS")
    endif()
    if (_name STREQUAL SUF2_DEFAULT_PRODUCT_NAME)
        message(FATAL_ERROR "SUF2_PRODUCTION needs a product name other than the development default")
    endif()
elseif (NOT _keys)
    if (EXISTS "${_dev_keys}/signing-public.pem")
        set(_keys "1:${_dev_keys}/signing-public.pem")
    else()
        message(FATAL_ERROR "Published development keys are missing from ${_dev_keys}")
    endif()
endif()
list(LENGTH _keys _key_count)
if (NOT _key_count EQUAL 1)
    message(FATAL_ERROR "The Black Pill demo requires exactly one SUF2_TRUSTED_KEYS entry")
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
    COMMAND ${Python3_EXECUTABLE} "${SUF2_REPO_DIR}/firmware/boards/cmake/suf2_keys_header.py"
            --output "${SUF2_GENERATED_DIR}/suf2_keys.h" ${_keys_args} ${_keys}
    RESULT_VARIABLE _rc ERROR_VARIABLE _err)
if (NOT _rc EQUAL 0)
    message(FATAL_ERROR "Could not build the trusted key table:\n${_err}")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${SUF2_REPO_DIR}/firmware/boards/cmake/suf2_keys_header.py")
foreach (_entry ${_keys})
    string(REGEX REPLACE "^[0-9]+:" "" _entry_path "${_entry}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_entry_path}")
endforeach()
list(LENGTH SUF2_DECRYPTION_KEYS _master_key_count)
if (_master_key_count GREATER 1)
    message(FATAL_ERROR "The Black Pill demo supports at most one SUF2_DECRYPTION_KEYS entry")
endif()
include("${SUF2_REPO_DIR}/firmware/boards/cmake/suf2_decryption_keys.cmake")
list(LENGTH SUF2_DECRYPTION_KEYS _master_key_count)
configure_file("${SUF2_BLACKPILL_DIR}/suf2_board_config.h.in"
    "${SUF2_GENERATED_DIR}/suf2_board_config.h")

set(SUF2_CMSIS_CORE_DIR "${SUF2_REPO_DIR}/firmware/lib/CMSIS_5/CMSIS/Core/Include")
set(SUF2_CMSIS_DEVICE_DIR "${SUF2_REPO_DIR}/firmware/lib/cmsis_device_f4")
if (NOT EXISTS "${SUF2_CMSIS_CORE_DIR}/core_cm4.h" OR
    NOT EXISTS "${SUF2_CMSIS_DEVICE_DIR}/Include/stm32f4xx.h")
    message(FATAL_ERROR "CMSIS not found. Initialize CMSIS_5 and cmsis_device_f4 submodules.")
endif()
if (NOT EXISTS "${SUF2_REPO_DIR}/firmware/lib/tinyusb/src/tusb.h")
    message(FATAL_ERROR "TinyUSB not found. Initialize firmware/lib/tinyusb.")
endif()
if (NOT EXISTS "${SUF2_REPO_DIR}/firmware/lib/mbedtls/CMakeLists.txt")
    message(FATAL_ERROR "Mbed TLS not found. Initialize firmware/lib/mbedtls.")
endif()

add_library(stm32f4_device INTERFACE)
target_include_directories(stm32f4_device INTERFACE
    "${SUF2_CMSIS_CORE_DIR}" "${SUF2_CMSIS_DEVICE_DIR}/Include")
target_compile_definitions(stm32f4_device INTERFACE ${SUF2_DEVICE_DEFINE} HSE_VALUE=25000000U)
add_library(stm32f4_startup OBJECT
    "${SUF2_CMSIS_DEVICE_DIR}/Source/Templates/gcc/${SUF2_DEVICE_STARTUP}"
    "${SUF2_CMSIS_DEVICE_DIR}/Source/Templates/system_stm32f4xx.c")
target_link_libraries(stm32f4_startup PRIVATE stm32f4_device)
add_library(stm32f4_app_startup OBJECT
    "${SUF2_CMSIS_DEVICE_DIR}/Source/Templates/gcc/${SUF2_DEVICE_STARTUP}"
    "${SUF2_CMSIS_DEVICE_DIR}/Source/Templates/system_stm32f4xx.c")
target_link_libraries(stm32f4_app_startup PRIVATE stm32f4_device)
target_compile_definitions(stm32f4_app_startup PRIVATE
    USER_VECT_TAB_ADDRESS VECT_TAB_OFFSET=${SUF2_APP_OFFSET})

add_library(blackpill_board STATIC "${SUF2_BLACKPILL_DIR}/common/board.c")
target_include_directories(blackpill_board PUBLIC
    "${SUF2_BLACKPILL_DIR}/common" "${SUF2_GENERATED_DIR}")
target_link_libraries(blackpill_board PUBLIC stm32f4_device)
target_compile_options(blackpill_board PRIVATE -Wall -Wextra -ffunction-sections -fdata-sections)

add_subdirectory("${SUF2_REPO_DIR}/firmware/suf2" "${CMAKE_BINARY_DIR}/suf2")
add_subdirectory("${SUF2_SHARED_LOADER_SRC}/port" "${CMAKE_BINARY_DIR}/suf2-port")
target_link_libraries(suf2_core PUBLIC suf2_crypto_mbedtls)

function(suf2_blackpill_link TARGET ORIGIN LENGTH STARTUP_TARGET)
    set(FLASH_ORIGIN ${ORIGIN})
    set(FLASH_LENGTH ${LENGTH})
    set(ld "${CMAKE_CURRENT_BINARY_DIR}/${TARGET}.ld")
    configure_file("${SUF2_BLACKPILL_DIR}/stm32f4.ld.in" "${ld}" @ONLY)
    target_sources(${TARGET} PRIVATE $<TARGET_OBJECTS:${STARTUP_TARGET}>)
    target_link_libraries(${TARGET} PRIVATE blackpill_board)
    target_link_options(${TARGET} PRIVATE "-T${ld}" "-Wl,-Map=$<TARGET_FILE_DIR:${TARGET}>/${TARGET}.map")
    set_property(TARGET ${TARGET} APPEND PROPERTY LINK_DEPENDS "${ld}")
    set_target_properties(${TARGET} PROPERTIES SUFFIX ".elf")
    add_custom_command(TARGET ${TARGET} POST_BUILD
        COMMAND ${CMAKE_OBJCOPY} -O binary "$<TARGET_FILE:${TARGET}>"
                "$<TARGET_FILE_DIR:${TARGET}>/$<TARGET_FILE_BASE_NAME:${TARGET}>.bin"
        VERBATIM)
endfunction()

function(suf2_blackpill_add_loader TARGET)
    set(src "${SUF2_BLACKPILL_DIR}/suf2-boot/src")
    set(shared "${SUF2_SHARED_LOADER_SRC}")
    set(tusb "${SUF2_REPO_DIR}/firmware/lib/tinyusb/src")
    add_executable(${TARGET}
        ${src}/main.c ${src}/boot/app_handoff.c
        ${src}/storage/flash_store.c ${src}/usb/descriptors.c
        ${shared}/update/receiver.c ${shared}/update/image_verify.c ${shared}/usb/msc.c
        ${shared}/port/suf2_disk_port.c ${shared}/port/suf2_key_port.c
        ${tusb}/tusb.c ${tusb}/common/tusb_fifo.c ${tusb}/device/usbd.c ${tusb}/device/usbd_control.c
        ${tusb}/class/msc/msc_device.c
        ${tusb}/portable/synopsys/dwc2/dcd_dwc2.c ${tusb}/portable/synopsys/dwc2/dwc2_common.c)
    set_target_properties(${TARGET} PROPERTIES
        OUTPUT_NAME "${SUF2_BOARD_NAME}" RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
    target_include_directories(${TARGET} PRIVATE ${src} "${src}/usb" ${shared} "${shared}/update"
        "${SUF2_GENERATED_DIR}" "${tusb}")
    target_compile_definitions(${TARGET} PRIVATE CFG_TUSB_MCU=OPT_MCU_STM32F4)
    target_link_libraries(${TARGET} PRIVATE suf2)
    target_compile_options(${TARGET} PRIVATE -Wall -Wextra)
    set_source_files_properties(${tusb}/portable/synopsys/dwc2/dcd_dwc2.c ${tusb}/device/usbd.c
        PROPERTIES COMPILE_OPTIONS "-Wno-unused-parameter")
    suf2_blackpill_link(${TARGET} ${SUF2_FLASH_BASE} ${SUF2_LOADER_SIZE} stm32f4_startup)
    add_custom_command(TARGET ${TARGET} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE_DIR:${TARGET}>/${SUF2_BOARD_NAME}.bin"
                "$<TARGET_FILE:${TARGET}>" "${CMAKE_BINARY_DIR}/"
        VERBATIM)
endfunction()

function(suf2_blackpill_add_app TARGET)
    target_include_directories(${TARGET} PRIVATE "${SUF2_GENERATED_DIR}")
    suf2_blackpill_link(${TARGET} ${SUF2_APP_BASE} ${SUF2_SLOT_SIZE} stm32f4_app_startup)
    set(out "${CMAKE_BINARY_DIR}/${TARGET}.suf2")
    if (SUF2_SIGNING_KEY)
        if (SUF2_PRODUCTION)
            message(FATAL_ERROR "Do not pack with SUF2_SIGNING_KEY in production builds; sign offline")
        endif()
        file(GLOB_RECURSE packer_sources CONFIGURE_DEPENDS "${SUF2_REPO_DIR}/host/python/src/suf2/*.py")
        set_property(TARGET ${TARGET} APPEND PROPERTY LINK_DEPENDS "${SUF2_SIGNING_KEY}" ${packer_sources})
        add_custom_command(TARGET ${TARGET} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E rm -f "${out}"
            COMMAND ${CMAKE_COMMAND} -E env "PYTHONPATH=${SUF2_REPO_DIR}/host/python/src"
                ${Python3_EXECUTABLE} -m suf2 pack
                --input "${CMAKE_CURRENT_BINARY_DIR}/${TARGET}.bin" --base "${SUF2_APP_BASE}"
                --output "${out}" --key "${SUF2_SIGNING_KEY}" --key-id "${SUF2_SIGNING_KEY_ID}"
                --product "${_name}" --family ${SUF2_FAMILY_ID_VALUE} --creator suf2-firmware
            COMMENT "Packing ${TARGET}.suf2"
            BYPRODUCTS "${out}"
            VERBATIM)
    else()
        file(REMOVE "${out}")
    endif()
endfunction()
