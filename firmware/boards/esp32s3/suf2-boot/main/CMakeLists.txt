get_filename_component(_repo "${CMAKE_CURRENT_LIST_DIR}/../../../../.." REALPATH)
set(_src "${CMAKE_CURRENT_LIST_DIR}/../src")
set(_core "${_repo}/firmware/suf2")
set(_usb "${_repo}/firmware/lib/tinyusb/src")
idf_component_register(
    SRCS "${_src}/main.c" "${_src}/update/receiver.c"
        "${_src}/usb/msc.c"
        "${_core}/src/suf2_status.c" "${_core}/src/suf2_manifest.c"
        "${_core}/src/suf2_region.c"
        "${_core}/src/suf2_session.c" "${_core}/src/suf2_disk.c"
        "${_src}/update/image_verify.c" "${_src}/storage/flash_store.c"
        "${_src}/port/suf2_disk_port.c" "${_src}/port/suf2_key_port.c"
        "${_repo}/firmware/boards/rp2/suf2-boot/src/port/suf2_crypto_port.c"
        "${_usb}/tusb.c" "${_usb}/common/tusb_fifo.c" "${_usb}/device/usbd.c"
        "${_usb}/device/usbd_control.c" "${_usb}/class/msc/msc_device.c"
        "${_usb}/portable/espressif/esp32sx/dcd_esp32sx.c"
    INCLUDE_DIRS "${_src}" "${_src}/update" "${_src}/usb"
        "${_core}/include" "${_usb}" "${CMAKE_BINARY_DIR}/generated"
    PRIV_INCLUDE_DIRS "${_core}/src"
    REQUIRES esp_system spi_flash mbedtls usb esp_hw_support)
target_compile_features(${COMPONENT_LIB} PRIVATE c_std_11)
set(SUF2_DEFAULT_SHA256_CTX_SIZE 256)
include("${_core}/suf2_build_config.cmake")
suf2_apply_build_config(${COMPONENT_LIB} PUBLIC)
if (SUF2_REPORT_STACK_USAGE)
    target_sources(${COMPONENT_LIB} PRIVATE "${_repo}/tests/firmware/resources/resource_sizes.c")
    target_compile_options(mbedcrypto PRIVATE -fstack-usage -fcallgraph-info=su)
endif()
