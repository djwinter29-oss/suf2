get_filename_component(_repo "${CMAKE_CURRENT_LIST_DIR}/../../../../../.." REALPATH)
get_filename_component(_generated "${SDKCONFIG}" DIRECTORY)
set(_loader "${CMAKE_CURRENT_LIST_DIR}/../../src")
set(_port "${_loader}/port")
idf_component_register(
    SRCS "boot_select.c" "${_port}/suf2_crypto_port.c" "${_port}/suf2_key_port.c"
        "${_repo}/firmware/suf2/src/suf2_status.c" "${_repo}/firmware/suf2/src/suf2_manifest.c"
        "${_repo}/firmware/suf2/src/suf2_region.c"
        "${_loader}/update/image_verify.c" "${_loader}/storage/flash_store.c"
    INCLUDE_DIRS "${_repo}/firmware/suf2/include" "${_loader}" "${_loader}/update"
        "${_generated}/generated"
    PRIV_INCLUDE_DIRS "${_repo}/firmware/suf2/src"
    REQUIRES bootloader bootloader_support micro-ecc spi_flash)
target_compile_features(${COMPONENT_LIB} PRIVATE c_std_11)
include("${_repo}/firmware/suf2/suf2_build_config.cmake")
suf2_apply_build_config(${COMPONENT_LIB} PUBLIC)
if (SUF2_REPORT_STACK_USAGE)
    target_sources(${COMPONENT_LIB} PRIVATE "${_repo}/tests/firmware/resources/resource_sizes.c")
    target_compile_options(__idf_micro-ecc PRIVATE -fstack-usage -fcallgraph-info=su)
endif()
idf_build_get_property(_scripts BOOTLOADER_LINKER_SCRIPT)
target_linker_script(${COMPONENT_LIB} INTERFACE "${_scripts}")
