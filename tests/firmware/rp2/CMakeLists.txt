cmake_minimum_required(VERSION 3.13)

# Host simulation of the RP2 loader's flash and USB drive code.
#   cmake -S tests/firmware/rp2 -B build/tests-rp2-system
#   cmake --build build/tests-rp2-system && ctest --test-dir build/tests-rp2-system --output-on-failure

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(suf2_rp2_sim C)
    set(CMAKE_C_STANDARD 11)
    enable_testing()
endif()

get_filename_component(SUF2_REPO_DIR "${CMAKE_CURRENT_LIST_DIR}/../../.." REALPATH)
set(loader "${SUF2_REPO_DIR}/firmware/boards/rp2/suf2-boot/src")
if (NOT TARGET suf2_core)
    add_subdirectory("${SUF2_REPO_DIR}/firmware/suf2" suf2)
    add_subdirectory("${loader}/port" suf2-port)
    target_link_libraries(suf2_core PUBLIC suf2_crypto_mbedtls)
endif()

# The default RP2040 layout: 2 MB flash, 64 KB loader.
set(SUF2_BOARD_NAME sim)
set(SUF2_LOADER_VERSION sim)
set(SUF2_FLASH_SIZE 0x200000)
set(SUF2_LOADER_SIZE 0x10000)
set(SUF2_META_OFFSET 0x10000)
set(SUF2_APP_OFFSET 0x11000)
set(SUF2_SLOT_SIZE 0x1EF000)
set(SUF2_MAX_IMAGE_SIZE 0x100000)
set(SUF2_MAX_PACKAGE_BLOCKS 4200)
set(SUF2_APP_VECTOR_OFFSET 0x100)
set(SUF2_PRODUCT_NAME_C "\"SUF2SIM\"")
set(SUF2_FAMILY_ID_VALUE 0xe48bff56)
set(SUF2_USB_VID 0x1209)
set(SUF2_USB_PID 0x0001)
set(SUF2_PRODUCTION OFF)
set(SUF2_SIGNING_KEY_ID 1)
set(_master_key_count 0)
configure_file("${SUF2_REPO_DIR}/firmware/boards/rp2/suf2_board_config.h.in" generated/suf2_board_config.h)

add_executable(sim_loader sim_loader.c ${loader}/flash_store.c ${loader}/msc_disk.c
    ${loader}/receiver.c ${loader}/image_check.c ${loader}/slot_store.c
    ${SUF2_REPO_DIR}/tests/firmware/native/key_lookup.c
    ${loader}/port/suf2_disk_port.c)
target_include_directories(sim_loader PRIVATE stubs ${loader} ${CMAKE_CURRENT_BINARY_DIR}/generated
    ${SUF2_REPO_DIR}/tests/firmware/native)
target_link_libraries(sim_loader PRIVATE suf2)
target_compile_options(sim_loader PRIVATE -Wall -Wextra -Werror)
set(SUF2_SIM_SANITIZERS "address,undefined" CACHE STRING "Native loader simulation sanitizers")
if (SUF2_SIM_SANITIZERS)
    target_compile_options(sim_loader PRIVATE "-fsanitize=${SUF2_SIM_SANITIZERS}")
    target_link_options(sim_loader PRIVATE "-fsanitize=${SUF2_SIM_SANITIZERS}")
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME rp2_loader_sim
    COMMAND ${Python3_EXECUTABLE} -m unittest -v test_loader_sim
    WORKING_DIRECTORY ${CMAKE_CURRENT_LIST_DIR})
set_tests_properties(rp2_loader_sim PROPERTIES
    ENVIRONMENT "SUF2_SIM_LOADER=$<TARGET_FILE:sim_loader>;PYTHONPATH=${SUF2_REPO_DIR}/tools/firmware")
