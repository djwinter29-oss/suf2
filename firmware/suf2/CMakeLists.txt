cmake_minimum_required(VERSION 3.13)

# SUF2 core library. Use it in two ways:
#   - add_subdirectory() from a firmware build (the RP2040/RP2350 loaders);
#   - configure this folder directly for a library-only native build.
# Portable source tests use Ceedling; system checks live in tests/firmware.

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(suf2_core C)
    set(CMAKE_C_STANDARD 11)
    set(CMAKE_C_STANDARD_REQUIRED ON)
endif()

option(SUF2_ENABLE_SANITIZERS "Instrument the SUF2 libraries with ASan and UBSan" OFF)
set(SUF2_SANITIZERS "address,undefined" CACHE STRING "Sanitizers enabled for native tests and fuzzing")
include("${CMAKE_CURRENT_LIST_DIR}/suf2_build_config.cmake")
add_library(suf2_build_options INTERFACE)
suf2_apply_build_config(suf2_build_options INTERFACE)

set(SUF2_CORE_SOURCES
    ${CMAKE_CURRENT_LIST_DIR}/src/suf2_status.c
    ${CMAKE_CURRENT_LIST_DIR}/src/suf2_manifest.c
    ${CMAKE_CURRENT_LIST_DIR}/src/suf2_region.c
    ${CMAKE_CURRENT_LIST_DIR}/src/suf2_session.c)
add_library(suf2_core STATIC ${SUF2_CORE_SOURCES})
add_library(suf2_disk STATIC ${CMAKE_CURRENT_LIST_DIR}/src/suf2_disk.c)
add_library(suf2 INTERFACE)

foreach (target suf2_core suf2_disk)
    target_link_libraries(${target} PUBLIC suf2_build_options)
    target_include_directories(${target} PUBLIC ${CMAKE_CURRENT_LIST_DIR}/include)
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_LIST_DIR}/src)
    target_compile_features(${target} PUBLIC c_std_11)
    set_target_properties(${target} PROPERTIES C_EXTENSIONS OFF)
    if (CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -ffunction-sections -fdata-sections)
    endif()
endforeach()
target_include_directories(suf2 INTERFACE ${CMAKE_CURRENT_LIST_DIR}/include)
target_compile_features(suf2 INTERFACE c_std_11)
target_link_libraries(suf2 INTERFACE suf2_core suf2_disk)

if (SUF2_ENABLE_SANITIZERS)
    if (NOT CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "SUF2_ENABLE_SANITIZERS requires GCC or Clang")
    endif()
    foreach (target suf2_core suf2_disk)
        target_compile_options(${target} PRIVATE -fsanitize=${SUF2_SANITIZERS} -fno-omit-frame-pointer)
        target_link_options(${target} INTERFACE -fsanitize=${SUF2_SANITIZERS})
    endforeach()
endif()

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    foreach (target suf2_core suf2_disk)
        target_compile_options(${target} PRIVATE -Wall -Wextra -Werror)
    endforeach()
endif()
