cmake_minimum_required(VERSION 3.13)

# SUF2 core library. Use it in two ways:
#   - add_subdirectory() from a firmware build (the RP2040/RP2350 loaders);
#   - configure this folder directly for a native build with tests:
#       cmake -S firmware/suf2 -B build/suf2-native && cmake --build build/suf2-native
#       ctest --test-dir build/suf2-native --output-on-failure

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(suf2_core C)
    set(SUF2_STANDALONE ON)
    set(CMAKE_C_STANDARD 11)
    set(CMAKE_C_STANDARD_REQUIRED ON)
endif()

option(SUF2_ENABLE_SANITIZERS "Instrument the native SUF2 core tests with ASan and UBSan" OFF)
option(SUF2_BUILD_FUZZER "Build the libFuzzer target (Clang only)" OFF)
set(SUF2_SANITIZERS "address,undefined" CACHE STRING "Sanitizers enabled for native tests and fuzzing")

set(SUF2_CORE_SOURCES
    ${CMAKE_CURRENT_LIST_DIR}/src/suf2_format.c
    ${CMAKE_CURRENT_LIST_DIR}/src/suf2_verify.c
    ${CMAKE_CURRENT_LIST_DIR}/src/suf2_session.c)
add_library(suf2_core STATIC ${SUF2_CORE_SOURCES})
add_library(suf2_store STATIC ${CMAKE_CURRENT_LIST_DIR}/src/suf2_store.c)
add_library(suf2_disk STATIC ${CMAKE_CURRENT_LIST_DIR}/src/suf2_disk.c)
add_library(suf2 INTERFACE)

foreach (target suf2_core suf2_store suf2_disk)
    target_include_directories(${target} PUBLIC ${CMAKE_CURRENT_LIST_DIR}/include)
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_LIST_DIR}/src)
    target_compile_features(${target} PUBLIC c_std_11)
    set_target_properties(${target} PROPERTIES C_EXTENSIONS OFF)
    if (CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -ffunction-sections -fdata-sections)
    endif()
endforeach()
target_link_libraries(suf2_store PUBLIC suf2_core)
target_link_libraries(suf2_disk PUBLIC suf2_core)
target_include_directories(suf2 INTERFACE ${CMAKE_CURRENT_LIST_DIR}/include)
target_compile_features(suf2 INTERFACE c_std_11)
target_link_libraries(suf2 INTERFACE suf2_core suf2_store suf2_disk)

if (SUF2_ENABLE_SANITIZERS)
    if (NOT CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "SUF2_ENABLE_SANITIZERS requires GCC or Clang")
    endif()
    foreach (target suf2_core suf2_store suf2_disk)
        target_compile_options(${target} PRIVATE -fsanitize=${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    endforeach()
endif()

if (SUF2_BUILD_FUZZER)
    if (NOT SUF2_STANDALONE)
        message(FATAL_ERROR "SUF2_BUILD_FUZZER is available only in the standalone native build")
    endif()
    if (NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SUF2_BUILD_FUZZER requires Clang")
    endif()
endif()

if (SUF2_STANDALONE)
    foreach (target suf2_core suf2_store suf2_disk)
        target_compile_options(${target} PRIVATE -Wall -Wextra -Werror)
    endforeach()
    enable_testing()
    add_subdirectory(tests)
endif()
