add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../boards/rp2/suf2-boot/port"
    "${CMAKE_CURRENT_BINARY_DIR}/suf2-port")
target_link_libraries(suf2_core PUBLIC suf2_crypto_mbedtls)
set(_demo "${CMAKE_CURRENT_SOURCE_DIR}/../../boards/rp2/suf2-boot")

add_executable(suf2_harness suf2_harness.c
    "${_demo}/receiver.c" "${_demo}/image_check.c" "${_demo}/slot_store.c" "${_demo}/key_lookup.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../boards/rp2/suf2-boot/port/suf2_key_mbedtls.c")
target_include_directories(suf2_harness PRIVATE "${_demo}")
target_link_libraries(suf2_harness PRIVATE suf2 suf2_mbedtls)
target_compile_options(suf2_harness PRIVATE -Wall -Wextra -Werror)
if (SUF2_ENABLE_SANITIZERS)
    target_compile_options(suf2_harness PRIVATE -fsanitize=${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    target_link_options(suf2_harness PRIVATE -fsanitize=${SUF2_SANITIZERS})
endif()

find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(NAME suf2_core
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_suf2_core.py $<TARGET_FILE:suf2_harness>)
set_tests_properties(suf2_core PROPERTIES
    ENVIRONMENT "PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}/../../../host/python/src")

if (SUF2_BUILD_FUZZER)
    add_library(suf2_fuzz_core STATIC ${SUF2_CORE_SOURCES})
    target_include_directories(suf2_fuzz_core PUBLIC ${CMAKE_CURRENT_LIST_DIR}/../include)
    target_include_directories(suf2_fuzz_core PRIVATE ${CMAKE_CURRENT_LIST_DIR}/../src)
    target_compile_features(suf2_fuzz_core PUBLIC c_std_11)
    target_compile_options(suf2_fuzz_core PRIVATE -Wall -Wextra -Werror
        -fsanitize=fuzzer-no-link,${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    target_link_libraries(suf2_fuzz_core PUBLIC suf2_crypto_mbedtls)

    add_executable(suf2_fuzz fuzz/fuzz_suf2.c)
    target_link_libraries(suf2_fuzz PRIVATE suf2_fuzz_core)
    target_compile_options(suf2_fuzz PRIVATE -Wall -Wextra -Werror
        -fsanitize=fuzzer,${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    target_link_options(suf2_fuzz PRIVATE -fsanitize=fuzzer,${SUF2_SANITIZERS})
endif()
