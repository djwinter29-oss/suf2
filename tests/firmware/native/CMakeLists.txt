add_executable(suf2_verify_package verify_package.c key_port.c)
target_link_libraries(suf2_verify_package PRIVATE suf2_core)
target_compile_options(suf2_verify_package PRIVATE -Wall -Wextra -Werror)
if (SUF2_ENABLE_SANITIZERS)
    target_compile_options(suf2_verify_package PRIVATE -fsanitize=${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    target_link_options(suf2_verify_package PRIVATE -fsanitize=${SUF2_SANITIZERS})
endif()

find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(NAME suf2_build_artifacts
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py)
add_test(NAME suf2_fuzz_runner
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../fuzz/test_campaign_runner.py)
add_test(NAME suf2_resource_reports
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../resources/test_resource_reports.py)
add_test(NAME suf2_package_verification
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_package_verification.py
        $<TARGET_FILE:suf2_verify_package>)
set_tests_properties(suf2_package_verification PROPERTIES
    ENVIRONMENT "SUF2_TEST_MAX_REGIONS=${SUF2_MAX_REGIONS}")

add_executable(suf2_fuzz_smoke ../fuzz/fuzz_suf2.c)
target_compile_definitions(suf2_fuzz_smoke PRIVATE SUF2_FUZZ_FIXED_KEYS SUF2_FUZZ_SMOKE)
target_link_libraries(suf2_fuzz_smoke PRIVATE suf2_core)
target_compile_options(suf2_fuzz_smoke PRIVATE -Wall -Wextra -Werror)
if (SUF2_ENABLE_SANITIZERS)
    target_compile_options(suf2_fuzz_smoke PRIVATE -fsanitize=${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    target_link_options(suf2_fuzz_smoke PRIVATE -fsanitize=${SUF2_SANITIZERS})
endif()
add_test(NAME suf2_crypto_seed_reachability
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../fuzz/check_seeds.py
        $<TARGET_FILE:suf2_fuzz_smoke>)

add_executable(suf2_crypto_vectors test_crypto_vectors.c)
target_link_libraries(suf2_crypto_vectors PRIVATE suf2_core)
target_compile_options(suf2_crypto_vectors PRIVATE -Wall -Wextra -Werror)
if (SUF2_REPORT_STACK_USAGE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(suf2_crypto_vectors PRIVATE ../resources/crypto_allocations.c)
    target_compile_definitions(suf2_crypto_vectors PRIVATE SUF2_MEASURE_ALLOCATIONS)
    target_link_options(suf2_crypto_vectors PRIVATE -Wl,--wrap=calloc,--wrap=free)
endif()
if (SUF2_ENABLE_SANITIZERS)
    target_compile_options(suf2_crypto_vectors PRIVATE -fsanitize=${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    target_link_options(suf2_crypto_vectors PRIVATE -fsanitize=${SUF2_SANITIZERS})
endif()
add_test(NAME suf2_independent_crypto_vectors
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_crypto_vectors.py
        $<TARGET_FILE:suf2_crypto_vectors>)

if (SUF2_BUILD_FUZZER)
    get_target_property(_core_sources suf2_core SOURCES)
    add_library(suf2_fuzz_core STATIC ${_core_sources})
    target_include_directories(suf2_fuzz_core PUBLIC "${SUF2_REPO_DIR}/firmware/suf2/include")
    target_include_directories(suf2_fuzz_core PRIVATE "${SUF2_REPO_DIR}/firmware/suf2/src")
    target_compile_features(suf2_fuzz_core PUBLIC c_std_11)
    target_link_libraries(suf2_fuzz_core PUBLIC suf2_build_options)
    target_compile_options(suf2_fuzz_core PRIVATE -Wall -Wextra -Werror
        -fsanitize=fuzzer-no-link,${SUF2_SANITIZERS} -fno-omit-frame-pointer)
    target_link_libraries(suf2_fuzz_core PUBLIC suf2_crypto_mbedtls)

    foreach (target suf2_fuzz suf2_fuzz_structural)
        add_executable(${target} ../fuzz/fuzz_suf2.c)
        target_link_libraries(${target} PRIVATE suf2_fuzz_core)
        target_compile_options(${target} PRIVATE -Wall -Wextra -Werror
            -fsanitize=fuzzer,${SUF2_SANITIZERS} -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=fuzzer,${SUF2_SANITIZERS})
    endforeach()
    target_compile_definitions(suf2_fuzz PRIVATE SUF2_FUZZ_FIXED_KEYS)
endif()
