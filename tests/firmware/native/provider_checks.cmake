# Reuse the same provider contract checks without linking another crypto backend.
set(_suf2_provider_checks_dir "${CMAKE_CURRENT_LIST_DIR}")

function(suf2_add_provider_checks target provider)
    if (NOT TARGET "${provider}")
        message(FATAL_ERROR "Provider target does not exist: ${provider}")
    endif()
    get_filename_component(repo "${_suf2_provider_checks_dir}/../../.." ABSOLUTE)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_executable(${target} "${_suf2_provider_checks_dir}/test_crypto_vectors.c"
        "${repo}/firmware/suf2/src/suf2_region.c")
    target_include_directories(${target} PRIVATE "${repo}/firmware/suf2/include")
    target_link_libraries(${target} PRIVATE ${provider} suf2_build_options)
    target_compile_features(${target} PRIVATE c_std_11)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror)
    if (SUF2_REPORT_STACK_USAGE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_sources(${target} PRIVATE "${_suf2_provider_checks_dir}/../resources/crypto_allocations.c")
        target_compile_definitions(${target} PRIVATE SUF2_MEASURE_ALLOCATIONS)
        target_link_options(${target} PRIVATE -Wl,--wrap=calloc,--wrap=free)
    endif()
    if (SUF2_ENABLE_SANITIZERS)
        target_compile_options(${target} PRIVATE -fsanitize=${SUF2_SANITIZERS} -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=${SUF2_SANITIZERS})
    endif()
    add_test(NAME ${target}_qualification
        COMMAND ${Python3_EXECUTABLE} "${_suf2_provider_checks_dir}/test_crypto_vectors.py"
            $<TARGET_FILE:${target}>)
endfunction()
