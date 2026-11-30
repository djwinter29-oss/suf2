# Shared by the portable targets and integrations that compile core sources directly.
include_guard(GLOBAL)
if (NOT DEFINED SUF2_DEFAULT_SHA256_CTX_SIZE)
    set(SUF2_DEFAULT_SHA256_CTX_SIZE 128)
endif()
set(SUF2_SHA256_CTX_SIZE "${SUF2_DEFAULT_SHA256_CTX_SIZE}" CACHE STRING "SHA-256 provider storage bytes")
set(SUF2_GCM_CTX_SIZE 512 CACHE STRING "GCM provider storage bytes")
set(SUF2_MAX_REGIONS 4 CACHE STRING "Maximum accepted manifest regions")
set(SUF2_DISK_TEXT_SIZE 4096 CACHE STRING "Virtual disk text scratch bytes")
option(SUF2_REPORT_STACK_USAGE "Emit compiler stack-usage reports" OFF)

foreach (setting SUF2_SHA256_CTX_SIZE SUF2_GCM_CTX_SIZE SUF2_MAX_REGIONS SUF2_DISK_TEXT_SIZE)
    if (NOT "${${setting}}" MATCHES "^[1-9][0-9]*$")
        message(FATAL_ERROR "${setting} must be a positive decimal integer")
    endif()
endforeach()
if (SUF2_MAX_REGIONS GREATER 107374179 OR SUF2_DISK_TEXT_SIZE GREATER 4096)
    message(FATAL_ERROR "SUF2 limits exceed representable manifest length or FAT cluster capacity")
endif()

function(suf2_apply_build_config target scope)
    target_compile_definitions(${target} ${scope}
        SUF2_SHA256_CTX_SIZE=${SUF2_SHA256_CTX_SIZE}
        SUF2_GCM_CTX_SIZE=${SUF2_GCM_CTX_SIZE}
        SUF2_MAX_REGIONS=${SUF2_MAX_REGIONS}
        SUF2_DISK_TEXT_SIZE=${SUF2_DISK_TEXT_SIZE})
    if (SUF2_REPORT_STACK_USAGE)
        if (NOT CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
            message(FATAL_ERROR "Stack reports require GCC or Clang")
        endif()
        target_compile_options(${target} ${scope} -fstack-usage)
        target_compile_definitions(${target} ${scope} SUF2_REPORT_RESOURCE_SIZES)
        if (CMAKE_C_COMPILER_ID STREQUAL "GNU")
            target_compile_options(${target} ${scope} -fcallgraph-info=su)
        endif()
    endif()
endfunction()
