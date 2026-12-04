# Pinned third-party sources, downloaded on demand into firmware/lib/<name>.
#
# Each demo project requests only the dependencies it needs:
#   include(suf2_dependencies.cmake)
#   suf2_fetch_dependency(mbedtls tinyusb)
#
# Shell runners use script mode before ESP-IDF's environment exists:
#   cmake -DSUF2_FETCH="esp-idf;tinyusb" -P suf2_dependencies.cmake
#
# Revisions are exact commits (release tag in the comment). Change them only
# deliberately. Existing checkouts at the pinned commit are reused; set
# SUF2_FETCH_OFFLINE=ON to forbid network access.
include_guard(GLOBAL)

set(SUF2_DEPENDENCIES_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../lib" CACHE INTERNAL "")
get_filename_component(SUF2_DEPENDENCIES_ROOT "${SUF2_DEPENDENCIES_ROOT}" ABSOLUTE)

# name -> URL, commit, sentinel files proving a complete checkout, and the
# submodules to initialize ("" for none, "*" for all recursively).
set(_SUF2_DEP_pico-sdk_URL https://github.com/raspberrypi/pico-sdk.git)
set(_SUF2_DEP_pico-sdk_REV 079c6f39023649b154152db30f1d781e884879bc) # 2.3.1
set(_SUF2_DEP_pico-sdk_CHECK pico_sdk_init.cmake lib/tinyusb/src/tusb.h)
set(_SUF2_DEP_pico-sdk_SUBMODULES lib/tinyusb)

set(_SUF2_DEP_mbedtls_URL https://github.com/Mbed-TLS/mbedtls.git)
set(_SUF2_DEP_mbedtls_REV 82e69999f91126589a28b70dd75b69fbcabe2711) # mbedtls-3.6.8
set(_SUF2_DEP_mbedtls_CHECK CMakeLists.txt library/ecdsa.c)
set(_SUF2_DEP_mbedtls_SUBMODULES "")

set(_SUF2_DEP_tinyusb_URL https://github.com/hathach/tinyusb.git)
set(_SUF2_DEP_tinyusb_REV 331c263400dd5ccf77264cab1fa6bbd9f374b44e) # 0.19.0
set(_SUF2_DEP_tinyusb_CHECK src/tusb.h)
set(_SUF2_DEP_tinyusb_SUBMODULES "")

set(_SUF2_DEP_CMSIS_5_URL https://github.com/ARM-software/CMSIS_5.git)
set(_SUF2_DEP_CMSIS_5_REV 2b7495b8535bdcb306dac29b9ded4cfb679d7e5c) # 5.9.0
set(_SUF2_DEP_CMSIS_5_CHECK CMSIS/Core/Include/core_cm4.h)
set(_SUF2_DEP_CMSIS_5_SUBMODULES "")

set(_SUF2_DEP_cmsis_device_f4_URL https://github.com/STMicroelectronics/cmsis_device_f4.git)
set(_SUF2_DEP_cmsis_device_f4_REV 8c79dcf2f1d866d139a5d66240083ae6194b6dd1) # v2.6.12
set(_SUF2_DEP_cmsis_device_f4_CHECK Include/stm32f4xx.h)
set(_SUF2_DEP_cmsis_device_f4_SUBMODULES "")

set(_SUF2_DEP_cmsis_device_h7_URL https://github.com/STMicroelectronics/cmsis_device_h7.git)
set(_SUF2_DEP_cmsis_device_h7_REV 45b818cab6ee2806e3a27c80e330957223424392)
set(_SUF2_DEP_cmsis_device_h7_CHECK Include/stm32h7xx.h)
set(_SUF2_DEP_cmsis_device_h7_SUBMODULES "")

set(_SUF2_DEP_esp-idf_URL https://github.com/espressif/esp-idf.git)
set(_SUF2_DEP_esp-idf_REV 880a203ae603d08a94d06aa01e0d6761958e5e9e) # v5.5.6
set(_SUF2_DEP_esp-idf_CHECK export.sh tools/cmake/project.cmake)
set(_SUF2_DEP_esp-idf_SUBMODULES "*")

function(_suf2_git)
    execute_process(COMMAND git ${ARGN} RESULT_VARIABLE _rc
        OUTPUT_VARIABLE _out ERROR_VARIABLE _err OUTPUT_STRIP_TRAILING_WHITESPACE)
    if (NOT _rc EQUAL 0)
        message(FATAL_ERROR "git ${ARGN} failed (${_rc}):\n${_out}\n${_err}")
    endif()
    set(SUF2_GIT_OUTPUT "${_out}" PARENT_SCOPE)
endfunction()

function(_suf2_dependency_ready name result)
    set(_dir "${SUF2_DEPENDENCIES_ROOT}/${name}")
    set(${result} FALSE PARENT_SCOPE)
    foreach (_file IN LISTS _SUF2_DEP_${name}_CHECK)
        if (NOT EXISTS "${_dir}/${_file}")
            return()
        endif()
    endforeach()
    if (EXISTS "${_dir}/.git")
        execute_process(COMMAND git -C "${_dir}" rev-parse HEAD
            OUTPUT_VARIABLE _head RESULT_VARIABLE _rc OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET)
        if (NOT _rc EQUAL 0 OR NOT _head STREQUAL _SUF2_DEP_${name}_REV)
            return()
        endif()
    endif()
    set(${result} TRUE PARENT_SCOPE)
endfunction()

function(suf2_fetch_dependency)
    find_package(Git REQUIRED)
    foreach (name IN LISTS ARGN)
        if (NOT DEFINED _SUF2_DEP_${name}_URL)
            message(FATAL_ERROR "Unknown SUF2 dependency: ${name}")
        endif()
        _suf2_dependency_ready(${name} _ready)
        if (_ready)
            continue()
        endif()
        if (SUF2_FETCH_OFFLINE)
            message(FATAL_ERROR "${name} is missing or not at its pinned revision in "
                "${SUF2_DEPENDENCIES_ROOT}/${name} and SUF2_FETCH_OFFLINE is set")
        endif()

        set(_dir "${SUF2_DEPENDENCIES_ROOT}/${name}")
        message(STATUS "Fetching ${name} (${_SUF2_DEP_${name}_REV})")
        file(MAKE_DIRECTORY "${_dir}")
        if (NOT EXISTS "${_dir}/.git")
            _suf2_git(-C "${_dir}" init -q)
            _suf2_git(-C "${_dir}" remote add origin "${_SUF2_DEP_${name}_URL}")
        endif()
        _suf2_git(-C "${_dir}" fetch -q --depth 1 origin "${_SUF2_DEP_${name}_REV}")
        _suf2_git(-C "${_dir}" -c advice.detachedHead=false checkout -q -f FETCH_HEAD)
        set(_modules "${_SUF2_DEP_${name}_SUBMODULES}")
        if (_modules STREQUAL "*")
            _suf2_git(-C "${_dir}" submodule update --init --recursive --depth 1)
        elseif (_modules)
            _suf2_git(-C "${_dir}" submodule update --init --depth 1 ${_modules})
        endif()
        _suf2_dependency_ready(${name} _ready)
        if (NOT _ready)
            message(FATAL_ERROR "${name} checkout in ${_dir} is incomplete")
        endif()
    endforeach()
endfunction()

if (CMAKE_SCRIPT_MODE_FILE STREQUAL CMAKE_CURRENT_LIST_FILE)
    if (NOT SUF2_FETCH)
        message(FATAL_ERROR "Pass -DSUF2_FETCH=\"<dependency>;...\"")
    endif()
    suf2_fetch_dependency(${SUF2_FETCH})
endif()
