# Optional master-key provisioning shared by the board recovery examples.
# Each entry is ID:PATH, a nonzero numeric master-key ID and a SUF2 master-key PEM bundle.
set(_aes_default "")
if (NOT SUF2_PRODUCTION AND EXISTS "${SUF2_REPO_DIR}/secret/master-key.pem")
    set(_aes_default "1:${SUF2_REPO_DIR}/secret/master-key.pem")
endif()
set(SUF2_DECRYPTION_KEYS "${_aes_default}" CACHE STRING
    "Semicolon-separated ID:PATH SUF2 master-key PEM bundles (empty disables decryption keys)")
set(_aes_args)
if (SUF2_PRODUCTION)
    list(APPEND _aes_args --production
        --forbid-dir "${SUF2_REPO_DIR}/secret" --forbid-dir "${SUF2_REPO_DIR}/tools/keys"
        --forbid-dir "${SUF2_REPO_DIR}/host/shared")
endif()
execute_process(
    COMMAND ${Python3_EXECUTABLE} "${SUF2_REPO_DIR}/tools/firmware/suf2_master_keys_header.py"
        --output "${SUF2_GENERATED_DIR}/suf2_master_keys.h" ${_aes_args} ${SUF2_DECRYPTION_KEYS}
    RESULT_VARIABLE _aes_result ERROR_VARIABLE _aes_error)
if (NOT _aes_result EQUAL 0)
    message(FATAL_ERROR "Could not generate master keys:\n${_aes_error}")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${SUF2_REPO_DIR}/tools/firmware/suf2_master_keys_header.py"
    "${SUF2_REPO_DIR}/tools/firmware/suf2_keys_header.py")
foreach (_key ${SUF2_DECRYPTION_KEYS})
    string(REGEX REPLACE "^[0-9]+:" "" _key_path "${_key}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_key_path}")
endforeach()
