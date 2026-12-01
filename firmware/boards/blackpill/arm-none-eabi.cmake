# Cross-compilation for the STM32F411 Cortex-M4F with the Arm GNU Toolchain.
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR arm)
find_program(SUF2_ARM_GCC arm-none-eabi-gcc REQUIRED)
set(CMAKE_C_COMPILER ${SUF2_ARM_GCC} CACHE FILEPATH "C compiler")
set(CMAKE_ASM_COMPILER ${SUF2_ARM_GCC} CACHE FILEPATH "ASM compiler")
set(CMAKE_OBJCOPY arm-none-eabi-objcopy CACHE FILEPATH "objcopy for the target")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(_cpu "-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard")
set(CMAKE_C_FLAGS_INIT "${_cpu}")
set(CMAKE_ASM_FLAGS_INIT "${_cpu} -x assembler-with-cpp")
set(CMAKE_EXE_LINKER_FLAGS_INIT "${_cpu} -nostartfiles -Wl,--gc-sections --specs=nano.specs --specs=nosys.specs")
