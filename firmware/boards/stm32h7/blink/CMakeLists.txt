add_executable(blink blink.c)
target_compile_options(blink PRIVATE -Wall -Wextra)
suf2_stm32h7_add_app(blink)
