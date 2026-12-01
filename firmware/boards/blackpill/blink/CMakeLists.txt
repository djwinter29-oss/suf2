add_executable(blink blink.c)
target_compile_options(blink PRIVATE -Wall -Wextra)
suf2_blackpill_add_app(blink)
