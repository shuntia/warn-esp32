idf_component_register(SRCS "warn_receiver.c"
                    PRIV_REQUIRES nvs_flash esp_event esp_netif esp_wifi esp_timer
                    INCLUDE_DIRS "." "${CMAKE_CURRENT_LIST_DIR}/../../../warn/warn_proto/include"
                    LDFRAGMENTS "linker.lf")

# Prebuilt Rust static lib, built for xtensa-esp32-none-elf:
#   cd ../../warn_proto && cargo +esp build --release \
#     --target xtensa-esp32-none-elf --no-default-features \
#     --features "libc-alloc panic-handler esp32" -Zbuild-std=core,alloc
# then copy target/xtensa-esp32-none-elf/release/libwarn_proto.a here.
# NOTE: `esp32` -> ed25519-dalek/fast (precomputed basepoint tables). The shipped
# .a was already built with it; keep it on or sign/verify get several times slower.
# `libc-alloc` gives the Rust side a global allocator backed by IDF's malloc/free,
# which the heap-backed warn_tlv_builder_* string helpers require.
add_prebuilt_library(warn_proto "${CMAKE_CURRENT_LIST_DIR}/../libwarn_proto.a")
target_link_libraries(${COMPONENT_LIB} PRIVATE warn_proto)
