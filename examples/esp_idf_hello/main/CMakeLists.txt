# A component is named after its directory, and the repo directory may be called anything
# (esp32-cftunnel, a checkout name, ...), so derive the name instead of hardcoding it.
get_filename_component(cft_root ${CMAKE_CURRENT_LIST_DIR}/../../.. ABSOLUTE)
get_filename_component(cft_component ${cft_root} NAME)

idf_component_register(SRCS "hello_main.c"
                       INCLUDE_DIRS "."
                       REQUIRES esp_timer esp_event esp_netif esp_wifi nvs_flash protocol_examples_common ${cft_component})
