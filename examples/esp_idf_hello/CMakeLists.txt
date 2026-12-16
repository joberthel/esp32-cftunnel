cmake_minimum_required(VERSION 3.16)

# The library is the repo root two levels up; example_connect() (Wi-Fi / Ethernet /
# openeth in QEMU) lives in the IDF examples. The component manager picks up
# espressif/nghttp from the library's own idf_component.yml.
set(EXTRA_COMPONENT_DIRS ../.. $ENV{IDF_PATH}/examples/common_components/protocol_examples_common)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp_idf_hello)
