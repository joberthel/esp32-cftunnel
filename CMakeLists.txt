if(ESP_PLATFORM)
    # ESP-IDF component: mbedTLS ships with IDF, nghttp2 comes from the component registry
    # (espressif/nghttp, see idf_component.yml; it registers the component "nghttp"). third_party/ (vendored nghttp2)
    # is for the PlatformIO build only (library.json) and is not compiled here. src/cft_cpp.cpp is the optional
    # C++ wrapper (include/CfTunnel.hpp); the host build below does not compile it.
    idf_component_register(
        SRCS src/cftunnel.c src/cft_capnp.c src/cft_rpc.c src/cft_token.c src/cft_port.c
        src/cft_nvs.c src/cft_proxy.c src/cft_cpp.cpp
        INCLUDE_DIRS include
        PRIV_INCLUDE_DIRS src
        PRIV_REQUIRES mbedtls esp_timer esp_hw_support freertos lwip nghttp nvs_flash)
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra)
    return()
endif()

# Host build (macOS/Linux) for developing and testing the protocol.
cmake_minimum_required(VERSION 3.20)
project(cftunnel C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.24)
    cmake_policy(SET CMP0135 NEW)
endif()

include(FetchContent)

set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(mbedtls
    URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2
    URL_HASH SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b)

set(ENABLE_LIB_ONLY ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
set(ENABLE_DOC OFF CACHE BOOL "" FORCE)
FetchContent_Declare(nghttp2
    URL https://github.com/nghttp2/nghttp2/releases/download/v1.71.0/nghttp2-1.71.0.tar.xz
    URL_HASH SHA256=c0f55121d88650e4b9227aec28cebaf664d2417ca60fe70be0f8d38829f52116)

FetchContent_MakeAvailable(mbedtls nghttp2)
find_package(Threads REQUIRED)

option(CFT_WERROR "Treat warnings as errors on cftunnel targets" OFF)
set(CFT_WARN_FLAGS -Wall -Wextra)
if(CFT_WERROR)
    list(APPEND CFT_WARN_FLAGS -Werror)
endif()

add_library(cftunnel STATIC src/cftunnel.c src/cft_capnp.c src/cft_rpc.c src/cft_token.c src/cft_port.c src/cft_nvs.c src/cft_proxy.c)
target_include_directories(cftunnel PUBLIC include PRIVATE src)
target_link_libraries(cftunnel PUBLIC mbedtls mbedx509 mbedcrypto nghttp2_static Threads::Threads)
target_compile_definitions(cftunnel PRIVATE NGHTTP2_STATICLIB)
target_compile_options(cftunnel PRIVATE ${CFT_WARN_FLAGS})

add_executable(cft_hello examples/hello.c)
target_link_libraries(cft_hello cftunnel)
target_compile_options(cft_hello PRIVATE ${CFT_WARN_FLAGS})

add_executable(cft_test test/test_capnp.c)
target_include_directories(cft_test PRIVATE src test)
target_link_libraries(cft_test cftunnel)
target_compile_options(cft_test PRIVATE ${CFT_WARN_FLAGS})

# Tests that #include src/cftunnel.c to reach its static callbacks: they compile the library sources themselves
# (not the cftunnel library target) and link only the helper modules.
set(CFT_HELPER_SRCS src/cft_capnp.c src/cft_rpc.c src/cft_token.c src/cft_port.c)
foreach(name harness_test fake_edge_test)
    add_executable(cft_${name} test/${name}.c ${CFT_HELPER_SRCS})
    target_include_directories(cft_${name} PRIVATE src test)
    target_link_libraries(cft_${name} PRIVATE mbedtls mbedx509 mbedcrypto nghttp2_static Threads::Threads)
    target_compile_definitions(cft_${name} PRIVATE NGHTTP2_STATICLIB)
    target_compile_options(cft_${name} PRIVATE ${CFT_WARN_FLAGS})
endforeach()
# nghttp2 headers and mbedTLS include dirs come with the targets; cftunnel's PUBLIC include dir has cftunnel.h
target_include_directories(cft_harness_test PRIVATE include)
target_include_directories(cft_fake_edge_test PRIVATE include)

add_executable(cft_proxy_test test/proxy_test.c src/cft_proxy.c ${CFT_HELPER_SRCS})
target_include_directories(cft_proxy_test PRIVATE include src test)
target_link_libraries(cft_proxy_test PRIVATE mbedtls mbedx509 mbedcrypto nghttp2_static Threads::Threads)
target_compile_definitions(cft_proxy_test PRIVATE NGHTTP2_STATICLIB)
target_compile_options(cft_proxy_test PRIVATE ${CFT_WARN_FLAGS})

add_executable(cft_sndtimeo_test test/sndtimeo_test.c)
target_include_directories(cft_sndtimeo_test PRIVATE test)
target_link_libraries(cft_sndtimeo_test PRIVATE mbedtls mbedx509 mbedcrypto)
target_compile_options(cft_sndtimeo_test PRIVATE ${CFT_WARN_FLAGS})

add_executable(cft_cpp_test test/cpp_test.cpp src/cft_cpp.cpp test/shims/cft_freertos_shim.c)
target_include_directories(cft_cpp_test PRIVATE include src test test/shims)
target_link_libraries(cft_cpp_test PRIVATE Threads::Threads)
target_compile_definitions(cft_cpp_test PRIVATE CFT_CPP_HOST_TEST)
target_compile_options(cft_cpp_test PRIVATE ${CFT_WARN_FLAGS})

# `ctest` (host only): unit checks, in-memory protocol harness, mbedTLS errno behaviour, fake-edge end-to-end tests.
# The Go cross-check needs a cloudflared checkout and stays manual (README, "Protocol check").
enable_testing()
add_test(NAME unit COMMAND cft_test unit)
add_test(NAME harness COMMAND cft_harness_test)
add_test(NAME sndtimeo COMMAND cft_sndtimeo_test)
add_test(NAME fake_edge COMMAND cft_fake_edge_test)
set_tests_properties(fake_edge PROPERTIES TIMEOUT 120)
add_test(NAME proxy COMMAND cft_proxy_test)
set_tests_properties(proxy PROPERTIES TIMEOUT 60)
add_test(NAME cpp COMMAND cft_cpp_test)
