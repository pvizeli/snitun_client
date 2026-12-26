# SPDX-License-Identifier: MPL-2.0
# A project that uses snitun_client the two supported ways. CI builds it in
# both modes, so the install rules and the subproject path stay working.
#
#   -DCONSUMER_MODE=package       find_package() of an installed snitun_client
#   -DCONSUMER_MODE=subdirectory  add_subdirectory() with the parent's own Asio
#                                 and libcrypto targets; needs
#                                 -DCONSUMER_ASIO_INCLUDE_DIR=<dir with asio.hpp>
cmake_minimum_required(VERSION 3.24)
project(snitun_client_consumer LANGUAGES CXX)

set(CONSUMER_MODE package CACHE STRING "package or subdirectory")

if(CONSUMER_MODE STREQUAL "package")
  find_package(snitun_client 2026.12 CONFIG REQUIRED)
elseif(CONSUMER_MODE STREQUAL "subdirectory")
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
  find_package(Threads REQUIRED)
  add_library(consumer_asio INTERFACE)
  target_include_directories(consumer_asio SYSTEM INTERFACE "${CONSUMER_ASIO_INCLUDE_DIR}")
  target_compile_definitions(consumer_asio INTERFACE ASIO_STANDALONE)
  target_link_libraries(consumer_asio INTERFACE Threads::Threads)
  if(WIN32)
    target_link_libraries(consumer_asio INTERFACE ws2_32 mswsock)
  endif()
  set(SNITUN_CLIENT_ASIO_TARGET consumer_asio)
  set(SNITUN_CLIENT_CRYPTO_TARGET OpenSSL::Crypto)
  add_subdirectory(../.. snitun_client)
  if(TARGET test_session OR TARGET snitun_forward)
    message(FATAL_ERROR "a subproject must not build tests or tools by default")
  endif()
else()
  message(FATAL_ERROR "CONSUMER_MODE must be package or subdirectory")
endif()

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE snitun_client::client)
enable_testing()
add_test(NAME consumer COMMAND consumer)
