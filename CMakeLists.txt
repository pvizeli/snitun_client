# SPDX-License-Identifier: MPL-2.0
cmake_minimum_required(VERSION 3.24)

# The version is written in include/snitun/version.hpp only.
file(STRINGS include/snitun/version.hpp _snitun_client_version
  REGEX "^#define SNITUN_CLIENT_VERSION_STRING \"[1-9][0-9]*\\.[1-9][0-9]*\\.[1-9][0-9]*(\\.[1-9][0-9]*)?\"$")
string(REGEX MATCH "[1-9][0-9]*\\.[1-9][0-9]*\\.[1-9][0-9]*(\\.[1-9][0-9]*)?" _snitun_client_version "${_snitun_client_version}")
if(NOT _snitun_client_version)
  message(FATAL_ERROR "No version found in include/snitun/version.hpp")
endif()
project(snitun_client VERSION ${_snitun_client_version} LANGUAGES CXX)

# Without a build type a single-configuration generator compiles without
# optimisation, which is not what someone who builds the library wants.
get_property(_snitun_client_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(PROJECT_IS_TOP_LEVEL AND NOT _snitun_client_multi_config AND NOT CMAKE_BUILD_TYPE)
  message(STATUS "snitun_client: no CMAKE_BUILD_TYPE given, using Release")
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# snitun_client::session  the protocol, no I/O, no dependency
# snitun_client::client   drives a session with standalone Asio and libcrypto
#
# A parent project that already has Asio and a libcrypto passes their targets:
#   set(SNITUN_CLIENT_ASIO_TARGET my_asio)
#   set(SNITUN_CLIENT_CRYPTO_TARGET my_crypto)
#   add_subdirectory(snitun_client)
# A parent that needs the protocol only sets SNITUN_CLIENT_BUILD_CLIENT=OFF.

option(SNITUN_CLIENT_BUILD_CLIENT "Build snitun_client::client (needs Asio and libcrypto)" ON)
set(SNITUN_CLIENT_ASIO_TARGET "" CACHE STRING "Existing target that provides standalone Asio")
set(SNITUN_CLIENT_CRYPTO_TARGET "" CACHE STRING "Existing target that provides the OpenSSL EVP API")
option(SNITUN_CLIENT_BUILD_TESTS "Build tests and tools" ${PROJECT_IS_TOP_LEVEL})
option(SNITUN_CLIENT_INSTALL "Add install rules" ${PROJECT_IS_TOP_LEVEL})
option(SNITUN_CLIENT_WERROR "Treat warnings as errors" OFF)
option(SNITUN_CLIENT_FUZZ "Build the libFuzzer targets (Clang)" OFF)
set(SNITUN_CLIENT_SANITIZE "" CACHE STRING "Sanitizers for the whole build, for example address,undefined")

include(GNUInstallDirs)

if(SNITUN_CLIENT_SANITIZE)
  add_compile_options(-fsanitize=${SNITUN_CLIENT_SANITIZE} -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=${SNITUN_CLIENT_SANITIZE})
endif()

function(snitun_client_target_defaults target)
  target_compile_features(${target} PUBLIC cxx_std_20)
  set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
  if(WIN32)
    target_compile_definitions(${target} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  endif()
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- $<$<BOOL:${SNITUN_CLIENT_WERROR}>:/WX>)
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion
      $<$<BOOL:${SNITUN_CLIENT_WERROR}>:-Werror>)
  endif()
endfunction()

# ---- session ----------------------------------------------------------------
add_library(snitun_client_session STATIC
  src/session/session.cpp
  src/session/session_channels.cpp
  src/session/session_input.cpp
  src/session/session_output.cpp
  src/session/types.cpp)
add_library(snitun_client::session ALIAS snitun_client_session)
set_target_properties(snitun_client_session PROPERTIES EXPORT_NAME session POSITION_INDEPENDENT_CODE ON)
target_include_directories(snitun_client_session PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
snitun_client_target_defaults(snitun_client_session)
set(_snitun_client_targets snitun_client_session)

# ---- client -----------------------------------------------------------------
if(SNITUN_CLIENT_BUILD_CLIENT)
  include(cmake/SnitunClientDeps.cmake)

  add_library(snitun_client_client STATIC
    src/client/client.cpp
    src/client/evp_crypto.cpp)
  add_library(snitun_client::client ALIAS snitun_client_client)
  set_target_properties(snitun_client_client PROPERTIES EXPORT_NAME client POSITION_INDEPENDENT_CODE ON)
  # An installed package finds Asio and OpenSSL again on the consumer's machine
  # (cmake/snitun_clientConfig.cmake.in); the build tree uses the targets
  # resolved above.
  target_link_libraries(snitun_client_client PUBLIC
    snitun_client_session
    $<BUILD_INTERFACE:${SNITUN_CLIENT_RESOLVED_ASIO}>
    $<BUILD_INTERFACE:${SNITUN_CLIENT_RESOLVED_CRYPTO}>
    $<INSTALL_INTERFACE:snitun_client::asio>
    $<INSTALL_INTERFACE:OpenSSL::Crypto>)
  snitun_client_target_defaults(snitun_client_client)
  list(APPEND _snitun_client_targets snitun_client_client)
endif()

# ---- install ----------------------------------------------------------------
if(SNITUN_CLIENT_INSTALL)
  include(CMakePackageConfigHelpers)
  install(TARGETS ${_snitun_client_targets} EXPORT snitun_clientTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
  # The headers of the client only with the client.
  if(SNITUN_CLIENT_BUILD_CLIENT)
    install(DIRECTORY include/snitun DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
  else()
    install(DIRECTORY include/snitun DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
      PATTERN "client.hpp" EXCLUDE
      PATTERN "evp_crypto.hpp" EXCLUDE)
  endif()
  install(EXPORT snitun_clientTargets NAMESPACE snitun_client::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/snitun_client)
  configure_package_config_file(cmake/snitun_clientConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/snitun_clientConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/snitun_client)
  write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/snitun_clientConfigVersion.cmake
    COMPATIBILITY AnyNewerVersion)  # the version is a date
  install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/snitun_clientConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/snitun_clientConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/snitun_client)
endif()

# ---- tests, tools, fuzzers ----------------------------------------------------
# The session's tests run it against a real cipher and hash, so they need the
# libcrypto that only the client build looks for.
if(SNITUN_CLIENT_BUILD_TESTS AND SNITUN_CLIENT_BUILD_CLIENT)
  enable_testing()
  add_subdirectory(tests/unit)
  add_subdirectory(tools)
  add_subdirectory(bench)
  add_subdirectory(examples)
endif()
if(SNITUN_CLIENT_FUZZ)
  add_subdirectory(fuzz)
endif()
