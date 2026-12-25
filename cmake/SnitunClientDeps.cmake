# SPDX-License-Identifier: MPL-2.0
# Resolves the two dependencies of snitun_client::client into
# SNITUN_CLIENT_RESOLVED_ASIO and SNITUN_CLIENT_RESOLVED_CRYPTO.

set(SNITUN_CLIENT_ASIO_VERSION 1.40.0)
set(SNITUN_CLIENT_ASIO_SHA256 804a4650416f63be74d429ce1ce72d39df9409ed8af4ab23346193561ff5bb97)

if(SNITUN_CLIENT_ASIO_TARGET)
  if(NOT TARGET ${SNITUN_CLIENT_ASIO_TARGET})
    message(FATAL_ERROR "SNITUN_CLIENT_ASIO_TARGET=${SNITUN_CLIENT_ASIO_TARGET} is not a target")
  endif()
  set(SNITUN_CLIENT_RESOLVED_ASIO ${SNITUN_CLIENT_ASIO_TARGET})
else()
  find_package(asio CONFIG QUIET)
  if(TARGET asio::asio)
    set(SNITUN_CLIENT_RESOLVED_ASIO asio::asio)
  else()
    # Pinned and hash-checked. FETCHCONTENT_SOURCE_DIR_SNITUN_CLIENT_ASIO points
    # the build at an unpacked copy instead, for builds without network.
    include(FetchContent)
    string(REPLACE "." "-" _tag "${SNITUN_CLIENT_ASIO_VERSION}")
    FetchContent_Declare(snitun_client_asio
      URL https://github.com/chriskohlhoff/asio/archive/refs/tags/asio-${_tag}.tar.gz
      URL_HASH SHA256=${SNITUN_CLIENT_ASIO_SHA256}
      DOWNLOAD_EXTRACT_TIMESTAMP ON
      SOURCE_SUBDIR does-not-exist)  # headers only: nothing to configure
    FetchContent_MakeAvailable(snitun_client_asio)
    find_package(Threads REQUIRED)
    add_library(snitun_client_fetched_asio INTERFACE)
    target_include_directories(snitun_client_fetched_asio SYSTEM INTERFACE
      ${snitun_client_asio_SOURCE_DIR}/asio/include)
    target_compile_definitions(snitun_client_fetched_asio INTERFACE ASIO_STANDALONE ASIO_NO_DEPRECATED)
    target_link_libraries(snitun_client_fetched_asio INTERFACE Threads::Threads)
    if(WIN32)
      target_compile_definitions(snitun_client_fetched_asio INTERFACE _WIN32_WINNT=0x0A00)
      target_link_libraries(snitun_client_fetched_asio INTERFACE ws2_32 mswsock)
    endif()
    set(SNITUN_CLIENT_RESOLVED_ASIO snitun_client_fetched_asio)
  endif()
endif()

if(SNITUN_CLIENT_CRYPTO_TARGET)
  if(NOT TARGET ${SNITUN_CLIENT_CRYPTO_TARGET})
    message(FATAL_ERROR "SNITUN_CLIENT_CRYPTO_TARGET=${SNITUN_CLIENT_CRYPTO_TARGET} is not a target")
  endif()
  set(SNITUN_CLIENT_RESOLVED_CRYPTO ${SNITUN_CLIENT_CRYPTO_TARGET})
else()
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
  set(SNITUN_CLIENT_RESOLVED_CRYPTO OpenSSL::Crypto)
endif()
