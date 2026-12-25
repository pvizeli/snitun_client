# SPDX-License-Identifier: MPL-2.0
# libFuzzer targets. They need Clang:
#   cmake -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DSNITUN_CLIENT_FUZZ=ON \
#     -DSNITUN_CLIENT_BUILD_CLIENT=OFF -DSNITUN_CLIENT_SANITIZE=fuzzer-no-link,address,undefined
#   mkdir found && build-fuzz/fuzz/fuzz_session -max_len=4096 -max_total_time=60 found fuzz/corpus/session
# New inputs go to the first directory; fuzz/corpus/ holds a small set that
# reaches most of the code and is the starting point of every run.
set(SNITUN_CLIENT_FUZZ_TARGETS
  fuzz_session
  fuzz_access_list)

foreach(name IN LISTS SNITUN_CLIENT_FUZZ_TARGETS)
  add_executable(${name} ${name}.cpp)
  target_link_libraries(${name} PRIVATE snitun_client::session)
  target_link_options(${name} PRIVATE -fsanitize=fuzzer)
  snitun_client_target_defaults(${name})
endforeach()
