# SPDX-License-Identifier: MPL-2.0
# libFuzzer target for the session. Needs Clang:
#   cmake -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DSNITUN_CLIENT_FUZZ=ON \
#     -DSNITUN_CLIENT_BUILD_CLIENT=OFF -DSNITUN_CLIENT_SANITIZE=fuzzer-no-link,address,undefined
#   build-fuzz/fuzz/fuzz_session -max_total_time=60
add_executable(fuzz_session fuzz_session.cpp)
target_link_libraries(fuzz_session PRIVATE snitun_client::session)
target_link_options(fuzz_session PRIVATE -fsanitize=fuzzer)
snitun_client_target_defaults(fuzz_session)
