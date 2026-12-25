# SPDX-License-Identifier: MPL-2.0
add_executable(bench_session bench_session.cpp)
target_link_libraries(bench_session PRIVATE snitun_client::client)
snitun_client_target_defaults(bench_session)
# A short run, so the benchmark keeps building and running. It measures nothing.
add_test(NAME bench_session_smoke COMMAND bench_session --quick)
