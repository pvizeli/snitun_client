# SPDX-License-Identifier: MPL-2.0
# Built with the tests, so the example in the documentation keeps compiling.
add_executable(example_echo echo.cpp)
target_link_libraries(example_echo PRIVATE snitun_client::client)
snitun_client_target_defaults(example_echo)
