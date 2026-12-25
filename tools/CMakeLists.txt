# SPDX-License-Identifier: MPL-2.0
add_executable(snitun_forward snitun_forward.cpp)
target_link_libraries(snitun_forward PRIVATE snitun_client::client)
snitun_client_target_defaults(snitun_forward)
