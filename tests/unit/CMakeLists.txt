# SPDX-License-Identifier: MPL-2.0
# Each test is listed here by name, so one that stops building fails the build
# instead of dropping out of the run.
set(SNITUN_CLIENT_UNIT_TESTS
  test_session
  test_fragment
  test_alloc
  test_client)

foreach(name IN LISTS SNITUN_CLIENT_UNIT_TESTS)
  add_executable(${name} ${name}.cpp)
  target_link_libraries(${name} PRIVATE snitun_client::client)
  # Some tests reach parts that are not public, by "session/..." or "client/...".
  target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
  snitun_client_target_defaults(${name})
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endforeach()
target_compile_definitions(test_session PRIVATE
  SNITUN_CLIENT_TEST_VERSION="${PROJECT_VERSION}"
  SNITUN_CLIENT_TEST_VERSION_MAJOR=${PROJECT_VERSION_MAJOR}
  SNITUN_CLIENT_TEST_VERSION_MINOR=${PROJECT_VERSION_MINOR}
  SNITUN_CLIENT_TEST_VERSION_PATCH=${PROJECT_VERSION_PATCH}
  SNITUN_CLIENT_TEST_VERSION_TWEAK=$<IF:$<BOOL:${PROJECT_VERSION_TWEAK}>,${PROJECT_VERSION_TWEAK},0>)
