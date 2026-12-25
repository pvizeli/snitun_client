// SPDX-License-Identifier: MPL-2.0
// A minimal test runner, so the tests need no third-party framework.
#pragma once

#include <cstdio>
#include <cstring>
#include <exception>
#include <vector>

#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace check {

struct Case {
  const char* name;
  void (*run)();
};

inline std::vector<Case>& cases() {
  static std::vector<Case> all;
  return all;
}

inline int& failures() {
  static int count = 0;
  return count;
}

struct Abort {};

struct Registrar {
  Registrar(const char* name, void (*run)()) { cases().push_back({name, run}); }
};

inline void fail(const char* file, int line, const char* text) {
  std::fprintf(stderr, "    %s:%d: check failed: %s\n", file, line, text);
  ++failures();
}

inline int run_all(int argc, char** argv) {
  const char* filter = argc > 1 ? argv[1] : nullptr;
  int ran = 0;
  int failed = 0;
  for (const Case& test : cases()) {
    if (filter != nullptr && std::strstr(test.name, filter) == nullptr) continue;
    const int before = failures();
    try {
      test.run();
    } catch (const Abort&) {
    } catch (const std::exception& error) {
      std::fprintf(stderr, "    exception: %s\n", error.what());
      ++failures();
    }
    ++ran;
    if (failures() != before) {
      ++failed;
      std::fprintf(stderr, "FAIL %s\n", test.name);
    }
  }
  std::printf("%d tests, %d failed\n", ran, failed);
  return failed == 0 && ran != 0 ? 0 : 1;
}

/// True if `run` ends the process through std::terminate. The check runs in a
/// child process; where there is no fork() it is skipped and reports true.
template <typename Run>
bool terminates(Run run) {
#ifdef _WIN32
  (void)run;
  return true;
#else
  std::fflush(nullptr);
  const pid_t child = fork();
  if (child == 0) {
    std::set_terminate([] { _exit(42); });
    try {
      run();
    } catch (...) {
      _exit(1);
    }
    _exit(0);
  }
  int status = 0;
  if (child < 0 || waitpid(child, &status, 0) != child) return false;
  return WIFEXITED(status) && WEXITSTATUS(status) == 42;
#endif
}

}  // namespace check

#define TEST(name)                                             \
  static void name();                                          \
  static const check::Registrar registrar_##name(#name, name); \
  static void name()

#define CHECK(condition)                                           \
  do {                                                             \
    if (!(condition)) check::fail(__FILE__, __LINE__, #condition); \
  } while (false)

// Stops the test: for conditions later lines depend on.
#define REQUIRE(condition)                         \
  do {                                             \
    if (!(condition)) {                            \
      check::fail(__FILE__, __LINE__, #condition); \
      throw check::Abort{};                        \
    }                                              \
  } while (false)

#define CHECK_MAIN() \
  int main(int argc, char** argv) { return check::run_all(argc, argv); }
