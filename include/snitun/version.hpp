// SPDX-License-Identifier: MPL-2.0
#pragma once

/// The version of the library: the date of the release, year.month.day without
/// leading zeros (2027.1.8). TWEAK numbers further releases of the same day; 0
/// is the first and not part of the string. CMakeLists.txt reads the string
/// from here, so this is the one place where the version is written.
#define SNITUN_CLIENT_VERSION_MAJOR 2026
#define SNITUN_CLIENT_VERSION_MINOR 12
#define SNITUN_CLIENT_VERSION_PATCH 26
#define SNITUN_CLIENT_VERSION_TWEAK 0
#define SNITUN_CLIENT_VERSION_STRING "2026.12.26"
