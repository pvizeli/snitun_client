#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Builds and tests inside a manylinux or musllinux image. The source tree is
# mounted read-only at /src; the build goes to /tmp/build. CMAKE_ARGS adds
# arguments to the configure step, for example an unpacked Asio for a build
# without network.
set -eu

if command -v dnf >/dev/null; then
  dnf install -y -q --disablerepo=epel openssl-devel
else
  apk add --no-cache openssl-dev linux-headers
fi
# Both images ship CPython builds; CMake and Ninja come from PyPI.
/opt/python/cp313-cp313/bin/python -m venv /tmp/tools
/tmp/tools/bin/pip install -q cmake==3.31.6 ninja==1.11.1.4
export PATH=/tmp/tools/bin:$PATH

cmake -S /src -B /tmp/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSNITUN_CLIENT_WERROR=ON ${CMAKE_ARGS:-}
cmake --build /tmp/build -j "${JOBS:-4}"
ctest --test-dir /tmp/build --output-on-failure
