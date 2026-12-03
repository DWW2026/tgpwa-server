# SPDX-License-Identifier: AGPL-3.0-only
add_library(tgpwa_common STATIC
  src/arena.c
  src/config.c
  src/crypto.c
  src/http.c
  src/json.c
  src/log.c
  src/queue.c
  src/ratelimit.c
  src/secure.c
  src/template.c
  src/timer.c
  src/util.c
  src/vfs.c
  src/ws.c
)

target_include_directories(tgpwa_common PUBLIC include)

target_link_libraries(tgpwa_common
  PUBLIC
    OpenSSL::Crypto
    Threads::Threads
)

target_compile_definitions(tgpwa_common PUBLIC _GNU_SOURCE)
