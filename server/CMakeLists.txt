# SPDX-License-Identifier: AGPL-3.0-only
# Клиент сервера лицензий — отдельная библиотека: её используют и сервер,
# и unit-тесты с mock-транспортом.
add_library(tgpwa_license_client STATIC
  src/license_client.c
  src/license_transport.c
)
target_include_directories(tgpwa_license_client PUBLIC include)
target_link_libraries(tgpwa_license_client PUBLIC tgpwa_common OpenSSL::SSL)

# HTTP/WS-ядро: epoll-цикл, раздача PWA из in-memory VFS, TDLib-воркер,
# JSON-роутер, авторизация и dlopen-загрузчик libtdjson (сама библиотека
# не линкуется — подключается в рантайме).
add_library(tgpwa_server_core STATIC
  src/api_credentials.c
  src/auth.c
  src/httpd.c
  src/media.c
  src/push.c
  src/session.c
  src/tdlib_dl.c
  src/tdlib_router.c
  src/tdlib_worker.c
  src/ws_pending.c
)
target_include_directories(tgpwa_server_core PUBLIC include)
target_link_libraries(tgpwa_server_core PUBLIC tgpwa_common OpenSSL::SSL OpenSSL::Crypto
  Threads::Threads ${CMAKE_DL_LIBS})

add_executable(tgpwa-server
  src/main.c
)

target_include_directories(tgpwa-server PRIVATE include)
target_link_libraries(tgpwa-server PRIVATE tgpwa_server_core tgpwa_license_client tgpwa_common ZLIB::ZLIB)

# TDLib (C++17 внутри) не линкуется: libtdjson загружается в рантайме через
# dlopen (--tdlib-path, TGPWA_TDJSON_PATH или системный поиск). Поэтому сервер
# собирается без TDLib и работает без неё в режиме 503 tdlib_not_ready.

install(TARGETS tgpwa-server RUNTIME DESTINATION bin)
