# SPDX-License-Identifier: AGPL-3.0-only
add_executable(test_common test_common.c)
target_link_libraries(test_common PRIVATE tgpwa_common)
add_test(NAME common COMMAND test_common)

add_executable(test_runtime test_runtime.c)
target_link_libraries(test_runtime PRIVATE tgpwa_common)
add_test(NAME runtime COMMAND test_runtime)

add_executable(test_http test_http.c)
target_link_libraries(test_http PRIVATE tgpwa_common)
add_test(NAME http COMMAND test_http)

add_executable(test_ws test_ws.c)
target_link_libraries(test_ws PRIVATE tgpwa_common)
add_test(NAME ws COMMAND test_ws)

add_executable(test_vfs test_vfs.c)
target_link_libraries(test_vfs PRIVATE tgpwa_common)
add_test(NAME vfs COMMAND test_vfs)

# Детерминированный fuzz-smoke HTTP/WS-парсеров (гоняется под ASan/UBSan).
add_executable(test_fuzz test_fuzz.c)
target_link_libraries(test_fuzz PRIVATE tgpwa_common)
add_test(NAME fuzz_smoke COMMAND test_fuzz)
set_tests_properties(fuzz_smoke PROPERTIES TIMEOUT 60)

add_executable(test_ratelimit test_ratelimit.c)
target_link_libraries(test_ratelimit PRIVATE tgpwa_common)
add_test(NAME ratelimit COMMAND test_ratelimit)

add_executable(test_template test_template.c)
target_link_libraries(test_template PRIVATE tgpwa_common)
add_test(NAME template COMMAND test_template)

add_executable(test_json test_json.c)
target_link_libraries(test_json PRIVATE tgpwa_common)
add_test(NAME json COMMAND test_json)

add_executable(test_license_client test_license_client.c)
target_link_libraries(test_license_client PRIVATE tgpwa_license_client)
add_test(NAME license_client COMMAND test_license_client)

# HTTPS-транспорт проверяется против локального mTLS-сервера на Python.
# Без openssl/python3 скрипт выходит с кодом 77 (SKIP).
add_executable(test_httpd test_httpd.c)
target_link_libraries(test_httpd PRIVATE tgpwa_server_core)
add_test(NAME httpd COMMAND test_httpd)

# Реестр медиа, Range/206/416, sendfile, /media и /download.
add_executable(test_media test_media.c)
target_link_libraries(test_media PRIVATE tgpwa_server_core)
add_test(NAME media COMMAND test_media)

# Web Push: VAPID JWT, aes128gcm, подписки и HTTP-эндпоинты.
add_executable(test_push test_push.c)
target_link_libraries(test_push PRIVATE tgpwa_server_core)
add_test(NAME push COMMAND test_push)

add_executable(test_tdlib_router test_tdlib_router.c)
target_link_libraries(test_tdlib_router PRIVATE tgpwa_server_core)
add_test(NAME tdlib_router COMMAND test_tdlib_router)

add_executable(test_tdlib_worker test_tdlib_worker.c)
target_link_libraries(test_tdlib_worker PRIVATE tgpwa_server_core)
add_test(NAME tdlib_worker COMMAND test_tdlib_worker)

add_executable(test_auth test_auth.c)
target_link_libraries(test_auth PRIVATE tgpwa_server_core)
add_test(NAME auth COMMAND test_auth)

add_executable(test_api_credentials test_api_credentials.c)
target_link_libraries(test_api_credentials PRIVATE tgpwa_server_core)
add_test(NAME api_credentials COMMAND test_api_credentials)

add_executable(test_session test_session.c)
target_link_libraries(test_session PRIVATE tgpwa_server_core)
add_test(NAME session COMMAND test_session)

add_executable(test_ws_pending test_ws_pending.c)
target_link_libraries(test_ws_pending PRIVATE tgpwa_server_core)
add_test(NAME ws_pending COMMAND test_ws_pending)

# Загрузчик libtdjson проверяется на фейковой разделяемой библиотеке:
# тест получает её путь через TGPWA_FAKE_TDJSON и грузит через dlopen.
add_library(fake_tdjson SHARED fake_tdjson.c)
set_target_properties(fake_tdjson PROPERTIES PREFIX "" OUTPUT_NAME "fake_tdjson")

add_executable(test_tdlib_dl test_tdlib_dl.c)
target_link_libraries(test_tdlib_dl PRIVATE tgpwa_server_core fake_tdjson)
add_test(NAME tdlib_dl COMMAND test_tdlib_dl)
set_tests_properties(tdlib_dl PROPERTIES
  SKIP_RETURN_CODE 77
  ENVIRONMENT "TGPWA_FAKE_TDJSON=$<TARGET_FILE:fake_tdjson>")

# Сквозной сценарий Этапа 1 с mock TDLib: авторизация, чаты, сообщения.
add_executable(test_integration test_integration.c)
target_link_libraries(test_integration PRIVATE tgpwa_server_core)
add_test(NAME integration COMMAND test_integration)
set_tests_properties(integration PROPERTIES TIMEOUT 60)

# Нагрузочный smoke: HTTP + WS против собранного сервера.
# Без python3 скрипт выходит с кодом 77 (SKIP).
add_test(NAME load_smoke COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/load_smoke.sh")
set_tests_properties(load_smoke PROPERTIES
  SKIP_RETURN_CODE 77
  RUN_SERIAL TRUE
  TIMEOUT 120
  ENVIRONMENT "TGPWA_SERVER_BIN=$<TARGET_FILE:tgpwa-server>")

add_executable(test_license_https test_license_https.c)
target_link_libraries(test_license_https PRIVATE tgpwa_license_client)
add_test(NAME license_https COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/https_lease.sh")
set_tests_properties(license_https PROPERTIES
  SKIP_RETURN_CODE 77
  RUN_SERIAL TRUE
  TIMEOUT 60
  ENVIRONMENT "TGPWA_LICENSE_HTTPS_TEST_BIN=$<TARGET_FILE:test_license_https>;TGPWA_SERVER_BIN=$<TARGET_FILE:tgpwa-server>")
