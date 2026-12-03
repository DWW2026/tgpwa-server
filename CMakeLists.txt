# SPDX-License-Identifier: AGPL-3.0-only
cmake_minimum_required(VERSION 3.20)
project(tgpwa_server VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
# _GNU_SOURCE-функции (sendfile, eventfd, timerfd, accept4, memfd) требуют расширений
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(TGPWA_WERROR   "Treat warnings as errors" OFF)
option(TGPWA_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(TGPWA_BUILD_TESTS "Build tests" ON)

add_compile_definitions(_GNU_SOURCE)
add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes)

if(TGPWA_WERROR)
  add_compile_options(-Werror)
endif()

if(TGPWA_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)

add_subdirectory(common)
add_subdirectory(server)

if(TGPWA_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

message(STATUS "TGPWA ${PROJECT_VERSION} | build type: ${CMAKE_BUILD_TYPE} | tests: ${TGPWA_BUILD_TESTS}")
