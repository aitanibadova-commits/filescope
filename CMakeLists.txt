cmake_minimum_required(VERSION 3.16)
project(filescope VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(FILESCOPE_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
if(FILESCOPE_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(filescope
  src/hash.cpp src/inflate.cpp src/analyze.cpp src/strings.cpp src/zip.cpp src/ole.cpp
  src/pdf.cpp src/executables.cpp src/misc.cpp src/report.cpp)
target_include_directories(filescope PUBLIC include)
target_compile_options(filescope PRIVATE -Wall -Wextra -Wshadow)

add_executable(filescope-cli tools/main.cpp)
set_target_properties(filescope-cli PROPERTIES OUTPUT_NAME filescope)
target_link_libraries(filescope-cli PRIVATE filescope)

enable_testing()
add_executable(filescope-tests tests/test_main.cpp tests/test_hash_inflate.cpp tests/test_formats.cpp tests/test_fuzz.cpp)
target_link_libraries(filescope-tests PRIVATE filescope)
target_include_directories(filescope-tests PRIVATE src)
target_compile_definitions(filescope-tests PRIVATE FILESCOPE_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
# the live DEFLATE comparison uses zlib when it is installed (tests only)
find_package(ZLIB QUIET)
if(ZLIB_FOUND)
  target_link_libraries(filescope-tests PRIVATE ZLIB::ZLIB)
  target_compile_definitions(filescope-tests PRIVATE FILESCOPE_HAVE_ZLIB=1)
endif()
add_test(NAME filescope-tests COMMAND filescope-tests)
