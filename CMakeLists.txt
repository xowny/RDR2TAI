cmake_minimum_required(VERSION 3.20)
project(RDR2TAI CXX)

# clang++ targeting the MSVC ABI, linked with lld against the Windows SDK.
# No C++ standard library and no MSVC runtime are used anywhere in src/.
if(NOT CMAKE_CXX_COMPILER)
  set(CMAKE_CXX_COMPILER clang++ CACHE FILEPATH "C++ compiler")
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(RDR2TAI SHARED
  src/main.cpp
  src/log.cpp
  src/scan.cpp
)
set_target_properties(RDR2TAI PROPERTIES
  OUTPUT_NAME "RDR2TAI"
  SUFFIX ".asi"
  PREFIX ""
)

target_compile_options(RDR2TAI PRIVATE
  --target=x86_64-windows-msvc
  -fno-exceptions
  -fno-rtti
  -fno-builtin
  -Wall
  -Wextra
  -Wno-unused-parameter
)
target_link_options(RDR2TAI PRIVATE
  --target=x86_64-windows-msvc
  -fuse-ld=lld
  -nostdlib++
  -Wl,/NODEFAULTLIB:libcmt.lib
  -Wl,/NODEFAULTLIB:msvcrt.lib
  -Wl,/ENTRY:DllMain
  -Wl,/SUBSYSTEM:WINDOWS
)
target_link_libraries(RDR2TAI PRIVATE
  kernel32
)
