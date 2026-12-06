cmake_minimum_required(VERSION 3.16)

project(NIDS VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)

pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)

add_executable(nids src/main.cpp)

target_link_libraries(nids PRIVATE PkgConfig::PCAP)

target_compile_options(nids PRIVATE -Wall -Wextra -Wpedantic)