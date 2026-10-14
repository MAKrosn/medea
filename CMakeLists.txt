cmake_minimum_required(VERSION 3.16)

project(atension LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(medea_network
    src/cpp/FrameParser.cpp
    src/cpp/NetworkMapModule.cpp
)

target_include_directories(medea_network PUBLIC src/cpp/inc)

add_executable(medea src/cpp/main.cpp)
target_link_libraries(medea PRIVATE medea_network)

include(CTest)
if(BUILD_TESTING)
    add_executable(network_map_tests tests/network_map_tests.cpp)
    target_link_libraries(network_map_tests PRIVATE medea_network)
    add_test(NAME network_map_tests COMMAND network_map_tests)
endif()
