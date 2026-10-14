cmake_minimum_required(VERSION 3.16)

project(atension LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(medea_network
    src/cpp/ChannelHopper.cpp
    src/cpp/FrameParser.cpp
    src/cpp/NetworkMapModule.cpp
    src/cpp/NetworkMapView.cpp
)

target_include_directories(medea_network PUBLIC src/cpp/inc)

add_executable(medea src/cpp/main.cpp)
target_link_libraries(medea PRIVATE medea_network)

include(CTest)
if(BUILD_TESTING)
    add_executable(network_map_tests tests/network_map_tests.cpp)
    target_link_libraries(network_map_tests PRIVATE medea_network)
    add_test(NAME network_map_tests COMMAND network_map_tests)
    add_executable(channel_hopper_tests tests/channel_hopper_tests.cpp)
    target_link_libraries(channel_hopper_tests PRIVATE medea_network)
    add_test(NAME channel_hopper_tests COMMAND channel_hopper_tests)
    add_executable(network_map_view_tests tests/network_map_view_tests.cpp)
    target_link_libraries(network_map_view_tests PRIVATE medea_network)
    add_test(NAME network_map_view_tests COMMAND network_map_view_tests)
    add_executable(frame_accounting_tests tests/frame_accounting_tests.cpp)
    target_link_libraries(frame_accounting_tests PRIVATE medea_network)
    add_test(NAME frame_accounting_tests COMMAND frame_accounting_tests)
    add_executable(frame_header_tests tests/frame_header_tests.cpp)
    target_link_libraries(frame_header_tests PRIVATE medea_network)
    add_test(NAME frame_header_tests COMMAND frame_header_tests)
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND AND NOT CMAKE_CROSSCOMPILING)
        add_library(runtime_capture_stub SHARED tests/runtime_capture_stub.c)
        add_test(NAME runtime_smoke_test
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/runtime_smoke_test.py
                $<TARGET_FILE:medea> $<TARGET_FILE:runtime_capture_stub>)
        set_tests_properties(runtime_smoke_test PROPERTIES TIMEOUT 20)
    endif()
endif()
