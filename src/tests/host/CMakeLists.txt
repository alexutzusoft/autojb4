cmake_minimum_required(VERSION 3.16)
project(autojb4_host_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(PS4_PROTOCOL_DIR "${CMAKE_CURRENT_LIST_DIR}/../../components/ps4_protocol")

add_executable(test_protocol
    "${CMAKE_CURRENT_LIST_DIR}/test_protocol.cpp"
    "${PS4_PROTOCOL_DIR}/src/ddp.cpp"
    "${PS4_PROTOCOL_DIR}/src/dns_codec.cpp"
    "${PS4_PROTOCOL_DIR}/src/macro.cpp"
    "${PS4_PROTOCOL_DIR}/src/packets.cpp"
)

target_include_directories(test_protocol PRIVATE
    "${PS4_PROTOCOL_DIR}/include"
)

set_target_properties(test_protocol PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}"
)
