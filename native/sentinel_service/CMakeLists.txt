cmake_minimum_required(VERSION 3.16)
project(sentinel_service C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Werror -pedantic)
endif()

add_library(sentinel_service_core STATIC
    src/protocol_validator.c
    src/service_core.c
    src/wfp_ioctl_client.c
)
target_include_directories(sentinel_service_core PUBLIC
    include
    ../sentinel_wfp/include
)

add_executable(SentinelService
    src/win_service_main.c
)
target_include_directories(SentinelService PRIVATE ../sentinel_minifilter/include)
target_link_libraries(SentinelService PRIVATE sentinel_service_core)
if(WIN32)
    target_link_libraries(SentinelService PRIVATE advapi32 fltlib)
endif()

enable_testing()
add_executable(test_service_protocol
    tests/test_service_protocol.c
)
target_link_libraries(test_service_protocol PRIVATE sentinel_service_core)
add_test(NAME ServiceProtocolTests COMMAND test_service_protocol)
