cmake_minimum_required(VERSION 3.16)
project(sentinel_minifilter_contracts C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Werror -pedantic)
endif()

add_library(sentinel_minifilter_host STATIC
    src/minifilter.c
)
target_include_directories(sentinel_minifilter_host PUBLIC include)

enable_testing()
add_executable(test_minifilter_contract
    tests/test_minifilter_contract.c
)
target_include_directories(test_minifilter_contract PRIVATE include)
add_test(NAME MinifilterContractTests COMMAND test_minifilter_contract)
