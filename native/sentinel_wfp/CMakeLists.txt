cmake_minimum_required(VERSION 3.16)
project(sentinel_wfp_contracts C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Werror -pedantic)
endif()

add_library(sentinel_wfp_host STATIC
    src/wfp_callout.c
)
target_include_directories(sentinel_wfp_host PUBLIC include)

enable_testing()
add_executable(test_wfp_contracts
    tests/test_wfp_contracts.c
)
target_include_directories(test_wfp_contracts PRIVATE include)
target_link_libraries(test_wfp_contracts PRIVATE sentinel_wfp_host)
add_test(NAME WfpContractTests COMMAND test_wfp_contracts)
