cmake_minimum_required(VERSION 3.16)
project(crowbar VERSION 5.0.0 LANGUAGES CXX)
find_package(Threads REQUIRED)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(crowbar_core src/core.cpp)
target_include_directories(crowbar_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(crowbar_core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(crowbar src/main.cpp)
target_link_libraries(crowbar PRIVATE crowbar_core Threads::Threads)
target_compile_options(crowbar PRIVATE -Wall -Wextra -Wpedantic)

include(CTest)
if(BUILD_TESTING)
    add_executable(crowbar_core_tests tests/core_tests.cpp)
    target_link_libraries(crowbar_core_tests PRIVATE crowbar_core)
    target_compile_options(crowbar_core_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME core_tests COMMAND crowbar_core_tests)

    find_program(BASH_EXECUTABLE bash REQUIRED)
    add_test(NAME cli_smoke
        COMMAND ${BASH_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_smoke.sh
                $<TARGET_FILE:crowbar>)
endif()

install(TARGETS crowbar RUNTIME DESTINATION bin)
