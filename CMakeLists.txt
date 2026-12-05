cmake_minimum_required(VERSION 3.16)
project(crowbar VERSION 5.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

function(crowbar_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive-)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

add_library(crowbar_core src/core.cpp)
target_include_directories(crowbar_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
crowbar_enable_warnings(crowbar_core)

add_library(crowbar_engines
    src/engine.cpp
    src/engines/openvpn_engine.cpp
    src/engines/rdp_engine.cpp
    src/engines/registry.cpp
    src/engines/ssh_engine.cpp
)
target_include_directories(crowbar_engines PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
crowbar_enable_warnings(crowbar_engines)

if(WIN32)
    set(CROWBAR_LEGACY_CLI_DEFAULT OFF)
else()
    set(CROWBAR_LEGACY_CLI_DEFAULT ON)
endif()
option(CROWBAR_BUILD_LEGACY_CLI "Build the POSIX process-driven CLI" ${CROWBAR_LEGACY_CLI_DEFAULT})

if(CROWBAR_BUILD_LEGACY_CLI)
    if(WIN32)
        message(FATAL_ERROR "The legacy CLI uses POSIX process APIs; build the portable libraries instead")
    endif()
    find_package(Threads REQUIRED)
    add_executable(crowbar src/main.cpp)
    target_link_libraries(crowbar PRIVATE crowbar_core Threads::Threads)
    crowbar_enable_warnings(crowbar)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(crowbar_core_tests tests/core_tests.cpp)
    target_link_libraries(crowbar_core_tests PRIVATE crowbar_core)
    crowbar_enable_warnings(crowbar_core_tests)
    add_test(NAME core_tests COMMAND crowbar_core_tests)

    add_executable(crowbar_engine_tests tests/engine_tests.cpp)
    target_link_libraries(crowbar_engine_tests PRIVATE crowbar_engines)
    crowbar_enable_warnings(crowbar_engine_tests)
    add_test(NAME engine_tests COMMAND crowbar_engine_tests)

    if(CROWBAR_BUILD_LEGACY_CLI)
        find_program(BASH_EXECUTABLE bash REQUIRED)
        add_test(NAME cli_smoke
            COMMAND ${BASH_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_smoke.sh
                    $<TARGET_FILE:crowbar>)
    endif()
endif()

if(CROWBAR_BUILD_LEGACY_CLI)
    install(TARGETS crowbar RUNTIME DESTINATION bin)
endif()
