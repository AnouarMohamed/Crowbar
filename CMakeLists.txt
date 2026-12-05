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

option(CROWBAR_ENABLE_NATIVE_SSH "Build the native libssh adapter when available" ON)
set(CROWBAR_LIBSSH_ENABLED OFF)
if(CROWBAR_ENABLE_NATIVE_SSH)
    find_package(libssh 0.11.5 CONFIG QUIET)
    if(TARGET ssh)
        set(CROWBAR_LIBSSH_TARGET ssh)
    else()
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(CROWBAR_LIBSSH QUIET IMPORTED_TARGET libssh>=0.11.5)
            if(TARGET PkgConfig::CROWBAR_LIBSSH)
                set(CROWBAR_LIBSSH_TARGET PkgConfig::CROWBAR_LIBSSH)
            endif()
        endif()
    endif()

    if(CROWBAR_LIBSSH_TARGET)
        set(CROWBAR_LIBSSH_ENABLED ON)
        target_sources(crowbar_engines PRIVATE src/engines/libssh_engine.cpp)
        target_compile_definitions(crowbar_engines PRIVATE CROWBAR_WITH_LIBSSH=1)
        target_link_libraries(crowbar_engines PRIVATE ${CROWBAR_LIBSSH_TARGET})
        message(STATUS "Native SSH engine enabled with ${CROWBAR_LIBSSH_TARGET}")
    else()
        message(STATUS "libssh 0.11.5+ not found; native SSH remains an unavailable scaffold")
    endif()
endif()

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

    if(CROWBAR_LIBSSH_ENABLED)
        add_executable(crowbar_native_ssh_probe tests/native_ssh_probe.cpp)
        target_link_libraries(crowbar_native_ssh_probe PRIVATE crowbar_engines)
        crowbar_enable_warnings(crowbar_native_ssh_probe)

        if(NOT WIN32)
            find_program(CROWBAR_BASH_EXECUTABLE bash)
            find_program(CROWBAR_SSHD_EXECUTABLE sshd)
            find_program(CROWBAR_SSH_KEYGEN_EXECUTABLE ssh-keygen)
            find_program(CROWBAR_PYTHON3_EXECUTABLE python3)
            if(CROWBAR_BASH_EXECUTABLE AND CROWBAR_SSHD_EXECUTABLE AND
               CROWBAR_SSH_KEYGEN_EXECUTABLE AND CROWBAR_PYTHON3_EXECUTABLE)
                add_test(NAME native_ssh_smoke
                    COMMAND ${CROWBAR_BASH_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/tests/native_ssh_smoke.sh
                            $<TARGET_FILE:crowbar_native_ssh_probe>
                            ${CROWBAR_SSHD_EXECUTABLE}
                            ${CROWBAR_SSH_KEYGEN_EXECUTABLE}
                            ${CROWBAR_PYTHON3_EXECUTABLE})
                set_tests_properties(native_ssh_smoke PROPERTIES TIMEOUT 30)
            endif()
        endif()
    endif()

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
