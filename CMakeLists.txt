cmake_minimum_required(VERSION 3.16)
project(crowbar VERSION 5.0.0
        DESCRIPTION "Standalone offensive-security credential attack platform"
        LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
option(BUILD_SHARED_LIBS "Build Crowbar libraries as shared libraries" OFF)

include(CTest)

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

option(CROWBAR_ENABLE_NATIVE_RDP "Build the native FreeRDP adapter when available" ON)
option(CROWBAR_FETCH_FREERDP "Fetch pinned FreeRDP 3.34.1 when no development package is found" OFF)
set(CROWBAR_FREERDP_ENABLED OFF)
if(CROWBAR_ENABLE_NATIVE_RDP)
    find_package(WinPR 3.20.1 CONFIG QUIET)
    find_package(FreeRDP 3.20.1 CONFIG QUIET)
    if(TARGET freerdp AND TARGET winpr)
        set(CROWBAR_FREERDP_TARGET freerdp winpr)
    else()
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(CROWBAR_FREERDP QUIET IMPORTED_TARGET
                              freerdp3>=3.20.1 winpr3>=3.20.1)
            if(TARGET PkgConfig::CROWBAR_FREERDP)
                set(CROWBAR_FREERDP_TARGET PkgConfig::CROWBAR_FREERDP)
            endif()
        endif()
    endif()

    if("${CROWBAR_FREERDP_TARGET}" STREQUAL "" AND CROWBAR_FETCH_FREERDP)
        include(FetchContent)
        set(CROWBAR_SAVED_BUILD_TESTING ${BUILD_TESTING})
        set(CROWBAR_SAVED_BUILD_SHARED_LIBS ${BUILD_SHARED_LIBS})
        set(BUILD_TESTING OFF CACHE BOOL "Disable upstream tests" FORCE)
        set(WITH_CLIENT_COMMON OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_CLIENT OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_SERVER OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_CHANNELS OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_SAMPLE OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_MANPAGES OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_FFMPEG OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_SWSCALE OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_X11 OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_WAYLAND OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_ALSA OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_PULSE OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_OSS OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_SNDIO OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_AAD OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_SMARTCARD_EMULATE OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_CUPS OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_PCSC OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_UNICODE_BUILTIN ON CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_CLANG_FORMAT OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        set(WITH_CCACHE OFF CACHE BOOL "Minimal Crowbar FreeRDP build" FORCE)
        FetchContent_Declare(crowbar_freerdp
            GIT_REPOSITORY https://github.com/FreeRDP/FreeRDP.git
            GIT_TAG 3.34.1
            GIT_SHALLOW TRUE
            GIT_SUBMODULES ""
        )
        # Populate explicitly so upstream install rules stay excluded from Crowbar's package.
        if(POLICY CMP0169)
            cmake_policy(SET CMP0169 OLD)
        endif()
        FetchContent_GetProperties(crowbar_freerdp)
        if(NOT crowbar_freerdp_POPULATED)
            FetchContent_Populate(crowbar_freerdp)
        endif()
        add_subdirectory(${crowbar_freerdp_SOURCE_DIR} ${crowbar_freerdp_BINARY_DIR} EXCLUDE_FROM_ALL)
        set(BUILD_TESTING ${CROWBAR_SAVED_BUILD_TESTING} CACHE BOOL "Restore Crowbar tests" FORCE)
        set(BUILD_SHARED_LIBS ${CROWBAR_SAVED_BUILD_SHARED_LIBS} CACHE BOOL "Restore Crowbar library type" FORCE)
        set(CROWBAR_FREERDP_TARGET freerdp winpr)
        set(CROWBAR_FREERDP_INCLUDE_DIRS
            ${crowbar_freerdp_SOURCE_DIR}/include
            ${crowbar_freerdp_BINARY_DIR}/include
            ${crowbar_freerdp_SOURCE_DIR}/winpr/include
            ${crowbar_freerdp_BINARY_DIR}/winpr/include
        )
    endif()

    if(NOT "${CROWBAR_FREERDP_TARGET}" STREQUAL "")
        set(CROWBAR_FREERDP_ENABLED ON)
        target_sources(crowbar_engines PRIVATE src/engines/freerdp_engine.cpp)
        target_include_directories(crowbar_engines SYSTEM PRIVATE ${CROWBAR_FREERDP_INCLUDE_DIRS})
        target_compile_definitions(crowbar_engines PRIVATE CROWBAR_WITH_FREERDP=1)
        target_link_libraries(crowbar_engines PRIVATE ${CROWBAR_FREERDP_TARGET})
        message(STATUS "Native RDP engine enabled")
    else()
        message(STATUS "FreeRDP development files not found; native RDP remains an unavailable scaffold")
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
    target_link_libraries(crowbar PRIVATE crowbar_core crowbar_engines Threads::Threads)
    crowbar_enable_warnings(crowbar)
endif()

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
                set(CROWBAR_NATIVE_CLI_ARGUMENT "")
                if(CROWBAR_BUILD_LEGACY_CLI)
                    set(CROWBAR_NATIVE_CLI_ARGUMENT $<TARGET_FILE:crowbar>)
                endif()
                add_test(NAME native_ssh_smoke
                    COMMAND ${CROWBAR_BASH_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/tests/native_ssh_smoke.sh
                            $<TARGET_FILE:crowbar_native_ssh_probe>
                            ${CROWBAR_SSHD_EXECUTABLE}
                            ${CROWBAR_SSH_KEYGEN_EXECUTABLE}
                            ${CROWBAR_PYTHON3_EXECUTABLE}
                            ${CROWBAR_NATIVE_CLI_ARGUMENT})
                set_tests_properties(native_ssh_smoke PROPERTIES TIMEOUT 30)
            endif()
        endif()
    endif()

    if(CROWBAR_FREERDP_ENABLED)
        add_executable(crowbar_native_rdp_tests tests/native_rdp_tests.cpp)
        target_include_directories(crowbar_native_rdp_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/engines)
        target_include_directories(crowbar_native_rdp_tests SYSTEM PRIVATE ${CROWBAR_FREERDP_INCLUDE_DIRS})
        target_link_libraries(crowbar_native_rdp_tests PRIVATE crowbar_engines ${CROWBAR_FREERDP_TARGET})
        crowbar_enable_warnings(crowbar_native_rdp_tests)
        add_test(NAME native_rdp_tests COMMAND crowbar_native_rdp_tests)
    endif()

    if(CROWBAR_BUILD_LEGACY_CLI)
        find_program(BASH_EXECUTABLE bash REQUIRED)
        add_test(NAME cli_smoke
            COMMAND ${BASH_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_smoke.sh
                    $<TARGET_FILE:crowbar>)
        set_tests_properties(cli_smoke PROPERTIES TIMEOUT 30)
    endif()
endif()

if(CROWBAR_BUILD_LEGACY_CLI)
    install(TARGETS crowbar RUNTIME DESTINATION bin)
endif()
