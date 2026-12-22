cmake_minimum_required(VERSION 3.16)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Try to derive the project version from git tags; fall back to 2.0.0.
find_package(Git QUIET)
set(SSHJUMP_DEFAULT_VERSION "2.0.0")
set(SSHJUMP_PROJECT_VERSION "${SSHJUMP_DEFAULT_VERSION}")
if(GIT_FOUND)
    execute_process(
        COMMAND ${GIT_EXECUTABLE} describe --tags --always
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        OUTPUT_VARIABLE GIT_DESCRIBE_OUTPUT
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
    )
    if(GIT_DESCRIBE_OUTPUT)
        string(REGEX MATCH "^v?[0-9]+(\\.[0-9]+)*" GIT_VERSION_CANDIDATE "${GIT_DESCRIBE_OUTPUT}")
        if(GIT_VERSION_CANDIDATE)
            string(REGEX REPLACE "^v" "" SSHJUMP_PROJECT_VERSION "${GIT_VERSION_CANDIDATE}")
            message(STATUS "Using version from git: ${SSHJUMP_PROJECT_VERSION}")
        else()
            message(STATUS "Git describe returned '${GIT_DESCRIBE_OUTPUT}', not a version-like string; using ${SSHJUMP_DEFAULT_VERSION}")
        endif()
    else()
        message(STATUS "No git version available; using ${SSHJUMP_DEFAULT_VERSION}")
    endif()
else()
    message(STATUS "Git not found; using project version ${SSHJUMP_DEFAULT_VERSION}")
endif()

project(ssh_jump_server VERSION ${SSHJUMP_PROJECT_VERSION} LANGUAGES CXX)

# C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Default to RelWithDebInfo for single-config generators when no build type is given.
get_property(SSHJUMP_IS_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT SSHJUMP_IS_MULTI_CONFIG AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
    message(STATUS "CMAKE_BUILD_TYPE not set; defaulting to RelWithDebInfo")
endif()

# Compiler warning flags applied only for GNU/Clang/AppleClang.
add_compile_options(
    "$<$<OR:$<CXX_COMPILER_ID:GNU>,$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>>:-Wall;-Wextra>"
)

# Preserve the original release flags; ASan is no longer forced in Debug.
set(CMAKE_CXX_FLAGS_DEBUG "-g -O0")
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")

# Optional static/dynamic analysis and test options.
option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(ENABLE_TSAN "Enable ThreadSanitizer" OFF)
if(ENABLE_TSAN AND ENABLE_ASAN)
    message(FATAL_ERROR "Use separate build directories for ASan and TSan")
endif()
option(ENABLE_CLANG_TIDY "Run clang-tidy during build" OFF)
option(ALLOW_FETCHCONTENT "Allow downloading missing dependencies" ON)
option(BUILD_TESTING "Build tests" ON)
option(BUILD_BENCHMARKS "Build performance benchmarks" OFF)

# Configure clang-tidy before any targets are created.
if(ENABLE_CLANG_TIDY)
    find_program(CLANG_TIDY_EXE clang-tidy)
    if(CLANG_TIDY_EXE)
        set(CMAKE_CXX_CLANG_TIDY "${CLANG_TIDY_EXE}" "-warnings-as-errors=*")
        message(STATUS "clang-tidy enabled: ${CLANG_TIDY_EXE}")
    else()
        message(STATUS "clang-tidy requested but not found; skipping")
    endif()
endif()

# Dependencies
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)

# libssh: prefer the system package, otherwise fall back to FetchContent.
option(USE_SYSTEM_LIBSSH "Use system installed libssh" ON)

if(USE_SYSTEM_LIBSSH)
    pkg_check_modules(LIBSSH libssh>=0.10.0)
endif()

if(NOT LIBSSH_FOUND)
    if(NOT ALLOW_FETCHCONTENT)
        message(FATAL_ERROR
            "System libssh (>=0.10.0) not found and ALLOW_FETCHCONTENT is OFF. "
            "Install libssh or enable ALLOW_FETCHCONTENT.")
    endif()

    message(STATUS "System libssh not found, will download and build from source")
    include(FetchContent)

    # The source directory can be overridden locally via FETCHCONTENT_SOURCE_DIR_libssh.
    # PATCH_COMMAND: 修复 libssh 0.11.x 在 OpenSSL < 3.0 下 pki_privkey_build_rsa
    # 成功/失败路径均未 BN_CTX_free 的上游泄漏(仅影响 OpenSSL 1.1.1 构建,
    # 0.11.4 仍未修复)。末尾的 "|| git apply -R --check" 使重复 configure 时补丁可幂等跳过。
    FetchContent_Declare(
        libssh
        GIT_REPOSITORY https://gitlab.com/libssh/libssh-mirror.git
        GIT_TAG libssh-0.11.4
        GIT_SHALLOW TRUE
        PATCH_COMMAND git apply ${CMAKE_CURRENT_SOURCE_DIR}/cmake/patches/libssh-0.11.x-bnctx-leak.patch
                      || git apply -R --check ${CMAKE_CURRENT_SOURCE_DIR}/cmake/patches/libssh-0.11.x-bnctx-leak.patch
    )

    # Configure libssh build options.
    set(WITH_SERVER ON CACHE BOOL "Build with server support" FORCE)
    set(WITH_ZLIB OFF CACHE BOOL "Build with zlib support" FORCE)
    set(WITH_SFTP ON CACHE BOOL "Build with SFTP support" FORCE)
    set(WITH_GSSAPI OFF CACHE BOOL "Build with GSSAPI support" FORCE)
    set(WITH_PCAP OFF CACHE BOOL "Build with pcap support" FORCE)
    set(WITH_EXAMPLES OFF CACHE BOOL "Build examples" FORCE)
    set(WITH_TESTS OFF CACHE BOOL "Build tests" FORCE)
    set(WITH_DOC OFF CACHE BOOL "Build documentation" FORCE)

    FetchContent_MakeAvailable(libssh)

    set(LIBSSH_LIBRARIES ssh)
    set(LIBSSH_INCLUDE_DIRS ${libssh_SOURCE_DIR}/include)
    set(LIBSSH_FOUND TRUE)

    message(STATUS "libssh will be built from source")
else()
    message(STATUS "Using system libssh: ${LIBSSH_VERSION}")
endif()

# OpenSSL: 1.1.1 已 EOL,优先使用 >= 3.0;找不到时回退 >= 1.1.1 并显著告警。
find_package(OpenSSL 3.0 QUIET)
if(NOT OpenSSL_FOUND)
    find_package(OpenSSL 1.1.1 REQUIRED)
    message(WARNING
        "OpenSSL ${OPENSSL_VERSION} has reached end-of-life. "
        "Please upgrade to OpenSSL >= 3.0; support for 1.1.1 will be removed "
        "in a future release.")
else()
    message(STATUS "Using OpenSSL ${OPENSSL_VERSION} (>= 3.0)")
endif()

# Folly: default to AUTO (use if available, otherwise disable gracefully).
set(ENABLE_FOLLY "AUTO" CACHE STRING "Enable Folly-based performance optimizations (AUTO/ON/OFF)")
set_property(CACHE ENABLE_FOLLY PROPERTY STRINGS AUTO ON OFF)

set(FOLLY_ENABLED FALSE)
set(FOLLY_USING_TARGET FALSE)
set(FOLLY_TARGET_NAME "")
if(ENABLE_FOLLY STREQUAL "ON" OR ENABLE_FOLLY STREQUAL "AUTO")
    find_package(folly CONFIG QUIET)
    if(folly_FOUND)
        if(TARGET Folly::folly)
            set(FOLLY_TARGET_NAME Folly::folly)
        elseif(TARGET folly::folly)
            set(FOLLY_TARGET_NAME folly::folly)
        endif()

        if(FOLLY_TARGET_NAME)
            set(FOLLY_ENABLED TRUE)
            set(FOLLY_USING_TARGET TRUE)
            message(STATUS "Folly found via CMake package target: ${FOLLY_TARGET_NAME}")
        else()
            message(STATUS "Folly package found but no imported target exported, trying pkg-config")
        endif()
    endif()

    if(NOT FOLLY_ENABLED)
        pkg_check_modules(FOLLY QUIET folly)
        if(FOLLY_FOUND)
            set(FOLLY_ENABLED TRUE)
            message(STATUS "Folly found via pkg-config: ${FOLLY_VERSION}")
        elseif(ENABLE_FOLLY STREQUAL "ON")
            message(FATAL_ERROR "ENABLE_FOLLY=ON requires a usable Folly target or pkg-config package")
        else()
            message(STATUS "Folly not found; Folly-based optimizations disabled")
        endif()
    endif()
endif()

# nlohmann/json: prefer system, fall back to FetchContent.
find_package(nlohmann_json CONFIG QUIET)
if(nlohmann_json_FOUND)
    message(STATUS "Using system nlohmann_json package")
else()
    find_path(NLOHMANN_JSON_INCLUDE_DIR nlohmann/json.hpp)
    if(NLOHMANN_JSON_INCLUDE_DIR)
        add_library(nlohmann_json INTERFACE)
        add_library(nlohmann_json::nlohmann_json ALIAS nlohmann_json)
        target_include_directories(nlohmann_json INTERFACE ${NLOHMANN_JSON_INCLUDE_DIR})
        message(STATUS "Using system nlohmann/json headers from: ${NLOHMANN_JSON_INCLUDE_DIR}")
    else()
        if(NOT ALLOW_FETCHCONTENT)
            message(FATAL_ERROR
                "nlohmann_json not found and ALLOW_FETCHCONTENT is OFF. "
                "Install nlohmann_json or enable ALLOW_FETCHCONTENT.")
        endif()

        include(FetchContent)
        FetchContent_Declare(
            json
            GIT_REPOSITORY https://github.com/nlohmann/json.git
            GIT_TAG v3.11.2
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(json)
        message(STATUS "nlohmann_json will be fetched via FetchContent")
    endif()
endif()

# Security hardening flags for GNU/Clang. Applied at directory scope AFTER all
# FetchContent dependencies above, so only our own targets (below) are affected.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang|AppleClang")
    add_compile_options(-fstack-protector-strong -fPIE)
    add_link_options(-pie -Wl,-z,relro,-znow)
    # -U 先于 -D，避免用户环境已定义 _FORTIFY_SOURCE 时产生重定义警告
    add_compile_options("$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>>:-U_FORTIFY_SOURCE>")
    add_compile_options("$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>>:-D_FORTIFY_SOURCE=2>")
endif()

if(ENABLE_TSAN)
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
    add_link_options(-fsanitize=thread)
endif()

# Common sources
set(COMMON_SOURCES
    src/common.cpp
    src/event_loop.cpp
    src/io_reactor.cpp
    src/thread_pool.cpp
    src/cluster_manager.cpp
    src/agent_client.cpp
    src/cluster_forward.cpp
    src/node_registry.cpp
    src/config_manager.cpp
    src/asset_manager.cpp
    src/interactive_session.cpp
    src/ssh_server.cpp
    src/session_recorder.cpp
    src/tls_transport.cpp
)

# Static library containing the SSH jump server core.
add_library(sshjump_static STATIC ${COMMON_SOURCES})
target_compile_features(sshjump_static PUBLIC cxx_std_17)
target_include_directories(sshjump_static
    PUBLIC
        ${CMAKE_SOURCE_DIR}/include
        ${LIBSSH_INCLUDE_DIRS}
)
if(LIBSSH_LIBRARY_DIRS)
    target_link_directories(sshjump_static PUBLIC ${LIBSSH_LIBRARY_DIRS})
endif()
target_link_libraries(sshjump_static
    PUBLIC
        ${LIBSSH_LIBRARIES}
        OpenSSL::Crypto
        OpenSSL::SSL
        Threads::Threads
        nlohmann_json::nlohmann_json
)
target_compile_definitions(sshjump_static PUBLIC SSHJUMP_VERSION="${PROJECT_VERSION}")

# Minimal node-registry library (avoids pulling in full SSH/Cluster code).
add_library(sshjump_node_registry STATIC src/node_registry.cpp)
target_compile_features(sshjump_node_registry PUBLIC cxx_std_17)
target_include_directories(sshjump_node_registry PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(sshjump_node_registry PUBLIC Threads::Threads)
target_compile_definitions(sshjump_node_registry PRIVATE SSHJUMP_VERSION="${PROJECT_VERSION}")

# Folly support
if(FOLLY_ENABLED)
    target_compile_definitions(sshjump_static PUBLIC SSHJUMP_USE_FOLLY)
    target_compile_definitions(sshjump_node_registry PUBLIC SSHJUMP_USE_FOLLY)
    if(FOLLY_USING_TARGET)
        target_link_libraries(sshjump_static PUBLIC ${FOLLY_TARGET_NAME})
        target_link_libraries(sshjump_node_registry PUBLIC ${FOLLY_TARGET_NAME})
    else()
        if(FOLLY_INCLUDE_DIRS)
            target_include_directories(sshjump_static PUBLIC ${FOLLY_INCLUDE_DIRS})
            target_include_directories(sshjump_node_registry PUBLIC ${FOLLY_INCLUDE_DIRS})
        endif()
        if(FOLLY_LIBRARY_DIRS)
            target_link_directories(sshjump_static PUBLIC ${FOLLY_LIBRARY_DIRS})
            target_link_directories(sshjump_node_registry PUBLIC ${FOLLY_LIBRARY_DIRS})
        endif()
        target_link_libraries(sshjump_static PUBLIC ${FOLLY_LIBRARIES})
        target_link_libraries(sshjump_node_registry PUBLIC ${FOLLY_LIBRARIES})
    endif()
endif()

# Main executables
add_executable(ssh_jump_server src/main.cpp)
target_link_libraries(ssh_jump_server PRIVATE sshjump_static)

add_executable(ssh_jump_agent src/agent_main.cpp)
target_link_libraries(ssh_jump_agent PRIVATE sshjump_static)

add_executable(ssh_jump_user_tool src/user_tool.cpp)
target_include_directories(ssh_jump_user_tool PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(ssh_jump_user_tool PRIVATE OpenSSL::Crypto)
target_compile_definitions(ssh_jump_user_tool PRIVATE SSHJUMP_VERSION="${PROJECT_VERSION}")

add_executable(ssh_jump_node_tool src/node_tool.cpp)
target_link_libraries(ssh_jump_node_tool PRIVATE sshjump_node_registry)

add_executable(ssh_jump_cluster_admin_tool src/cluster_admin_tool.cpp)
target_link_libraries(ssh_jump_cluster_admin_tool PRIVATE sshjump_static)

# AddressSanitizer support (applied to all real build targets).
if(ENABLE_ASAN)
    function(sshjump_add_asan target)
        target_compile_options(${target} PUBLIC -fsanitize=address)
        target_link_options(${target} PUBLIC -fsanitize=address)
    endfunction()

    set(SSHJUMP_ASAN_TARGETS
        sshjump_static
        sshjump_node_registry
        ssh_jump_server
        ssh_jump_agent
        ssh_jump_user_tool
        ssh_jump_node_tool
        ssh_jump_cluster_admin_tool
    )
    foreach(target IN LISTS SSHJUMP_ASAN_TARGETS)
        sshjump_add_asan(${target})
    endforeach()
endif()

# Testing
include(CTest)
enable_testing()

if(BUILD_TESTING)
    # Unit tests (Catch2 v2 single-header vendored under tests/catch2)
    set(UNIT_TEST_SOURCES
        tests/test_main.cpp
        tests/test_runtime.cpp
        tests/test_config.cpp
        tests/test_common.cpp
        tests/test_asset_manager.cpp
        tests/test_cluster_manager.cpp
        tests/test_node_registry.cpp
        tests/test_tls_transport.cpp
        tests/test_event_loop.cpp
        tests/test_session_recorder.cpp
    )

    add_executable(ssh_jump_tests ${UNIT_TEST_SOURCES})
    target_link_libraries(ssh_jump_tests PRIVATE sshjump_static)
    target_include_directories(ssh_jump_tests PRIVATE ${CMAKE_SOURCE_DIR}/tests)
    add_test(NAME UnitTests COMMAND ssh_jump_tests)

    # Functional tests (Catch2 v2 single-header shared with unit tests)
    set(FUNC_TEST_SOURCES
        func_tests/func_test_main.cpp
        func_tests/test_integration.cpp
        func_tests/test_mtls.cpp
        func_tests/test_e2e_ssh.cpp
    )

    add_executable(ssh_jump_func_tests ${FUNC_TEST_SOURCES})
    target_include_directories(ssh_jump_func_tests PRIVATE
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/tests
        ${CMAKE_SOURCE_DIR}/func_tests)
    target_link_libraries(ssh_jump_func_tests PRIVATE Threads::Threads)
    set_target_properties(ssh_jump_func_tests PROPERTIES
        CXX_STANDARD 17
        CXX_STANDARD_REQUIRED ON
    )
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    add_test(NAME SSHSessions COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ssh_sessions.py
        $<TARGET_FILE:ssh_jump_server> $<TARGET_FILE:ssh_jump_cluster_admin_tool>)
    set_tests_properties(SSHSessions PROPERTIES LABELS "functional" TIMEOUT 90 SKIP_RETURN_CODE 77)
    add_test(NAME FunctionalTests COMMAND ssh_jump_func_tests)
    set_tests_properties(FunctionalTests PROPERTIES
        LABELS "functional"
        TIMEOUT 180
    )

    if(ENABLE_ASAN)
        sshjump_add_asan(ssh_jump_tests)
        sshjump_add_asan(ssh_jump_func_tests)
    endif()

    # Performance benchmark (only when explicitly requested).
    if(BUILD_BENCHMARKS)
        add_executable(ssh_jump_load tests/perf/ssh_load.cpp)
        target_link_libraries(ssh_jump_load PRIVATE sshjump_static)
        add_executable(ssh_jump_perf_bench tests/benchmark_forward_executor.cpp)
        target_link_libraries(ssh_jump_perf_bench PRIVATE sshjump_static)
        if(ENABLE_ASAN)
            sshjump_add_asan(ssh_jump_load)
            sshjump_add_asan(ssh_jump_perf_bench)
        endif()
    endif()
endif()

# Install targets
install(TARGETS ssh_jump_server ssh_jump_agent ssh_jump_user_tool
        ssh_jump_node_tool ssh_jump_cluster_admin_tool
    RUNTIME DESTINATION bin
)

install(DIRECTORY include/
    DESTINATION include/sshjump
    FILES_MATCHING PATTERN "*.h"
)

install(DIRECTORY DESTINATION etc/ssh_jump)

# Packaging
set(CPACK_PACKAGE_NAME "ssh-jumper")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "SSH Jump Server")
set(CPACK_PACKAGE_VENDOR "ssh-jumper")
set(CPACK_PACKAGE_CONTACT "maintainer@ssh-jumper.local")
set(CPACK_GENERATOR "TGZ")
if(EXISTS /etc/debian_version)
    list(APPEND CPACK_GENERATOR "DEB")
endif()
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "maintainer@ssh-jumper.local")
include(CPack)

# Configuration summary
message(STATUS "")
message(STATUS "=== SSH Jump Server Build Configuration ===")
message(STATUS "Version: ${PROJECT_VERSION}")
message(STATUS "C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Build Type: ${CMAKE_BUILD_TYPE}")
message(STATUS "Folly Support: ${FOLLY_ENABLED}")
if(LIBSSH_VERSION)
    message(STATUS "libssh: ${LIBSSH_VERSION}")
else()
    message(STATUS "libssh: will be built from source (0.11.3)")
endif()
message(STATUS "Features: Interactive menu, Asset management, JumpServer-style")
message(STATUS "===============================================")
message(STATUS "")
