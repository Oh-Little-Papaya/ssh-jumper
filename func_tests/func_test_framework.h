/**
 * @file func_test_framework.h
 * @brief Catch2 兼容层 + 功能测试辅助工具
 */

#ifndef FUNC_TEST_FRAMEWORK_H
#define FUNC_TEST_FRAMEWORK_H

#include "catch2/catch.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <future>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

// 超时清理回调（测试入口可注册，用于在超时后终止子进程）
inline std::function<void()> g_timeoutCleanup;
inline void setFuncTestTimeoutCleanup(std::function<void()> cleanup) {
    g_timeoutCleanup = std::move(cleanup);
}

// 在独立线程中运行测试函数，并施加超时
inline void runTestWithTimeout(std::function<void()> fn, int timeoutSeconds) {
    auto future = std::async(std::launch::async, [fn]() {
        try {
            fn();
        } catch (const std::exception& e) {
            FAIL("Test threw exception: " << e.what());
        } catch (...) {
            FAIL("Test threw unknown exception");
        }
    });

    if (future.wait_for(std::chrono::seconds(timeoutSeconds)) == std::future_status::timeout) {
        if (g_timeoutCleanup) {
            g_timeoutCleanup();
        }
        // 给清理一点时间后结束等待
        future.wait_for(std::chrono::seconds(5));
        FAIL("Test timed out after " << timeoutSeconds << " seconds");
    }
    future.get();
}

// 断言宏（映射到 Catch2 REQUIRE）
#define FUNC_ASSERT_TRUE(expr) REQUIRE((expr))
#define FUNC_ASSERT_FALSE(expr) REQUIRE_FALSE((expr))
#define FUNC_ASSERT_EQ(expected, actual) REQUIRE(((expected) == (actual)))
#define FUNC_ASSERT_NE(expected, actual) REQUIRE(((expected) != (actual)))
#define FUNC_ASSERT_NULL(ptr) REQUIRE_FALSE((ptr))
#define FUNC_ASSERT_NOT_NULL(ptr) REQUIRE((ptr))

// 功能测试注册宏（带超时）
// category 作为测试名前缀，避免 Catch2 对 tag 首字符的限制
#define FUNC_TEST_WITH_TIMEOUT(name, category, timeout_sec) \
    void func_test_##name();                                \
    TEST_CASE(category "/" #name)                           \
    {                                                       \
        runTestWithTimeout([]() { func_test_##name(); }, timeout_sec); \
    }                                                       \
    void func_test_##name()

#define FUNC_TEST(name, category) FUNC_TEST_WITH_TIMEOUT(name, category, 30)

#endif  // FUNC_TEST_FRAMEWORK_H
