/**
 * @file test_framework.h
 * @brief Catch2 兼容层 + 单元测试辅助工具
 */

#ifndef TEST_FRAMEWORK_H
#define TEST_FRAMEWORK_H

#include "catch2/catch.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>

namespace fs = std::filesystem;

// RAII 临时目录助手
class TempDirectory {
public:
    TempDirectory() {
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint64_t> dis;

        for (int attempt = 0; attempt < 10; ++attempt) {
            std::stringstream ss;
            ss << "/tmp/sshjump_test_"
               << std::chrono::duration_cast<std::chrono::nanoseconds>(
                      std::chrono::steady_clock::now().time_since_epoch()).count()
               << "_" << dis(gen);
            path_ = ss.str();
            std::error_code ec;
            if (fs::create_directories(path_, ec)) {
                return;
            }
        }
        throw std::runtime_error("Failed to create temporary directory");
    }

    ~TempDirectory() {
        if (!path_.empty()) {
            std::error_code ec;
            fs::remove_all(path_, ec);
        }
    }

    const std::string& path() const { return path_; }

    std::string filePath(const std::string& name) const {
        return (fs::path(path_) / name).string();
    }

    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
    TempDirectory(TempDirectory&&) = delete;
    TempDirectory& operator=(TempDirectory&&) = delete;

private:
    std::string path_;
};

// 断言宏（映射到 Catch2 REQUIRE）
#define ASSERT_TRUE(expr) REQUIRE((expr))
#define ASSERT_FALSE(expr) REQUIRE_FALSE((expr))
#define ASSERT_EQ(expected, actual) REQUIRE(((expected) == (actual)))
#define ASSERT_NE(expected, actual) REQUIRE(((expected) != (actual)))
#define ASSERT_NULL(ptr) REQUIRE_FALSE((ptr))
#define ASSERT_NOT_NULL(ptr) REQUIRE((ptr))

// 测试注册宏（保持原有签名，内部转发到 Catch2 TEST_CASE）
// category 作为测试名前缀，避免 Catch2 对 tag 首字符的限制
#define TEST(name, category)            \
    bool test_##name();                 \
    TEST_CASE(category "/" #name)       \
    {                                   \
        REQUIRE(test_##name());         \
    }                                   \
    bool test_##name()

// 禁用测试：使用 Catch2 隐藏标签 `[.]`
#define TEST_DISABLED(name, category)              \
    bool test_##name();                            \
    TEST_CASE(category "/" #name, "[.]")          \
    {                                              \
        REQUIRE(test_##name());                    \
    }                                              \
    bool test_##name()

#endif  // TEST_FRAMEWORK_H
