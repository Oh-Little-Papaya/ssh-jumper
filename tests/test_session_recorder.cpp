/**
 * @file test_session_recorder.cpp
 * @brief SessionRecorder 单元测试 - 路径白名单过滤、录制文件创建与文件头格式
 */

#include "test_framework.h"
#include "../include/session_recorder.h"

#include <cstring>
#include <fstream>
#include <vector>

using namespace sshjump;

namespace {

// 读取整个文件内容
std::vector<char> readFileBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<char>(std::istreambuf_iterator<char>(in),
                             std::istreambuf_iterator<char>());
}

// 以下解析辅助按录制文件的小端原生布局读取（写入端同样是原生序，见 session_recorder.cpp）
uint16_t parseU16(const std::vector<char>& buf, size_t& off) {
    uint16_t v = 0;
    std::memcpy(&v, buf.data() + off, sizeof(v));
    off += sizeof(v);
    return v;
}

uint32_t parseU32(const std::vector<char>& buf, size_t& off) {
    uint32_t v = 0;
    std::memcpy(&v, buf.data() + off, sizeof(v));
    off += sizeof(v);
    return v;
}

uint64_t parseU64(const std::vector<char>& buf, size_t& off) {
    uint64_t v = 0;
    std::memcpy(&v, buf.data() + off, sizeof(v));
    off += sizeof(v);
    return v;
}

std::string parseString(const std::vector<char>& buf, size_t& off) {
    const uint16_t len = parseU16(buf, off);
    std::string s(buf.data() + off, buf.data() + off + len);
    off += len;
    return s;
}

// 解析文件头，返回各字段；调用方需保证 buf 至少包含完整头部
struct HeaderFields {
    uint16_t version = 0;
    std::string sessionId;
    std::string username;
    std::string assetId;
    std::string hostname;
    uint64_t timestamp = 0;
    size_t headerSize = 0;
};

HeaderFields parseHeader(const std::vector<char>& buf) {
    HeaderFields h;
    size_t off = 0;
    // Magic 已由调用方校验
    off = 4;
    h.version = parseU16(buf, off);
    h.sessionId = parseString(buf, off);
    h.username = parseString(buf, off);
    h.assetId = parseString(buf, off);
    h.hostname = parseString(buf, off);
    h.timestamp = parseU64(buf, off);
    h.headerSize = off;
    return h;
}

} // namespace

// ============================================
// SessionRecorder 测试
// ============================================
TEST(recorder_creates_file_with_expected_layout, "会话录制") {
    TempDirectory tempDir;

    SessionRecorder recorder;
    ASSERT_TRUE(recorder.startRecording(tempDir.path(), "alice", "web-01", "host-1"));
    ASSERT_TRUE(recorder.isRecording());
    ASSERT_FALSE(recorder.getSessionId().empty());

    // 文件路径布局: {sessionPath}/{username}/{timestamp}_{assetId}.rec
    const std::string& path = recorder.getRecordFilePath();
    ASSERT_EQ(0, path.find(tempDir.path() + "/alice/"));
    ASSERT_TRUE(path.size() > 4 && path.compare(path.size() - 4, 4, ".rec") == 0);
    ASSERT_TRUE(path.find("web-01") != std::string::npos);

    // 文件在 startRecording 后即已创建（含文件头）
    ASSERT_TRUE(fs::exists(path));
    ASSERT_TRUE(fs::file_size(path) > 0);

    recorder.stopRecording();
    ASSERT_FALSE(recorder.isRecording());
    return true;
}

TEST(recorder_sanitizes_path_traversal, "会话录制") {
    TempDirectory tempDir;

    SessionRecorder recorder;
    // 用户名/资产ID 含路径穿越字符，应被白名单过滤为安全组件
    ASSERT_TRUE(recorder.startRecording(tempDir.path(), "../../etc", "../evil", "host"));

    const std::string& path = recorder.getRecordFilePath();
    // 过滤后的路径不允许出现 ".." 或穿越到会话目录之外
    ASSERT_TRUE(path.find("..") == std::string::npos);
    ASSERT_EQ(0, path.find(tempDir.path() + "/"));
    ASSERT_TRUE(fs::exists(path));

    recorder.stopRecording();

    // 确认没有在临时目录之外产生文件
    ASSERT_FALSE(fs::exists("/etc/evil.rec"));
    return true;
}

TEST(recorder_empty_username_falls_back_to_anonymous, "会话录制") {
    TempDirectory tempDir;

    SessionRecorder recorder;
    ASSERT_TRUE(recorder.startRecording(tempDir.path(), "", "asset-1", "host"));

    const std::string& path = recorder.getRecordFilePath();
    ASSERT_TRUE(path.find("/anonymous/") != std::string::npos);
    ASSERT_TRUE(fs::exists(path));

    recorder.stopRecording();
    return true;
}

TEST(recorder_header_format, "会话录制") {
    TempDirectory tempDir;

    std::string path;
    std::string sessionId;
    {
        SessionRecorder recorder;
        ASSERT_TRUE(recorder.startRecording(tempDir.path(), "bob", "asset-1", "host-1"));
        path = recorder.getRecordFilePath();
        sessionId = recorder.getSessionId();
        recorder.stopRecording();
    }

    const std::vector<char> buf = readFileBytes(path);
    // 最小头部长度: magic(4) + version(2) + 4*(len2) + timestamp(8)
    ASSERT_TRUE(buf.size() >= 4 + 2 + 8 + 8);

    // Magic
    ASSERT_EQ(0, std::memcmp(buf.data(), "SREC", 4));

    const HeaderFields h = parseHeader(buf);
    ASSERT_EQ(1, h.version);
    ASSERT_EQ(sessionId, h.sessionId);
    ASSERT_EQ(std::string("bob"), h.username);
    ASSERT_EQ(std::string("asset-1"), h.assetId);
    ASSERT_EQ(std::string("host-1"), h.hostname);
    // 录制开始的墙钟毫秒时间戳，必然大于 0
    ASSERT_TRUE(h.timestamp > 0);
    // 本用例未写入任何数据记录，文件应只包含头部
    ASSERT_EQ(buf.size(), h.headerSize);
    return true;
}

TEST(recorder_writes_data_records, "会话录制") {
    TempDirectory tempDir;

    std::string path;
    size_t recordedSize = 0;
    {
        SessionRecorder recorder;
        ASSERT_TRUE(recorder.startRecording(tempDir.path(), "carol", "db-01", "db-host"));
        path = recorder.getRecordFilePath();

        const char input[] = "abc";
        const char output[] = "defg";
        recorder.record(SessionRecorder::Direction::USER_INPUT, input, 3);
        recorder.record(SessionRecorder::Direction::SERVER_OUTPUT, output, 4);

        // 每条记录开销: 时间偏移(4) + 方向(1) + 长度(4)
        recordedSize = (4 + 1 + 4 + 3) + (4 + 1 + 4 + 4);
        ASSERT_EQ(recordedSize, recorder.getRecordedSize());
        recorder.stopRecording();
    }

    const std::vector<char> buf = readFileBytes(path);
    const HeaderFields h = parseHeader(buf);
    ASSERT_EQ(buf.size(), h.headerSize + recordedSize);

    size_t off = h.headerSize;

    // 第一条记录: 用户输入 "abc"
    const uint32_t ts1 = parseU32(buf, off);
    ASSERT_EQ(0, buf[off]);  // 方向 0 = 用户输入
    off += 1;
    ASSERT_EQ(3, parseU32(buf, off));
    ASSERT_EQ(0, std::memcmp(buf.data() + off, "abc", 3));
    off += 3;

    // 第二条记录: 服务器输出 "defg"，时间偏移不小于第一条
    const uint32_t ts2 = parseU32(buf, off);
    ASSERT_TRUE(ts2 >= ts1);
    ASSERT_EQ(1, buf[off]);  // 方向 1 = 服务器输出
    off += 1;
    ASSERT_EQ(4, parseU32(buf, off));
    ASSERT_EQ(0, std::memcmp(buf.data() + off, "defg", 4));
    off += 4;

    ASSERT_EQ(buf.size(), off);
    return true;
}

TEST(recorder_double_start_fails, "会话录制") {
    TempDirectory tempDir;

    SessionRecorder recorder;
    ASSERT_TRUE(recorder.startRecording(tempDir.path(), "dave", "web-02", "host"));
    // 录制中重复启动应被拒绝
    ASSERT_FALSE(recorder.startRecording(tempDir.path(), "dave", "web-02", "host"));
    ASSERT_TRUE(recorder.isRecording());

    recorder.stopRecording();
    return true;
}

TEST(recorder_record_without_start_is_noop, "会话录制") {
    TempDirectory tempDir;

    SessionRecorder recorder;
    ASSERT_FALSE(recorder.isRecording());
    // 未开始录制时 record 应安全忽略
    recorder.record(SessionRecorder::Direction::USER_INPUT, "x", 1);
    ASSERT_EQ(0, recorder.getRecordedSize());

    // 空数据也应安全忽略
    ASSERT_TRUE(recorder.startRecording(tempDir.path(), "erin", "web-03", "host"));
    recorder.record(SessionRecorder::Direction::USER_INPUT, nullptr, 10);
    recorder.record(SessionRecorder::Direction::USER_INPUT, "x", 0);
    ASSERT_EQ(0, recorder.getRecordedSize());
    recorder.stopRecording();
    return true;
}
