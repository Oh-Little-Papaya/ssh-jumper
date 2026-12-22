/**
 * @file session_recorder.cpp
 * @brief 会话录制器实现
 */

#include "session_recorder.h"

#include <sys/stat.h>
#include <filesystem>
#include <fcntl.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <iomanip>

namespace sshjump {

namespace {

// 把 username / assetId 这类会进入文件路径的字段做白名单过滤，
// 阻止通过用户名或 agentId 构造 ../ 进行路径穿越。
std::string sanitizePathComponent(const std::string& value) {
  std::string out;
  out.reserve(value.size());
  for (char ch : value) {
    if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '-' ||
        ch == '_') {
      out.push_back(ch);
    } else {
      out.push_back('_');
    }
  }
  return out.empty() ? "anonymous" : out;
}

}  // namespace

SessionRecorder::SessionRecorder() : recording_(false), recordedSize_(0) {}

SessionRecorder::~SessionRecorder() { stopRecording(); }

bool SessionRecorder::startRecording(const std::string& sessionPath,
                                     const std::string& username,
                                     const std::string& assetId,
                                     const std::string& hostname) {
  std::lock_guard<std::mutex> lock(mutex_);

  if (recording_) {
    return false;
  }

  username_ = sanitizePathComponent(username);
  assetId_ = sanitizePathComponent(assetId);
  hostname_ = sanitizePathComponent(hostname);
  sessionId_ = generateUUID();
  startTime_ = std::chrono::steady_clock::now();
  startWallTime_ = std::chrono::system_clock::now();

  if (sessionPath.empty()) return false;
  std::error_code error;
  std::filesystem::create_directories(sessionPath, error);
  if (error) return false;
  const std::string userDir = sessionPath + "/" + username_;
  if (mkdir(userDir.c_str(), 0700) != 0 && errno != EEXIST) return false;
  const int dir = open(userDir.c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
  if (dir < 0) return false;
  struct stat st{};
  if (fstat(dir, &st) || st.st_uid != geteuid() || fchmod(dir, 0700)) {
    close(dir);
    return false;
  }

  auto time = std::chrono::system_clock::to_time_t(startWallTime_);
  struct tm tm_result;
  localtime_r(&time, &tm_result);

  char timeStr[32];
  strftime(timeStr, sizeof(timeStr), "%Y%m%d_%H%M%S", &tm_result);

  const std::string filename = std::string(timeStr) + "_" + assetId_ + "_" + sessionId_ + ".rec";
  recordFilePath_ = userDir + "/" + filename;
  const int fd = openat(dir, filename.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  close(dir);
  if (fd < 0) return false;
  recordFile_ = fdopen(fd, "wb");
  if (!recordFile_) {
    close(fd);
    return false;
  }
  writeHeader();
  if (!commitRecord()) return false;
  recording_ = true;
  recordedSize_ = 0;

  LOG_INFO("Session recording started: " + sessionId_ + " -> " +
           recordFilePath_);
  return true;
}

void SessionRecorder::stopRecording() {
  std::lock_guard<std::mutex> lock(mutex_);

  if (!recordFile_) return;
  recording_ = false;
  if (std::fclose(recordFile_)) LOG_ERROR("Failed to close recording: " + sessionId_);
  recordFile_ = nullptr;

  LOG_INFO("Session recording stopped: " + sessionId_ +
           ", recorded: " + std::to_string(recordedSize_) + " bytes");
}

void SessionRecorder::record(Direction direction, const char* data,
                             size_t len) {
  if (!recording_ || !data || len == 0) {
    return;
  }

  std::lock_guard<std::mutex> lock(mutex_);

  if (!recording_ || !recordFile_) {
    return;
  }

  writeRecord(direction, data, len);
  commitRecord();
}

void SessionRecorder::writeHeader() {
  // 文件头格式:
  // Magic (4 bytes): "SREC"
  // Version (2 bytes): 0x0001
  // Session ID length (2 bytes)
  // Session ID (variable)
  // Username length (2 bytes)
  // Username (variable)
  // Asset ID length (2 bytes)
  // Asset ID (variable)
  // Hostname length (2 bytes)
  // Hostname (variable)
  // Start timestamp (8 bytes)

  // Magic
  writeBytes("SREC", 4);

  // Version
  uint16_t version = 1;
  writeBytes(reinterpret_cast<const char*>(&version), sizeof(version));

  // Session ID
  uint16_t len = static_cast<uint16_t>(sessionId_.length());
  writeBytes(reinterpret_cast<const char*>(&len), sizeof(len));
  writeBytes(sessionId_.c_str(), len);

  // Username
  len = static_cast<uint16_t>(username_.length());
  writeBytes(reinterpret_cast<const char*>(&len), sizeof(len));
  writeBytes(username_.c_str(), len);

  // Asset ID
  len = static_cast<uint16_t>(assetId_.length());
  writeBytes(reinterpret_cast<const char*>(&len), sizeof(len));
  writeBytes(assetId_.c_str(), len);

  // Hostname
  len = static_cast<uint16_t>(hostname_.length());
  writeBytes(reinterpret_cast<const char*>(&len), sizeof(len));
  writeBytes(hostname_.c_str(), len);

  // Start timestamp (milliseconds since UNIX epoch, wall clock)
  auto epoch = startWallTime_.time_since_epoch();
  uint64_t timestamp =
      std::chrono::duration_cast<std::chrono::milliseconds>(epoch).count();
  writeBytes(reinterpret_cast<const char*>(&timestamp),
                    sizeof(timestamp));

}

void SessionRecorder::writeRecord(Direction direction, const char* data,
                                  size_t len) {
  // 记录格式:
  // Timestamp offset (4 bytes): milliseconds since recording start
  // Direction (1 byte): 0 = user input, 1 = server output
  // Data length (4 bytes)
  // Data (variable)

  // 计算时间偏移
  auto now = std::chrono::steady_clock::now();
  auto elapsed =
      std::chrono::duration_cast<std::chrono::milliseconds>(now - startTime_)
          .count();
  uint32_t timestampOffset = static_cast<uint32_t>(elapsed);

  // 写入时间偏移
  writeBytes(reinterpret_cast<const char*>(&timestampOffset),
                    sizeof(timestampOffset));

  // 写入方向
  uint8_t dir = static_cast<uint8_t>(direction);
  writeBytes(reinterpret_cast<const char*>(&dir), sizeof(dir));

  // 写入数据长度
  uint32_t dataLen = static_cast<uint32_t>(len);
  writeBytes(reinterpret_cast<const char*>(&dataLen), sizeof(dataLen));

  // 写入数据
  writeBytes(data, len);

  recordedSize_ +=
      sizeof(timestampOffset) + sizeof(dir) + sizeof(dataLen) + len;

}

void SessionRecorder::writeBytes(const char* data, size_t size) {
  std::fwrite(data, 1, size, recordFile_);
}

bool SessionRecorder::commitRecord() {
  if (std::fflush(recordFile_) == 0 && !std::ferror(recordFile_)) return true;
  LOG_ERROR("Failed to write recording: " + sessionId_);
  recording_ = false;
  std::fclose(recordFile_);
  recordFile_ = nullptr;
  return false;
}

}  // namespace sshjump
