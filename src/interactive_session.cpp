/**
 * @file interactive_session.cpp
 * @brief 交互式会话实现 - JumpServer风格
 * 
 * 支持多种接入方式:
 * 1. 直接指定目标: ssh admin@jump.example.com web-server-01
 * 2. 环境变量: JUMP_TARGET=web-server-01 ssh admin@jump.example.com
 * 3. 交互式菜单: ssh admin@jump.example.com
 * 4. 快捷连接: ssh admin@jump.example.com @1 (连接最近访问的第1个)
 */

#include "interactive_session.h"
#include "asset_manager.h"
#include "ssh_server.h"
#include "config_manager.h"
#include "session_recorder.h"
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <charconv>
#include <sys/eventfd.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <sys/stat.h>

#include <nlohmann/json.hpp>

namespace sshjump {

namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

std::string sanitizeRecentAssetFileComponent(const std::string& value) {
    std::string sanitized;
    sanitized.reserve(value.size());
    for (char ch : value) {
        if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '-' || ch == '_') {
            sanitized.push_back(ch);
        } else {
            sanitized.push_back('_');
        }
    }
    return sanitized.empty() ? "anonymous" : sanitized;
}

std::string getServerKeyFingerprintHex(ssh_session session) {
    if (!session) {
        return "";
    }

    ssh_key serverKey = nullptr;
    unsigned char* hash = nullptr;
    size_t hashLen = 0;
    std::string fingerprint;

    if (ssh_get_server_publickey(session, &serverKey) == SSH_OK && serverKey) {
        if (ssh_get_publickey_hash(serverKey, SSH_PUBLICKEY_HASH_SHA256,
                                   &hash, &hashLen) == SSH_OK &&
            hash && hashLen > 0) {
            fingerprint = bytesToHex(hash, hashLen);
        }
    }

    if (hash) {
        ssh_clean_pubkey_hash(&hash);
    }
    if (serverKey) {
        ssh_key_free(serverKey);
    }

    return fingerprint;
}

bool ensureKnownHostsParentDir(const std::string& knownHostsPath) {
    if (knownHostsPath.empty()) {
        return false;
    }

    std::error_code ec;
    const fs::path filePath(knownHostsPath);
    const fs::path parent = filePath.parent_path();
    if (parent.empty()) {
        return true;
    }

    fs::create_directories(parent, ec);
    if (ec) {
        LOG_ERROR("Failed to create known_hosts directory: " + parent.string() +
                  ", err=" + ec.message());
        return false;
    }
    return true;
}

bool verifyOrTrustTargetHostKey(ssh_session session,
                                const std::string& host,
                                int port) {
    if (!session) {
        return false;
    }

    const auto securityConfig = ConfigManager::getInstance().getServerConfig().security;
    static std::mutex enrollmentLock;
    std::unique_lock<std::mutex> lock(enrollmentLock, std::defer_lock);
    if (securityConfig.targetHostKeyTrustOnFirstUse) lock.lock();
    const int knownHostState = ssh_session_is_known_server(session);
    if (knownHostState == SSH_KNOWN_HOSTS_OK) {
        return true;
    }

    const std::string fingerprint = getServerKeyFingerprintHex(session);
    if ((knownHostState == SSH_KNOWN_HOSTS_UNKNOWN ||
         knownHostState == SSH_KNOWN_HOSTS_NOT_FOUND) &&
        securityConfig.targetHostKeyTrustOnFirstUse) {
        if (!ensureKnownHostsParentDir(securityConfig.targetKnownHostsFile)) {
            return false;
        }

        if (ssh_session_update_known_hosts(session) == SSH_OK) {
            chmod(securityConfig.targetKnownHostsFile.c_str(), 0600);
            LOG_INFO("Accepted target host key via TOFU for " + host + ":" +
                     std::to_string(port) +
                     (fingerprint.empty() ? std::string()
                                          : ", sha256_hex=" + fingerprint));
            return true;
        }

        LOG_ERROR("Failed to persist target host key for " + host + ":" +
                  std::to_string(port) + ": " + ssh_get_error(session));
        return false;
    }

    std::string reason;
    switch (knownHostState) {
        case SSH_KNOWN_HOSTS_CHANGED:
            reason = "host key changed";
            break;
        case SSH_KNOWN_HOSTS_OTHER:
            reason = "host key type mismatch";
            break;
        case SSH_KNOWN_HOSTS_NOT_FOUND:
            reason = "known_hosts file not found";
            break;
        case SSH_KNOWN_HOSTS_UNKNOWN:
            reason = "host key unknown";
            break;
        case SSH_KNOWN_HOSTS_ERROR:
        default:
            reason = "known_hosts verification error";
            break;
    }
    LOG_ERROR("Host key verification failed for " + host + ":" +
              std::to_string(port) + " (" + reason + ")" +
              (fingerprint.empty() ? std::string()
                                   : ", sha256_hex=" + fingerprint));
    return false;
}

std::string sanitizeTmuxComponent(const std::string& value) {
    std::string sanitized;
    sanitized.reserve(value.size());
    for (char ch : value) {
        if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '-' || ch == '_') {
            sanitized.push_back(ch);
        } else {
            sanitized.push_back('_');
        }
    }
    return sanitized.empty() ? "unknown" : sanitized;
}

} // namespace

namespace {
using namespace std::chrono_literals;

size_t menuIndex(std::string_view text, size_t count) {
    size_t number = 0;
    if (text.empty()) return count;
    auto end = text.data() + text.size();
    auto parsed = std::from_chars(text.data(), end, number);
    if (parsed.ec != std::errc{} || parsed.ptr != end || !number || number > count) return count;
    return number - 1;
}

std::string lower(std::string value) {
    for (auto& ch : value) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return value;
}

void wipe(std::string& value) {
    if (!value.empty()) OPENSSL_cleanse(value.data(), value.size());
    value.clear();
}
}  // namespace

std::vector<AssetInfo> selectAssets(const std::string& input,
                                    const std::vector<AssetInfo>& assets, bool direct) {
    if (input.empty()) return {};
    const bool byName = input.front() == '=';
    const std::string query = byName ? input.substr(1) : input;
    if (query.empty()) return {};
    if (!byName && !direct && query.find_first_not_of("0123456789") == std::string::npos) {
        const auto i = menuIndex(query, assets.size());
        if (i < assets.size()) return {assets[i]};
        return {};
    }
    std::vector<AssetInfo> result;
    const auto needle = lower(query);
    for (const auto& asset : assets) {
        if ((!byName && query == asset.id) || lower(asset.hostname) == needle)
            result.push_back(asset);
    }
    if (direct || byName || !result.empty()) return result;
    for (const auto& asset : assets) {
        auto host = lower(asset.hostname);
        if (needle[0] == '^' ? host.rfind(needle.substr(1), 0) == 0 :
            needle[0] == '$' ? host.size() >= needle.size() - 1 &&
                                host.compare(host.size() - (needle.size() - 1),
                                             needle.size() - 1, needle.substr(1)) == 0 :
                                host.find(needle) != std::string::npos)
            result.push_back(asset);
    }
    return result;
}

// Only a connected TCP socket crosses threads. Both libssh handles and all
// channel state stay on the accepting reactor shard.
struct InteractiveSession::Dial {
    int event = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    std::atomic<int> fd{-1};
    std::atomic<bool> cancelled{false};
    ~Dial() {
        int pending = fd.exchange(-1);
        if (pending >= 0) ::close(pending);
        if (event >= 0) ::close(event);
    }
    void complete(int connected) {
        fd.store(connected);
        uint64_t one = 1;
        while (::write(event, &one, sizeof(one)) < 0 && errno == EINTR) {}
    }
};

struct InteractiveSession::Target {
    enum Phase { Connect, Auth, Open, Pty, Shell, Ready } phase = Connect;
    int fd = -1;
    ssh_session session = nullptr;
    ssh_key key = nullptr;
    ssh_channel channel = nullptr;
    std::string host, command, pending;
    bool sentEof = false;
    Clock::time_point blocked{};
    ~Target() {
        if (channel) {
            ssh_channel_close(channel);
            ssh_channel_free(channel);
        }
        if (key) ssh_key_free(key);
        if (session) {
            ssh_disconnect(session);
            ssh_free(session);
        }
        if (fd >= 0) ::close(fd);  // SSH_OPTIONS_FD stays caller-owned
    }
    void arm(Interest& io, bool read = true) const {
        uint32_t mask = read ? EPOLLIN : 0u;
        if (ssh_get_poll_flags(session) & SSH_WRITE_PENDING) mask |= EPOLLOUT;
        io.watch(fd, mask);
    }
};

InteractiveSession::InteractiveSession(SSHConnection& connection, SSHServer& server,
                                       std::string direct)
    : user_(connection), server_(server), assetManager_(server.getAssetManager()),
      username_(connection.getUsername()), directTarget_(std::move(direct)) {
    if (directTarget_.empty()) {
        if (const char* env = std::getenv("JUMP_TARGET")) directTarget_ = env;
    }
}

InteractiveSession::~InteractiveSession() {
    if (dial_) dial_->cancelled = true;
    target_.reset();
    if (leased_) ConfigManager::getInstance().releaseSession(username_);
    wipe(line_);
    wipe(password_);
}

void InteractiveSession::sendToUser(const std::string& data) {
    if (output_.size() + data.size() <= 128 * 1024) output_ += data;
    else state_ = State::Exit;
}

bool InteractiveSession::flush() {
    if (output_.empty()) return true;
    const auto session = ssh_channel_get_session(user_.channel());
    const int rc = ssh_blocking_flush(session, 0);
    if (rc == SSH_ERROR) return false;
    int n = rc == SSH_AGAIN ? 0 : ssh_channel_write(user_.channel(), output_.data(), output_.size());
    if (n < 0 && n != SSH_AGAIN) return false;
    if (n > 0) {
        output_.erase(0, n);
        user_.activity();
        blockedSince_ = {};
    }
    if (!output_.empty() && blockedSince_ == Clock::time_point{}) blockedSince_ = Clock::now();
    return output_.empty() || Clock::now() - blockedSince_ < 30s;
}

void InteractiveSession::menu() {
    state_ = State::Menu;
    choices_.clear();
    recentAssets_.erase(std::remove_if(recentAssets_.begin(), recentAssets_.end(),
        [&](const auto& recent) {
            return !assetManager_->canUserAccess(username_, recent.assetId);
        }), recentAssets_.end());
    assets_ = assetManager_->getUserAssets(username_);
    currentPage_ = std::clamp(currentPage_, 0,
        std::max(0, (static_cast<int>(assets_.size()) - 1) / ASSETS_PER_PAGE));
    if (assets_.empty()) showEmptyAssetMenu();
    else showAssetMenu(assets_, currentPage_);
}

void InteractiveSession::select(const std::string& input, bool direct) {
    std::vector<AssetInfo> matches;
    if (!input.empty() && input.front() == '@') {
        auto idx = menuIndex(std::string_view(input).substr(1), recentAssets_.size());
        if (auto asset = resolveRecentAsset(idx); asset && asset->isOnline &&
            assetManager_->canUserAccess(username_, asset->id)) matches.push_back(*asset);
    } else {
        matches = selectAssets(input, assets_, direct);
    }
    if (matches.empty() || (direct && matches.size() != 1)) {
        sendToUser(matches.empty() ? "\r\n没有匹配的授权资产。\r\n" : "\r\n匹配不唯一，请使用明确的资产 ID。\r\n");
        if (direct) state_ = State::Exit;
        else menu();
        return;
    }
    const bool exact = input[0] == '@' || input[0] == '=' || input == matches[0].id ||
                       lower(input) == lower(matches[0].hostname) ||
                       menuIndex(input, assets_.size()) < assets_.size();
    if (matches.size() == 1 && (direct || exact)) {
        begin(matches.front());
        return;
    }
    state_ = State::Choose;
    choices_ = std::move(matches);
    if (choices_.size() > 10) choices_.resize(10);
    for (size_t i = 0; i < choices_.size(); ++i)
        sendToUser(std::to_string(i + 1) + ". " + choices_[i].hostname + " [" + choices_[i].id + "]\r\n");
    sendToUser("输入序号确认，回车取消 > ");
}

void InteractiveSession::processLine(std::string value) {
    if (state_ == State::Password) {
        password_.swap(value);
        state_ = State::Confirm;
        sendToUser("再次输入新密码 > ");
        return;
    }
    if (state_ == State::Confirm) {
        bool ok = password_ == value &&
            ConfigManager::getInstance().changeRequiredPassword(username_, oldHash_, password_);
        wipe(value);
        wipe(password_);
        sendToUser(ok ? "密码已更新，请重新登录。\r\n" : "未更新密码，请重新登录后重试。\r\n");
        state_ = State::Exit;
        return;
    }
    if (state_ == State::Choose) {
        auto i = menuIndex(value, choices_.size());
        if (i < choices_.size()) begin(choices_[i]);
        else menu();
        return;
    }
    if (state_ == State::Help) { menu(); return; }
    if (value == "q" || value == "quit" || value == "exit") {
        state_ = State::Exit;
        sendToUser("已退出。\r\n");
    } else if (value == "h" || value == "help" || value == "?") {
        state_ = State::Help;
        showHelp();
    } else if (value == "n" || value == "next" || value == "p" || value == "prev") {
        currentPage_ += value[0] == 'n' ? 1 : -1;
        menu();
    } else if (value.empty() || value == "r" || value == "refresh" || value == "l" || value == "list") {
        if (!value.empty()) {
            sendToUser("正在刷新资产列表...\r\n");
            assetManager_->refreshAssets();
        }
        menu();
    } else select(value, false);
}

void InteractiveSession::begin(const AssetInfo& asset, bool attach) {
    asset_ = asset;
    attach_ = attach;
    const auto perm = assetManager_->getUserPermission(username_);
    auto& config = ConfigManager::getInstance();
    const auto security = config.getServerConfig().security;
    if (!perm || !assetManager_->canUserAccess(username_, asset.id) ||
        !asset.isOnline || !perm->canAccess(asset.id, asset.hostname))
        return finish("资产不可用或未授权");
    if (security.defaultTargetPassword.empty() && security.defaultTargetPrivateKey.empty())
        return finish("目标凭据未配置");
    targetUser_ = perm->targetUser.empty() ? security.defaultTargetUser : perm->targetUser;
    if (!config.acquireSession(username_, asset.id, perm->maxSessions, perm->needApproval))
        return finish("账户不可用、缺少一次性审批或会话数已达上限");
    leased_ = true;
    state_ = State::Dialing;
    auto cm = server_.getClusterManager();
    dial_ = std::make_shared<Dial>();
    auto queuedUntil = Clock::now() + std::chrono::milliseconds(server_.settings().queueTimeoutMs);
    setupDeadline_ = queuedUntil + 30s;
    if (!cm || dial_->event < 0 || !server_.getThreadPool()->submit(
            [cm, job = dial_, asset, queuedUntil] {
                if (job->cancelled || Clock::now() >= queuedUntil) return job->complete(-1);
                job->complete(cm->establishForwardConnection(asset.id, asset.getSshPort(),
                                                            asset.hostname, &job->cancelled));
            })) return finish("连接队列已满");
    sendToUser("正在连接到 " + asset.hostname + " ...\r\n");
}

void InteractiveSession::finish(const std::string& error) {
    if (dial_) dial_->cancelled = true;
    dial_.reset();
    target_.reset();
    recorder_.reset();
    recordingRequired_ = false;
    if (leased_) ConfigManager::getInstance().releaseSession(username_);
    leased_ = false;
    if (!error.empty()) sendToUser("\r\n" + error + "\r\n");
    if (!directTarget_.empty() || userEof_) state_ = State::Exit;
    else menu();
}

// All steps may return SSH_AGAIN. Do not repeat a successful step on resumption.
bool InteractiveSession::setup(Interest& io) {
    if (Clock::now() >= setupDeadline_) return false;
    io.deadline = std::min(io.deadline, setupDeadline_);
    auto& term = user_.terminal();
    const auto cfg = ConfigManager::getInstance().getServerConfig();
    const auto& sec = cfg.security;
    if (dial_) {
        uint64_t value;
        if (::read(dial_->event, &value, sizeof(value)) < 0) {
            io.watch(dial_->event, EPOLLIN);
            return true;
        }
        target_ = std::make_unique<Target>();
        auto& t = *target_;
        t.fd = dial_->fd.exchange(-1);
        dial_.reset();
        if (t.fd < 0 || setNonBlocking(t.fd) < 0) return false;
        t.session = ssh_new();
        if (!t.session) return false;
        t.host = asset_.hostname.empty() ? asset_.ipAddress : asset_.hostname;
        const int port = asset_.getSshPort();
        const bool processConfig = false;
        ssh_set_blocking(t.session, 0);
        if (ssh_options_set(t.session, SSH_OPTIONS_PROCESS_CONFIG, &processConfig) ||
            ssh_options_set(t.session, SSH_OPTIONS_HOST, t.host.c_str()) ||
            ssh_options_set(t.session, SSH_OPTIONS_USER, targetUser_.c_str()) ||
            ssh_options_set(t.session, SSH_OPTIONS_PORT, &port) ||
            ssh_options_set(t.session, SSH_OPTIONS_KNOWNHOSTS, sec.targetKnownHostsFile.c_str()) ||
            ssh_options_set(t.session, SSH_OPTIONS_FD, &t.fd)) return false;
    }
    auto& t = *target_;
    for (;;) {
        int rc = SSH_ERROR;
        switch (t.phase) {
        case Target::Connect:
            rc = ssh_connect(t.session);
            if (rc == SSH_OK) {
                if (!verifyOrTrustTargetHostKey(t.session, t.host, asset_.getSshPort())) return false;
                if (!sec.defaultTargetPrivateKey.empty() &&
                    ssh_pki_import_privkey_file(sec.defaultTargetPrivateKey.c_str(),
                        sec.defaultTargetPrivateKeyPassword.c_str(), nullptr, nullptr, &t.key) != SSH_OK)
                    return false;
                t.phase = Target::Auth;
            }
            break;
        case Target::Auth:
            rc = t.key ? ssh_userauth_publickey(t.session, nullptr, t.key)
                       : ssh_userauth_password(t.session, nullptr, sec.defaultTargetPassword.c_str());
            if (rc == SSH_AUTH_AGAIN) rc = SSH_AGAIN;
            else if (rc == SSH_AUTH_SUCCESS) {
                t.channel = ssh_channel_new(t.session);
                if (!t.channel) return false;
                t.phase = Target::Open;
            } else return false;
            break;
        case Target::Open:
            rc = ssh_channel_open_session(t.channel);
            if (rc == SSH_OK) t.phase = Target::Pty;
            break;
        case Target::Pty:
            rc = term.requested ? ssh_channel_request_pty_size(t.channel, term.name.c_str(), term.cols, term.rows) : SSH_OK;
            if (rc == SSH_OK) {
                term.changed = false;
                t.phase = Target::Shell;
                if (cfg.tmux.enabled && term.requested) {
                    const auto name = sanitizeTmuxComponent(cfg.tmux.sessionPrefix) + "-" +
                        sanitizeTmuxComponent(username_) + "-" + sanitizeTmuxComponent(asset_.id) +
                        "-" + sanitizeTmuxComponent(user_.getClientIp());
                    t.command = "if command -v tmux >/dev/null; then exec tmux new-session -A -s " + name +
                        (attach_ ? "; else exit 1; fi" : "; else exec \"${SHELL:-/bin/sh}\" -l; fi");
                }
                if (cfg.logging.sessionRecording) {
                    recordInput_ = cfg.logging.recordInput;
                    recordingRequired_ = cfg.logging.recordingRequired;
                    recorder_ = std::make_unique<SessionRecorder>();
                    if (!recorder_->startRecording(cfg.logging.sessionPath, username_, asset_.id, t.host)) {
                        LOG_WARN("Recording unavailable for asset " + asset_.id);
                        recorder_.reset();
                        if (cfg.logging.recordingRequired) return false;
                    }
                }
            }
            break;
        case Target::Shell:
            rc = t.command.empty() ? ssh_channel_request_shell(t.channel)
                                   : ssh_channel_request_exec(t.channel, t.command.c_str());
            if (rc == SSH_OK) t.phase = Target::Ready;
            break;
        case Target::Ready:
            connectedOnce_ = true;
            recordRecentAccess(asset_.id, asset_.hostname);
            state_ = State::Forward;
            user_.activity();
            io.after(0ms);
            return true;
        }
        if (rc == SSH_AGAIN) {
            t.arm(io);
            return true;
        }
        if (rc != SSH_OK) return false;
    }
}

// At most one chunk is outstanding in either direction. Pause the source
// until its sink accepts the data, including partial writes and zero windows.
bool InteractiveSession::relay(Interest& io, bool& wantRead) {
    auto& t = *target_;
    auto& term = user_.terminal();
    if (term.requested && term.changed) {
        int rc = ssh_channel_change_pty_size(t.channel, term.cols, term.rows);
        if (rc == SSH_ERROR) return false;
        term.changed = rc == SSH_AGAIN;
    }
    char buf[16384];
    for (int iteration = 0; iteration < 8; ++iteration) {
        bool progress = false;
        if (!userEof_ && t.pending.empty()) {
            int n = ssh_channel_read_nonblocking(user_.channel(), buf, sizeof(buf), 0);
            if (n > 0) {
                t.pending.assign(buf, n);
                user_.activity(n);
                if (recordInput_ && recorder_) {
                    recorder_->record(SessionRecorder::Direction::USER_INPUT, buf, n);
                    if (recordingRequired_ && !recorder_->isRecording()) return false;
                }
                progress = true;
            } else if (n == SSH_EOF || ssh_channel_is_eof(user_.channel())) userEof_ = true;
            else if (n == SSH_ERROR) return false;
        }
        if (!t.pending.empty()) {
            int rc = ssh_blocking_flush(t.session, 0);
            if (rc == SSH_ERROR) return false;
            int n = rc == SSH_AGAIN ? 0 : ssh_channel_write(t.channel, t.pending.data(), t.pending.size());
            if (n == SSH_ERROR) return false;
            if (n > 0) {
                t.pending.erase(0, n);
                t.blocked = {};
                progress = true;
            } else if (t.blocked == Clock::time_point{}) t.blocked = Clock::now();
        }
        if (userEof_ && !t.sentEof && t.pending.empty()) {
            int rc = ssh_channel_send_eof(t.channel);
            if (rc == SSH_ERROR) return false;
            t.sentEof = rc == SSH_OK;
        }
        if (output_.empty()) {
            int n = ssh_channel_read_nonblocking(t.channel, buf, sizeof(buf), 0);
            if (n <= 0 && n != SSH_ERROR) {
                // A non-PTY shell has a separate stderr stream.
                const int err = ssh_channel_read_nonblocking(t.channel, buf, sizeof(buf), 1);
                if (err > 0 || err == SSH_ERROR) n = err;
            }
            if (n > 0) {
                user_.activity(n);
                if (recorder_) recorder_->record(SessionRecorder::Direction::SERVER_OUTPUT, buf, n);
                if (recordingRequired_ && (!recorder_ || !recorder_->isRecording())) return false;
                sendToUser(std::string(buf, n));
                if (!flush()) return false;
                progress = true;
            } else if (n == SSH_EOF || ssh_channel_is_eof(t.channel) || !ssh_channel_is_open(t.channel)) {
                finish("");
                io.after(0ms);
                return true;
            } else if (n == SSH_ERROR) return false;
        }
        if (!progress) break;
        if (iteration == 7) io.after(0ms);
    }
    if (t.blocked != Clock::time_point{} && Clock::now() - t.blocked >= 30s) return false;
    wantRead = (!userEof_ && t.pending.empty()) || !output_.empty();
    t.arm(io, output_.empty() || !t.pending.empty());
    if (!t.pending.empty() || !output_.empty() || term.changed || (userEof_ && !t.sentEof))
        io.after(20ms);
    return true;
}

bool InteractiveSession::advance(Interest& io, bool& wantRead) {
    const auto channel = user_.channel();
    if (state_ == State::Closing) {
        // Closing the transport alongside CHANNEL_CLOSE races OpenSSH's final
        // disconnect. Let the peer finish, without blocking this reactor shard.
        if (Clock::now() >= closeDeadline_) return false;
        io.deadline = std::min(io.deadline, closeDeadline_);
        auto session = ssh_channel_get_session(channel);
        // libssh also sends EOF and may need another writable notification.
        if (ssh_channel_close(channel) == SSH_ERROR) return false;
        if (ssh_execute_message_callbacks(session) != SSH_OK) return false;
        return ssh_is_connected(session) && ssh_blocking_flush(session, 0) != SSH_ERROR;
    }
    if (!ssh_channel_is_open(channel)) return false;
    if (state_ == State::Initial) {
        const auto account = ConfigManager::getInstance().getUser(username_);
        if (!account || !account->enabled || !assetManager_) return false;
        if (account->mustChangePassword) {
            if (!user_.terminal().requested || !directTarget_.empty()) {
                sendToUser("请使用交互式终端登录并修改密码。\r\n");
                state_ = State::Exit;
            } else {
                oldHash_ = account->passwordHash;
                sendToUser("首次使用需改密，请输入 12 至 256 字节的新密码 > ");
                state_ = State::Password;
            }
        } else {
            loadRecentAssets();
            assetManager_->refreshAssets();
            assets_ = assetManager_->getUserAssets(username_);
            if (!directTarget_.empty()) select(directTarget_, true);
            else {
                if (ConfigManager::getInstance().getServerConfig().tmux.enabled) {
                    for (const auto& recent : getRecentAssets(3)) {
                        auto item = assetManager_->getAssetById(recent.assetId);
                        if (item && item->isOnline && assetManager_->canUserAccess(username_, item->id)) {
                            begin(*item, true);
                            break;
                        }
                    }
                }
                if (state_ == State::Initial) { showWelcome(); menu(); }
            }
        }
    }
    if (!flush()) return false;
    if (state_ == State::Dialing) {
        // Do not consume piped stdin during target setup.
        wantRead = false;
        if (!setup(io)) {
            finish("无法建立目标会话，请检查目标身份、主机密钥与审计目录。");
            io.after(0ms);
        }
    } else if (state_ == State::Forward) {
        if (!relay(io, wantRead)) return false;
    } else if (state_ != State::Exit && output_.empty()) {
        for (int i = 0; i < 256; ++i) {
            unsigned char c = 0;
            int n = ssh_channel_read_nonblocking(channel, &c, 1, 0);
            if (n <= 0) {
                if (n == SSH_ERROR || n == SSH_EOF || ssh_channel_is_eof(channel)) return false;
                break;
            }
            user_.activity();
            bool hidden = state_ == State::Password || state_ == State::Confirm;
            if (c == '\r' || c == '\n') {
                sendToUser("\r\n");
                processLine(line_);
                wipe(line_);
                io.after(0ms);
                break;
            }
            if (c == 3 || c == 4) return false;
            if (c == 8 || c == 127) {
                if (!line_.empty()) {
                    line_.pop_back();
                    if (!hidden) sendToUser("\b \b");
                }
            } else if (c >= 32) {
                if (line_.size() >= (hidden ? 256u : 1024u)) return false;
                line_.push_back(c);
                if (!hidden) output_.push_back(c);
            }
            if (i == 255) io.after(0ms);
        }
    }
    if (!flush()) return false;
    if (!output_.empty()) io.after(20ms);
    if (state_ == State::Exit && output_.empty()) {
        const int status = directTarget_.empty() || connectedOnce_ ? 0 : 1;
        const int rc = ssh_channel_request_send_exit_status(channel, status);
        if (rc == SSH_ERROR) return false;
        if (rc == SSH_OK) {
            state_ = State::Closing;
            closeDeadline_ = Clock::now() + 1s;
        }
        io.after(rc == SSH_AGAIN ? 20ms : 0ms);
    }
    return true;
}

void InteractiveSession::showAssetMenu(const std::vector<AssetInfo>& assets, int page) {
    // 计算分页
    int totalPages = (assets.size() + ASSETS_PER_PAGE - 1) / ASSETS_PER_PAGE;
    if (page < 0) page = 0;
    if (page >= totalPages) page = totalPages - 1;

    int startIdx = page * ASSETS_PER_PAGE;
    int endIdx = std::min(startIdx + ASSETS_PER_PAGE, static_cast<int>(assets.size()));

    std::stringstream ss;

    // 清屏后显示简化标题
    ss << "\r\n\033[1;36m资产列表\033[0m (" << username_ << ")\r\n";
    ss << "\033[90m" << std::string(70, '-') << "\033[0m\r\n\r\n";

    if (assets.empty()) {
        ss << "  \033[90m暂无可访问的资产\033[0m\r\n";
        ss << "  \033[90m请确认 Agent 是否正常运行并注册到跳板机\033[0m\r\n";
    } else {
        // 简洁的表头
        ss << "  \033[1m序号  主机名              IP地址           状态    \033[0m\r\n";
        ss << "  " << std::string(62, '-') << "\r\n";

        // 资产列表
        for (int i = startIdx; i < endIdx; i++) {
            const auto& asset = assets[i];
            std::string status = asset.isOnline ? "\033[32m●\033[0m" : "\033[31m●\033[0m";
            std::string ip = asset.ipAddress.empty() ? "N/A" : asset.ipAddress;

            // 格式化主机名（限制显示宽度）
            std::string hostname = asset.hostname;
            if (hostname.length() > 18) hostname = hostname.substr(0, 15) + "...";

            // 格式化IP地址（限制显示宽度）
            if (ip.length() > 16) ip = ip.substr(0, 13) + "...";

            ss << "  \033[33m" << std::setw(2) << (i + 1) << "\033[0m   "
               << std::left << std::setw(18) << hostname << "  "
               << std::setw(16) << ip << "  "
               << status << "\r\n";
        }

        // 分页信息
        if (totalPages > 1) {
            ss << "\r\n  页码: \033[1;36m" << (page + 1) << "/" << totalPages << "\033[0m"
               << "  (使用 \033[33mn\033[0m 下一页 / \033[33mp\033[0m 上一页)\r\n";
        }
    }

    // 最近访问（紧凑显示在右侧）
    if (!recentAssets_.empty()) {
        ss << "\r\n  \033[90m最近: \033[0m";
        for (size_t i = 0; i < std::min(size_t(3), recentAssets_.size()); i++) {
            ss << "\033[33m@" << (i + 1) << "\033[0m " << recentAssets_[i].hostname;
            if (i < std::min(size_t(3), recentAssets_.size()) - 1) {
                ss << "  ";
            }
        }
        ss << "\r\n";
    }

    // 简化的提示行
    ss << "\r\n\033[90m" << std::string(70, '-') << "\033[0m\r\n";
    ss << "  \033[36m>\033[0m ";

    sendToUser(ss.str());
}

void InteractiveSession::showWelcome() {
    std::string welcome = "\r\n\033[1;36mSSH Jump Server\033[0m - 安全访问网关\r\n";
    sendToUser(welcome);
}


void InteractiveSession::clearScreen() {
    sendToUser("\033[2J\033[H");
}

void InteractiveSession::recordRecentAccess(const std::string& assetId, const std::string& hostname) {
    bool updated = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = std::chrono::system_clock::now();

        for (auto it = recentAssets_.begin(); it != recentAssets_.end(); ++it) {
            if (it->assetId == assetId) {
                RecentAsset recent = *it;
                recent.hostname = hostname;
                recent.lastAccess = now;
                recent.accessCount++;
                recentAssets_.erase(it);
                recentAssets_.insert(recentAssets_.begin(), recent);
                if (recentAssets_.size() > 10) {
                    recentAssets_.resize(10);
                }
                updated = true;
                break;
            }
        }

        if (!updated) {
            RecentAsset recent;
            recent.assetId = assetId;
            recent.hostname = hostname;
            recent.lastAccess = now;
            recent.accessCount = 1;
            recentAssets_.insert(recentAssets_.begin(), recent);

            if (recentAssets_.size() > 10) {
                recentAssets_.resize(10);
            }
        }
    }

    saveRecentAssets();
}

std::vector<RecentAsset> InteractiveSession::getRecentAssets(int limit) {
    if (limit <= 0) {
        return {};
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const size_t count = std::min(static_cast<size_t>(limit), recentAssets_.size());
    return std::vector<RecentAsset>(recentAssets_.begin(), recentAssets_.begin() + count);
}

std::string InteractiveSession::getRecentAssetsFilePath() const {
    const auto config = ConfigManager::getInstance().getServerConfig();
    std::vector<fs::path> candidateBases;

    if (const char* stateDir = std::getenv("SSHJUMP_STATE_DIR");
        stateDir && stateDir[0] != '\0') {
        candidateBases.emplace_back(stateDir);
    }
    if (!config.logging.sessionPath.empty()) {
        candidateBases.emplace_back(config.logging.sessionPath);
    }
    if (const char* xdgStateHome = std::getenv("XDG_STATE_HOME");
        xdgStateHome && xdgStateHome[0] != '\0') {
        candidateBases.emplace_back(fs::path(xdgStateHome) / "ssh_jump");
    }
    if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
        candidateBases.emplace_back(fs::path(home) / ".local" / "state" / "ssh_jump");
    }
    candidateBases.emplace_back(fs::temp_directory_path() / "ssh_jump_state");

    const std::string fileName = sanitizeRecentAssetFileComponent(username_) + ".json";
    std::error_code ec;
    for (const auto& base : candidateBases) {
        const fs::path recentDir = base / "recent";
        fs::create_directories(recentDir, ec);
        if (!ec) {
            return (recentDir / fileName).string();
        }
        ec.clear();
    }

    return (fs::temp_directory_path() / "ssh_jump_state" / "recent" / fileName).string();
}

void InteractiveSession::loadRecentAssets() {
    const std::string filePath = getRecentAssetsFilePath();
    if (filePath.empty()) {
        return;
    }

    std::ifstream file(filePath);
    if (!file.is_open()) {
        std::lock_guard<std::mutex> lock(mutex_);
        recentAssets_.clear();
        return;
    }

    json payload;
    try {
        file >> payload;
    } catch (...) {
        LOG_WARN("Failed to parse recent assets file: " + filePath);
        return;
    }

    if (!payload.is_array()) {
        return;
    }

    std::vector<RecentAsset> loaded;
    for (const auto& item : payload) {
        if (!item.is_object()) {
            continue;
        }

        RecentAsset recent;
        recent.assetId = trimString(item.value("assetId", ""));
        recent.hostname = trimString(item.value("hostname", ""));
        recent.accessCount = std::max(0, item.value("accessCount", 0));
        const auto lastAccessSeconds = item.value("lastAccessEpochSeconds", int64_t{0});
        if (recent.assetId.empty() || recent.hostname.empty() || lastAccessSeconds <= 0) {
            continue;
        }
        recent.lastAccess = std::chrono::system_clock::time_point{std::chrono::seconds(lastAccessSeconds)};
        loaded.push_back(recent);
    }

    std::sort(loaded.begin(), loaded.end(), [](const RecentAsset& a, const RecentAsset& b) {
        return a.lastAccess > b.lastAccess;
    });
    if (loaded.size() > 10) {
        loaded.resize(10);
    }

    std::lock_guard<std::mutex> lock(mutex_);
    recentAssets_ = std::move(loaded);
}

void InteractiveSession::saveRecentAssets() {
    std::vector<RecentAsset> snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        snapshot = recentAssets_;
    }

    const std::string filePath = getRecentAssetsFilePath();
    if (filePath.empty()) {
        return;
    }

    std::error_code ec;
    const fs::path path(filePath);
    fs::create_directories(path.parent_path(), ec);
    if (ec) {
        LOG_WARN("Failed to create recent assets directory: " + path.parent_path().string() +
                 ", err=" + ec.message());
        return;
    }

    json payload = json::array();
    for (const auto& recent : snapshot) {
        const auto epochSeconds = std::chrono::duration_cast<std::chrono::seconds>(
            recent.lastAccess.time_since_epoch()).count();
        payload.push_back({
            {"assetId", recent.assetId},
            {"hostname", recent.hostname},
            {"accessCount", recent.accessCount},
            {"lastAccessEpochSeconds", epochSeconds}
        });
    }

    const fs::path tempPath = path.string() + ".tmp." + generateUUID();
    std::ofstream file(tempPath, std::ios::out | std::ios::trunc);
    if (!file.is_open()) {
        LOG_WARN("Failed to write recent assets file: " + tempPath.string());
        return;
    }

    file << payload.dump(2) << std::endl;
    file.close();
    if (!file) {
        fs::remove(tempPath, ec);
        return;
    }

    chmod(tempPath.c_str(), 0600);
    if (::rename(tempPath.c_str(), filePath.c_str()) != 0) {
        fs::remove(tempPath, ec);
        LOG_WARN("Failed to replace recent assets file: " + filePath);
        return;
    }
    chmod(filePath.c_str(), 0600);
}

std::optional<AssetInfo> InteractiveSession::resolveRecentAsset(size_t index) const {
    std::string assetId;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (index >= recentAssets_.size()) {
            return std::nullopt;
        }
        assetId = recentAssets_[index].assetId;
    }

    if (assetId.empty()) {
        return std::nullopt;
    }
    return assetManager_->getAssetById(assetId);
}

void InteractiveSession::showEmptyAssetMenu() {
    std::stringstream ss;

    ss << "\r\n\033[1;36m资产列表\033[0m (" << username_ << ")\r\n";
    ss << "\033[90m" << std::string(70, '-') << "\033[0m\r\n";
    ss << "\r\n  \033[90m暂无可访问的资产\033[0m\r\n";
    ss << "  \033[90m请确认 Agent 是否正常运行并注册到跳板机\033[0m\r\n";

    // 最近访问（紧凑显示）
    if (!recentAssets_.empty()) {
        ss << "\r\n  \033[90m最近: \033[0m";
        for (size_t i = 0; i < std::min(size_t(3), recentAssets_.size()); i++) {
            ss << "\033[33m@" << (i + 1) << "\033[0m " << recentAssets_[i].hostname;
            if (i < std::min(size_t(3), recentAssets_.size()) - 1) {
                ss << "  ";
            }
        }
        ss << "\r\n";
    }

    ss << "\r\n\033[90m" << std::string(70, '-') << "\033[0m\r\n";
    ss << "  \033[36mr\033[0m 刷新  \033[36mh\033[0m 帮助  \033[36mq\033[0m 退出\r\n";
    ss << "\033[90m" << std::string(70, '-') << "\033[0m\r\n";
    ss << "  \033[36m>\033[0m ";

    sendToUser(ss.str());
}

void InteractiveSession::showHelp() {
    sendToUser("\r\n输入序号、资产 ID 或主机名。纯数字主机名用 =名称。\r\n"
               "^前缀、$后缀、关键字可筛选候选项，@序号选择最近访问。\r\n"
               "n/p 翻页，r 刷新，q 退出。回车返回菜单。\r\n");
}
}  // namespace sshjump
