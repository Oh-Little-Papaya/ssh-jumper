/**
 * @file tls_transport.cpp
 * @brief TLS 传输层封装实现
 */

#include "tls_transport.h"

#include <openssl/err.h>

#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <poll.h>
#include <unistd.h>

#include "common.h"

namespace sshjump {

namespace {

constexpr int kDefaultHandshakeTimeoutMs = 10000;

std::string getOpenSslErrorString() {
    char buf[256] = {0};
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    return std::string(buf);
}

// 判断主机名是否为 IP 字面量（IPv4/IPv6）。
// IP 不允许出现在 SNI 中（RFC 6066）;IP SAN 校验走 X509_VERIFY_PARAM_set1_ip_asc。
bool isIpLiteral(const std::string& host) {
    struct in_addr addr4;
    struct in6_addr addr6;
    return inet_pton(AF_INET, host.c_str(), &addr4) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &addr6) == 1;
}

bool waitForFd(int fd, short events, int timeoutMs) {  // NOLINT(bugprone-easily-swappable-parameters)
    if (fd < 0) {
        return false;
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    while (true) {
        const auto now = std::chrono::steady_clock::now();
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                .count());
        if (remaining <= 0) {
            return false;
        }

        struct pollfd pfd{fd, events, 0};
        const int ret = ::poll(&pfd, 1, remaining);
        if (ret > 0) {
            return true;
        }
        if (ret < 0 && errno != EINTR) {
            return false;
        }
    }
}

}  // namespace

// ============================================
// TlsTransport 实现
// ============================================

TlsTransport::TlsTransport() = default;

TlsTransport::~TlsTransport() {
    shutdown();
}

bool TlsTransport::setupServer(SSL_CTX* ctx, int fd) {
    if (ctx == nullptr || fd < 0) {
        return false;
    }

    ssl_.reset(SSL_new(ctx));
    if (ssl_ == nullptr) {
        LOG_ERROR("Failed to create SSL object: " + getOpenSslErrorString());
        return false;
    }

    if (SSL_set_fd(ssl_.get(), fd) != 1) {
        LOG_ERROR("Failed to set SSL fd: " + getOpenSslErrorString());
        ssl_.reset();
        return false;
    }

    SSL_set_accept_state(ssl_.get());
    fd_ = fd;
    handshakeDone_ = false;
    return true;
}

bool TlsTransport::setupClient(SSL_CTX* ctx, int fd,
                               const std::string& expectedHost) {
    if (ctx == nullptr || fd < 0) {
        return false;
    }

    ssl_.reset(SSL_new(ctx));
    if (!ssl_) {
        LOG_ERROR("Failed to create SSL object: " + getOpenSslErrorString());
        return false;
    }

    if (!expectedHost.empty()) {
        // 启用证书主机名校验。OpenSSL 1.1.1 的 SSL_set1_host 只匹配 DNS SAN,
        // IP 字面量需用 X509_VERIFY_PARAM_set1_ip_asc 匹配 IP SAN。
        if (isIpLiteral(expectedHost)) {
            if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_.get()),
                                              expectedHost.c_str()) != 1) {
                LOG_ERROR("Failed to set expected TLS IP: " + expectedHost +
                          ", " + getOpenSslErrorString());
                ssl_.reset();
                return false;
            }
        } else if (SSL_set1_host(ssl_.get(), expectedHost.c_str()) != 1) {
            LOG_ERROR("Failed to set expected TLS hostname: " + expectedHost +
                      ", " + getOpenSslErrorString());
            ssl_.reset();
            return false;
        }
        // SNI 仅用于非 IP 字面量的主机名
        if (!isIpLiteral(expectedHost) &&
            SSL_set_tlsext_host_name(ssl_.get(), expectedHost.c_str()) != 1) {
            LOG_ERROR("Failed to set TLS SNI: " + expectedHost + ", " +
                      getOpenSslErrorString());
            ssl_.reset();
            return false;
        }
    }

    if (SSL_set_fd(ssl_.get(), fd) != 1) {
        LOG_ERROR("Failed to set SSL fd: " + getOpenSslErrorString());
        ssl_.reset();
        return false;
    }

    SSL_set_connect_state(ssl_.get());
    fd_ = fd;
    handshakeDone_ = false;
    return true;
}

TlsTransport::HandshakeResult TlsTransport::handshake() {
    if (ssl_ == nullptr || fd_ < 0) {
        return HandshakeResult::Error;
    }

    if (handshakeDone_) {
        return HandshakeResult::Complete;
    }

    const int ret = SSL_do_handshake(ssl_.get());
    if (ret == 1) {
        handshakeDone_ = true;
        return HandshakeResult::Complete;
    }

    const int err = SSL_get_error(ssl_.get(), ret);
    if (err == SSL_ERROR_WANT_READ) {
        return HandshakeResult::WantRead;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        return HandshakeResult::WantWrite;
    }

    LOG_ERROR("TLS handshake failed: " + getOpenSslErrorString());
    return HandshakeResult::Error;
}

bool TlsTransport::handshake(int timeoutMs) {
    if (!ssl_ || fd_ < 0) {
        return false;
    }

    if (timeoutMs <= 0) {
        timeoutMs = kDefaultHandshakeTimeoutMs;
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    while (true) {
        auto result = handshake();
        if (result == HandshakeResult::Complete) {
            return true;
        }
        if (result == HandshakeResult::Error) {
            return false;
        }

        const auto now = std::chrono::steady_clock::now();
        int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                .count());
        if (remaining <= 0) {
            LOG_ERROR("TLS handshake timeout");
            return false;
        }

        short events = (result == HandshakeResult::WantRead) ? POLLIN : POLLOUT;
        if (!waitForFd(fd_, events, remaining)) {
            LOG_ERROR("TLS handshake wait failed or timeout");
            return false;
        }
    }
}

int TlsTransport::read(void* buf, int len, IoResult& result) {
    result = IoResult::Error;
    if (ssl_ == nullptr || fd_ < 0 || buf == nullptr || len <= 0) {
        return -1;
    }

    const int ret = SSL_read(ssl_.get(), buf, len);
    if (ret > 0) {
        result = IoResult::Ok;
        return ret;
    }

    const int err = SSL_get_error(ssl_.get(), ret);
    if (ret == 0) {
        result = (err == SSL_ERROR_ZERO_RETURN) ? IoResult::Closed : IoResult::Error;
        return 0;
    }

    if (err == SSL_ERROR_WANT_READ) {
        result = IoResult::WantRead;
    } else if (err == SSL_ERROR_WANT_WRITE) {
        result = IoResult::WantWrite;
    } else {
        LOG_ERROR("TLS read error: " + getOpenSslErrorString());
        result = IoResult::Error;
    }
    return -1;
}

int TlsTransport::write(const void* data, int len, IoResult& result) {
    result = IoResult::Error;
    if (ssl_ == nullptr || fd_ < 0 || data == nullptr || len <= 0) {
        return -1;
    }

    const int ret = SSL_write(ssl_.get(), data, len);
    if (ret > 0) {
        result = IoResult::Ok;
        return ret;
    }

    const int err = SSL_get_error(ssl_.get(), ret);
    if (ret == 0) {
        result = IoResult::Error;
        return 0;
    }

    if (err == SSL_ERROR_WANT_READ) {
        result = IoResult::WantRead;
    } else if (err == SSL_ERROR_WANT_WRITE) {
        result = IoResult::WantWrite;
    } else {
        LOG_ERROR("TLS write error: " + getOpenSslErrorString());
        result = IoResult::Error;
    }
    return -1;
}

bool TlsTransport::readAll(void* buf, int len, int timeoutMs) {  // NOLINT(bugprone-easily-swappable-parameters)
    if (ssl_ == nullptr || fd_ < 0 || buf == nullptr || len < 0) {
        return false;
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    auto* out = static_cast<uint8_t*>(buf);
    int totalRead = 0;

    while (totalRead < len) {
        IoResult result;
        const int n = read(out + totalRead, len - totalRead, result);
        if (n > 0) {
            totalRead += n;
            continue;
        }

        if (result == IoResult::Closed) {
            return false;
        }
        if (result == IoResult::Error) {
            return false;
        }

        // WANT_READ / WANT_WRITE：等待对应事件
        short events = (result == IoResult::WantRead) ? POLLIN : POLLOUT;
        const auto now = std::chrono::steady_clock::now();
        int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                .count());
        if (remaining <= 0 || !waitForFd(fd_, events, remaining)) {
            return false;
        }
    }

    return true;
}

bool TlsTransport::writeAll(const void* data, int len, int timeoutMs) {  // NOLINT(bugprone-easily-swappable-parameters)
    if (ssl_ == nullptr || fd_ < 0 || data == nullptr || len < 0) {
        return false;
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    const auto* in = static_cast<const uint8_t*>(data);
    int totalWritten = 0;

    while (totalWritten < len) {
        IoResult result;
        const int n = write(in + totalWritten, len - totalWritten, result);
        if (n > 0) {
            totalWritten += n;
            continue;
        }

        if (result == IoResult::Closed || result == IoResult::Error) {
            return false;
        }

        short events = (result == IoResult::WantRead) ? POLLIN : POLLOUT;
        const auto now = std::chrono::steady_clock::now();
        int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                .count());
        if (remaining <= 0 || !waitForFd(fd_, events, remaining)) {
            return false;
        }
    }

    return true;
}

void TlsTransport::shutdown() {
    if (!ssl_ || fd_ < 0) {
        return;
    }

    // 尝试优雅关闭，但不阻塞
    SSL_shutdown(ssl_.get());
    ssl_.reset();
    fd_ = -1;
    handshakeDone_ = false;
}

// ============================================
// SSL_CTX 工厂
// ============================================

std::unique_ptr<SSL_CTX, SslCtxDeleter> createServerTlsContext(
    const std::string& certPath,
    const std::string& keyPath,
    const std::string& caPath) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == nullptr) {
        LOG_ERROR("Failed to create server SSL_CTX: " + getOpenSslErrorString());
        return nullptr;
    }

    // 仅允许 TLS 1.2+
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    // 加载证书链
    if (SSL_CTX_use_certificate_chain_file(ctx, certPath.c_str()) != 1) {
        LOG_ERROR("Failed to load server certificate: " + certPath + ", " +
                  getOpenSslErrorString());
        SSL_CTX_free(ctx);
        return nullptr;
    }

    // 加载私钥
    if (SSL_CTX_use_PrivateKey_file(ctx, keyPath.c_str(), SSL_FILETYPE_PEM) != 1) {
        LOG_ERROR("Failed to load server private key: " + keyPath + ", " +
                  getOpenSslErrorString());
        SSL_CTX_free(ctx);
        return nullptr;
    }

    if (SSL_CTX_check_private_key(ctx) != 1) {
        LOG_ERROR("Server private key does not match certificate");
        SSL_CTX_free(ctx);
        return nullptr;
    }

    if (!caPath.empty()) {
        if (SSL_CTX_load_verify_locations(ctx, caPath.c_str(), nullptr) != 1) {
            LOG_ERROR("Failed to load client CA: " + caPath + ", " +
                      getOpenSslErrorString());
            SSL_CTX_free(ctx);
            return nullptr;
        }

        SSL_CTX_set_verify(ctx,
                           SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                           nullptr);
        SSL_CTX_set_verify_depth(ctx, 4);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }

    return std::unique_ptr<SSL_CTX, SslCtxDeleter>(ctx);
}

std::unique_ptr<SSL_CTX, SslCtxDeleter> createClientTlsContext(
    const std::string& caPath,
    const std::string& clientCertPath,
    const std::string& clientKeyPath) {
    // 客户端证书与私钥必须成对提供
    if (clientCertPath.empty() != clientKeyPath.empty()) {
        LOG_ERROR("Client certificate and key must be provided together");
        return nullptr;
    }

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == nullptr) {
        LOG_ERROR("Failed to create client SSL_CTX: " + getOpenSslErrorString());
        return nullptr;
    }

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (!caPath.empty()) {
        if (SSL_CTX_load_verify_locations(ctx, caPath.c_str(), nullptr) != 1) {
            LOG_ERROR("Failed to load server CA: " + caPath + ", " +
                      getOpenSslErrorString());
            SSL_CTX_free(ctx);
            return nullptr;
        }
    } else {
        // 使用系统默认证书存储
        SSL_CTX_set_default_verify_paths(ctx);
    }

    // 加载 mTLS 客户端证书（服务端要求客户端证书时使用）
    if (!clientCertPath.empty()) {
        if (SSL_CTX_use_certificate_chain_file(ctx, clientCertPath.c_str()) != 1) {
            LOG_ERROR("Failed to load client certificate: " + clientCertPath +
                      ", " + getOpenSslErrorString());
            SSL_CTX_free(ctx);
            return nullptr;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, clientKeyPath.c_str(),
                                        SSL_FILETYPE_PEM) != 1) {
            LOG_ERROR("Failed to load client private key: " + clientKeyPath +
                      ", " + getOpenSslErrorString());
            SSL_CTX_free(ctx);
            return nullptr;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            LOG_ERROR("Client private key does not match certificate");
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_verify_depth(ctx, 4);

    return std::unique_ptr<SSL_CTX, SslCtxDeleter>(ctx);
}

}  // namespace sshjump
