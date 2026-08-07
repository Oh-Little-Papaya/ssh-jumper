/**
 * @file tls_transport.h
 * @brief 基于 OpenSSL 的可选 TLS 传输层封装
 *
 * 用于 Agent 控制通道，支持服务器端（非阻塞）和客户端（阻塞）两种模式。
 * 应用层仍保留 AES-GCM 加密；TLS 提供传输层加密与证书校验。
 */

#ifndef SSH_JUMP_TLS_TRANSPORT_H
#define SSH_JUMP_TLS_TRANSPORT_H

#include <memory>
#include <string>

#include <openssl/ssl.h>

namespace sshjump {

struct SslDeleter {
    void operator()(SSL* ssl) const {
        if (ssl) {
            SSL_free(ssl);
        }
    }
};

struct SslCtxDeleter {
    void operator()(SSL_CTX* ctx) const {
        if (ctx) {
            SSL_CTX_free(ctx);
        }
    }
};

/**
 * @brief TLS 传输封装
 *
 * 非线程安全：调用者需保证同一时刻只有一个线程访问该对象。
 * 在服务器端，对象通常在事件循环线程中使用；
 * 在客户端，对象通常在单一工作线程中使用。
 */
class TlsTransport {
public:
    enum class HandshakeResult { Complete, WantRead, WantWrite, Error };
    enum class IoResult { Ok, WantRead, WantWrite, Closed, Error };

    TlsTransport();
    ~TlsTransport();

    // 禁止拷贝，允许移动
    TlsTransport(const TlsTransport&) = delete;
    TlsTransport& operator=(const TlsTransport&) = delete;
    TlsTransport(TlsTransport&&) noexcept = default;
    TlsTransport& operator=(TlsTransport&&) noexcept = default;

    /**
     * @brief 关联到服务器端 SSL 上下文与 fd
     * @param ctx  已配置好的服务器 SSL_CTX（必须在该对象生命周期内有效）
     * @param fd   已 accept 的 socket fd
     * @return true 成功
     */
    bool setupServer(SSL_CTX* ctx, int fd);

    /**
     * @brief 关联到客户端 SSL 上下文与 fd
     * @param ctx  已配置好的客户端 SSL_CTX
     * @param fd   已 connect 的 socket fd
     * @param expectedHost 期望的服务端主机名（可为 IP）；非空时启用
     *        证书主机名校验（SSL_set1_host，支持 IP SAN），并对非 IP
     *        字面量设置 SNI
     * @return true 成功
     */
    bool setupClient(SSL_CTX* ctx, int fd, const std::string& expectedHost = "");

    /**
     * @brief 执行一次握手步骤（非阻塞）
     */
    HandshakeResult handshake();

    /**
     * @brief 阻塞式握手，带超时
     * @param timeoutMs 超时时间（毫秒）
     * @return true 握手成功
     */
    bool handshake(int timeoutMs);

    /**
     * @brief 非阻塞读
     * @param buf    输出缓冲区
     * @param len    缓冲区大小
     * @param result 详细结果状态
     * @return 读取到的字节数；<= 0 时需结合 result 判断
     */
    int read(void* buf, int len, IoResult& result);

    /**
     * @brief 非阻塞写
     * @param data   待写入数据
     * @param len    数据长度
     * @param result 详细结果状态
     * @return 写入的字节数；<= 0 时需结合 result 判断
     */
    int write(const void* data, int len, IoResult& result);

    /**
     * @brief 阻塞式读取指定长度，带超时
     */
    bool readAll(void* buf, int len, int timeoutMs);

    /**
     * @brief 阻塞式写入指定长度，带超时
     */
    bool writeAll(const void* data, int len, int timeoutMs);

    /**
     * @brief 尝试优雅关闭 TLS 连接
     */
    void shutdown();

    int getFd() const { return fd_; }
    bool handshakeDone() const { return handshakeDone_; }

private:
    std::unique_ptr<SSL, SslDeleter> ssl_;
    int fd_ = -1;
    bool handshakeDone_ = false;
};

/**
 * @brief 创建服务器端 TLS 上下文
 * @param certPath  服务器证书路径（PEM 格式，必须）
 * @param keyPath   服务器私钥路径（PEM 格式，必须）
 * @param caPath    客户端 CA 证书路径；非空时启用 mTLS
 */
std::unique_ptr<SSL_CTX, SslCtxDeleter> createServerTlsContext(
    const std::string& certPath,
    const std::string& keyPath,
    const std::string& caPath = "");

/**
 * @brief 创建客户端 TLS 上下文
 * @param caPath         服务端 CA 证书路径；为空时使用系统默认证书存储
 * @param clientCertPath 客户端证书路径（PEM，可选）；与 clientKeyPath
 *        一起提供时用于 mTLS 客户端认证
 * @param clientKeyPath  客户端私钥路径（PEM，可选）
 */
std::unique_ptr<SSL_CTX, SslCtxDeleter> createClientTlsContext(
    const std::string& caPath = "",
    const std::string& clientCertPath = "",
    const std::string& clientKeyPath = "");

}  // namespace sshjump

#endif  // SSH_JUMP_TLS_TRANSPORT_H
