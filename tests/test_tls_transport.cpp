/**
 * @file test_tls_transport.cpp
 * @brief TlsTransport 单元测试
 */

#include "test_framework.h"
#include "tls_transport.h"

#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <string>
#include <thread>

namespace {

bool generateSelfSignedCert(const std::string& certPath,
                            const std::string& keyPath) {
    const std::string cmd =
        "openssl req -x509 -newkey rsa:2048 -keyout " + keyPath +
        " -out " + certPath +
        " -days 1 -nodes -subj '/CN=localhost'"
        " -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' 2>/dev/null";
    return std::system(cmd.c_str()) == 0;
}

void closeFd(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}

}  // namespace

TEST(tls_context_invalid_paths, "TLS") {
    auto serverCtx = sshjump::createServerTlsContext(
        "/nonexistent/cert.pem", "/nonexistent/key.pem");
    ASSERT_NULL(serverCtx);

    auto clientCtx = sshjump::createClientTlsContext("/nonexistent/ca.pem");
    ASSERT_NULL(clientCtx);
    return true;
}

TEST(tls_handshake_and_transfer, "TLS") {
    TempDirectory tmpDir;
    const std::string certPath = tmpDir.filePath("test_cert.pem");
    const std::string keyPath = tmpDir.filePath("test_key.pem");

    ASSERT_TRUE(generateSelfSignedCert(certPath, keyPath));

    auto serverCtx = sshjump::createServerTlsContext(certPath, keyPath);
    ASSERT_NOT_NULL(serverCtx);

    auto clientCtx = sshjump::createClientTlsContext(certPath);
    ASSERT_NOT_NULL(clientCtx);

    int fds[2] = {-1, -1};
    ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

    const std::string request = "hello tls";
    const std::string response = "world tls";

    std::atomic<bool> serverOk{false};
    std::thread serverThread([&]() {
        sshjump::TlsTransport tls;
        ASSERT_TRUE(tls.setupServer(serverCtx.get(), fds[0]));
        ASSERT_TRUE(tls.handshake(5000));

        char buffer[64] = {0};
        ASSERT_TRUE(tls.readAll(buffer, static_cast<int>(request.size()), 5000));
        ASSERT_EQ(request, std::string(buffer, request.size()));

        ASSERT_TRUE(tls.writeAll(response.data(),
                                 static_cast<int>(response.size()), 5000));
        tls.shutdown();
        serverOk = true;
    });

    sshjump::TlsTransport clientTls;
    ASSERT_TRUE(clientTls.setupClient(clientCtx.get(), fds[1]));
    ASSERT_TRUE(clientTls.handshake(5000));

    ASSERT_TRUE(clientTls.writeAll(request.data(),
                                   static_cast<int>(request.size()), 5000));

    char buffer[64] = {0};
    ASSERT_TRUE(clientTls.readAll(buffer, static_cast<int>(response.size()),
                                  5000));
    ASSERT_EQ(response, std::string(buffer, response.size()));

    clientTls.shutdown();
    serverThread.join();

    closeFd(fds[0]);
    closeFd(fds[1]);

    ASSERT_TRUE(serverOk.load());
    return true;
}

TEST(tls_handshake_fails_with_wrong_ca, "TLS") {
    TempDirectory tmpDir;
    const std::string certPath = tmpDir.filePath("test_cert.pem");
    const std::string keyPath = tmpDir.filePath("test_key.pem");
    const std::string wrongCaPath = tmpDir.filePath("wrong_ca.pem");

    ASSERT_TRUE(generateSelfSignedCert(certPath, keyPath));

    // 生成另一份自签证书作为“错误 CA”
    const std::string wrongCmd =
        "openssl req -x509 -newkey rsa:2048 -keyout " + wrongCaPath +
        " -out " + wrongCaPath +
        " -days 1 -nodes -subj '/CN=wrong' 2>/dev/null";
    ASSERT_EQ(0, std::system(wrongCmd.c_str()));

    auto serverCtx = sshjump::createServerTlsContext(certPath, keyPath);
    ASSERT_NOT_NULL(serverCtx);

    auto clientCtx = sshjump::createClientTlsContext(wrongCaPath);
    ASSERT_NOT_NULL(clientCtx);

    int fds[2] = {-1, -1};
    ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

    std::atomic<bool> serverDone{false};
    std::thread serverThread([&]() {
        sshjump::TlsTransport tls;
        if (tls.setupServer(serverCtx.get(), fds[0])) {
            // 服务器握手应失败或超时
            tls.handshake(2000);
        }
        tls.shutdown();
        serverDone = true;
    });

    sshjump::TlsTransport clientTls;
    ASSERT_TRUE(clientTls.setupClient(clientCtx.get(), fds[1]));
    // 客户端校验服务器证书失败，握手不应成功
    ASSERT_FALSE(clientTls.handshake(2000));
    clientTls.shutdown();

    serverThread.join();
    closeFd(fds[0]);
    closeFd(fds[1]);

    ASSERT_TRUE(serverDone.load());
    return true;
}

TEST(tls_setup_rejects_invalid_fd, "TLS") {
    TempDirectory tmpDir;
    const std::string certPath = tmpDir.filePath("test_cert.pem");
    const std::string keyPath = tmpDir.filePath("test_key.pem");
    ASSERT_TRUE(generateSelfSignedCert(certPath, keyPath));

    auto serverCtx = sshjump::createServerTlsContext(certPath, keyPath);
    ASSERT_NOT_NULL(serverCtx);

    sshjump::TlsTransport tls;
    ASSERT_FALSE(tls.setupServer(serverCtx.get(), -1));
    ASSERT_FALSE(tls.handshake(1000));
    return true;
}
