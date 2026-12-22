// Loopback-only driver. A bounded set of workers owns one session at a time.
// A larger requested size adds logins. Repeating the size probes every live menu.
#include <libssh/libssh.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
constexpr int kWorkers = 24;
constexpr int kMaxSessions = 10000;

struct Keys {
    ssh_key identity = nullptr;
    ssh_key host = nullptr;
    bool load() {
        return ssh_pki_import_privkey_file("client", nullptr, nullptr, nullptr, &identity) == SSH_OK &&
               ssh_pki_import_pubkey_file("jump_ecdsa.pub", &host) == SSH_OK;
    }
    ~Keys() {
        ssh_key_free(identity);
        ssh_key_free(host);
    }
};

struct Client {
    ssh_session session = ssh_new();
    ssh_channel channel = nullptr;

    ~Client() {
        if (channel) ssh_channel_free(channel);
        if (session) {
            ssh_disconnect(session);
            ssh_free(session);
        }
    }

    bool login(int port, const Keys& keys) {
        const long timeout = 20;
        const int on = 1;
        const bool readConfig = false;
        if (!session ||
            ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &readConfig) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_HOST, "127.0.0.1") != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_USER, "bench") != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_PORT, &port) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_NODELAY, &on) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_HOSTKEYS, "ecdsa-sha2-nistp256") != SSH_OK ||
            ssh_connect(session) != SSH_OK) return false;

        ssh_key peer = nullptr;
        if (ssh_get_server_publickey(session, &peer) != SSH_OK) return false;
        bool trusted = ssh_key_cmp(peer, keys.host, SSH_KEY_CMP_PUBLIC) == 0;
        ssh_key_free(peer);
        if (!trusted || ssh_userauth_publickey(session, nullptr, keys.identity) != SSH_AUTH_SUCCESS)
            return false;
        channel = ssh_channel_new(session);
        return channel && ssh_channel_open_session(channel) == SSH_OK &&
               ssh_channel_request_shell(channel) == SSH_OK;
    }

    bool menu(bool refresh) {
        if (refresh && ssh_channel_write(channel, "r\n", 2) != 2) return false;
        std::string data;
        const auto end = Clock::now() + std::chrono::seconds(20);
        while (data.size() < 65536 && Clock::now() < end) {
            char buffer[4096];
            int n = ssh_channel_read_timeout(channel, buffer, sizeof(buffer), 0, 20000);
            if (n <= 0) return false;
            data.append(buffer, n);
            if (data.find(">\033[0m ") != std::string::npos)
                return data.find("资产列表") != std::string::npos &&
                       data.find("perf.local") != std::string::npos &&
                       (!refresh || data.find("正在刷新") != std::string::npos);
        }
        return false;
    }
};

using Clients = std::vector<std::unique_ptr<Client>>;

bool batch(Clients& clients, int port, int size) {
    const bool refresh = size == static_cast<int>(clients.size());
    const int first = refresh ? 0 : static_cast<int>(clients.size());
    clients.resize(size);
    std::vector<double> elapsed(size - first);
    std::atomic<int> next{first};
    std::atomic<bool> failed{false};
    std::vector<std::thread> workers;
    for (int i = 0; i < std::min(kWorkers, size - first); ++i) {
        workers.emplace_back([&] {
            Keys keys;
            if (!refresh && !keys.load()) {
                failed = true;
                return;
            }
            while (!failed) {
                int index = next.fetch_add(1);
                if (index >= size) break;
                auto& client = clients[index];
                const auto start = Clock::now();
                if (!refresh) client = std::make_unique<Client>();
                if ((!refresh && !client->login(port, keys)) || !client->menu(refresh)) {
                    if (!failed.exchange(true))
                        std::fprintf(stderr, "SSH %s failed at %d: %s\n",
                                     refresh ? "refresh" : "login", index,
                                     client->session ? ssh_get_error(client->session) : "allocation");
                    return;
                }
                elapsed[index - first] =
                    std::chrono::duration<double, std::milli>(Clock::now() - start).count();
            }
        });
    }
    for (auto& worker : workers) worker.join();
    if (failed) return false;
    std::sort(elapsed.begin(), elapsed.end());
    std::cout << elapsed.size();
    for (int p : {50, 95, 99}) std::cout << ' ' << elapsed[(p * elapsed.size() - 1) / 100];
    std::cout << std::endl;
    return true;
}
}  // namespace

int main() {
    int port = 0, size = 0;
    if (!(std::cin >> port) || port < 1024 || port > 65535 || ssh_init() != SSH_OK) return 1;
    Clients clients;
    while (std::cin >> size) {
        if (size < 1 || size > kMaxSessions || size < static_cast<int>(clients.size()) ||
            !batch(clients, port, size)) return 1;
    }
    clients.clear();
    return ssh_finalize() == SSH_OK ? 0 : 1;
}
