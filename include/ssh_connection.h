#pragma once
#include <libssh/callbacks.h>
#include <libssh/libssh.h>
#include <libssh/server.h>
#include "io_reactor.h"

namespace sshjump {
class SSHServer;
class InteractiveSession;

struct Terminal {
    std::string name = "xterm";
    int cols = 80;
    int rows = 24;
    bool changed = false;
    bool requested = false;
    void resize(int width, int height) {
        if (width > 0 && height > 0) {
            cols = std::min(width, 65535);
            rows = std::min(height, 65535);
            changed = true;
        }
    }
};

class SSHConnection : public NonCopyable {
public:
    SSHConnection(ssh_session session, SSHServer* server, std::string ip);
    ~SSHConnection();
    bool advance(Interest& io);
    void requestClose() { closing_ = true; }
    const std::string& getId() const { return connId_; }
    const std::string& getUsername() const { return username_; }
    const std::string& getClientIp() const { return clientIp_; }
    ssh_channel channel() const { return channel_; }
    Terminal& terminal() { return terminal_; }
    void activity(size_t bytes = 0);

private:
    static int onAuthPassword(ssh_session, const char*, const char*, void*);
    static int onAuthPublickey(ssh_session, const char*, ssh_key, char, void*);
    static int onMessage(ssh_session, ssh_message, void*);
    int handleAuthPassword(const char*, const char*);
    int handleAuthPublickey(const char*, ssh_key, char);
    int handleMessage(ssh_message);
    void handleChannelOpen(ssh_message);
    void handleChannelRequest(ssh_message);
    void updateActivity() { activity(); }

    using Clock = Interest::Clock;
    SSHServer* server_;
    std::string clientIp_, connId_, username_, rawCommand_;
    bool readyReported_ = false;
    std::atomic<bool> closing_{false};
    ssh_session session_;
    ssh_channel channel_ = nullptr;
    ssh_server_callbacks_struct serverCallbacks_{};
    ssh_channel_callbacks_struct channelCallbacks_{};
    Terminal terminal_;
    bool initialized_ = false, handshakeComplete_ = false, authenticated_ = false;
    bool interactiveSessionRequested_ = false;
    Clock::time_point accepted_ = Clock::now(), activity_ = accepted_, deadline_ = accepted_;
    std::unique_ptr<InteractiveSession> interactive_;
};
}  // namespace sshjump
