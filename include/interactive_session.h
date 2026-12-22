#pragma once
#include "asset_manager.h"
#include "ssh_connection.h"
#include "session_recorder.h"
#include "config_manager.h"

namespace sshjump {

// Direct targets must be unambiguous. Menu numbers refer to the rendered snapshot.
std::vector<AssetInfo> selectAssets(const std::string& input,
                                    const std::vector<AssetInfo>& assets, bool direct);

struct RecentAsset {
    std::string assetId, hostname;
    int accessCount = 0;
    std::chrono::system_clock::time_point lastAccess;
};

class InteractiveSession : public NonCopyable {
public:
    InteractiveSession(SSHConnection& connection, SSHServer& server, std::string direct);
    ~InteractiveSession();
    bool advance(Interest& io, bool& wantRead);

private:
    struct Dial;
    struct Target;
    using Clock = Interest::Clock;
    enum class State { Initial, Password, Confirm, Menu, Choose, Help, Dialing, Forward, Exit, Closing };
    void menu();
    void processLine(std::string value);
    void select(const std::string& input, bool direct);
    void begin(const AssetInfo& asset, bool attach = false);
    void finish(const std::string& error);
    bool setup(Interest& io);
    bool relay(Interest& io, bool& wantRead);
    bool flush();
    void showAssetMenu(const std::vector<AssetInfo>& assets, int page);
    void showEmptyAssetMenu();
    void showWelcome();
    void showHelp();
    void clearScreen();
    void sendToUser(const std::string& data);
    void recordRecentAccess(const std::string&, const std::string&);
    std::vector<RecentAsset> getRecentAssets(int limit);
    void loadRecentAssets();
    void saveRecentAssets();
    std::string getRecentAssetsFilePath() const;
    std::optional<AssetInfo> resolveRecentAsset(size_t index) const;

    SSHConnection& user_;
    SSHServer& server_;
    std::shared_ptr<AssetManager> assetManager_;
    std::shared_ptr<Dial> dial_;
    std::unique_ptr<Target> target_;
    std::unique_ptr<SessionRecorder> recorder_;
    std::string username_, directTarget_, line_, output_, password_, oldHash_;
    std::vector<AssetInfo> assets_, choices_;
    AssetInfo asset_;
    std::string targetUser_;
    State state_ = State::Initial;
    bool recordInput_ = false, recordingRequired_ = false, connectedOnce_ = false;
    bool leased_ = false, attach_ = false, userEof_ = false;
    Clock::time_point setupDeadline_, blockedSince_{}, closeDeadline_{};
    int currentPage_ = 0;
    std::vector<RecentAsset> recentAssets_;
    mutable std::mutex mutex_;
    static constexpr int ASSETS_PER_PAGE = 10;
};
}  // namespace sshjump
