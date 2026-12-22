/**
 * @file asset_manager.cpp
 * @brief 资产管理器实现
 */

#include "asset_manager.h"
#include <algorithm>
#include <fnmatch.h>
#include <charconv>

#include <nlohmann/json.hpp>

namespace sshjump {

// ============================================
// AssetInfo 实现
// ============================================

std::string AssetInfo::toJson() const {
    // 使用 nlohmann::json 构造，确保字段值中的特殊字符（" \ 控制字符等）
    // 被正确转义，杜绝手动拼接字符串造成的 JSON 注入。
    nlohmann::json j;
    j["id"] = id;
    j["hostname"] = hostname;
    j["ipAddress"] = ipAddress;
    j["osType"] = osType;
    j["description"] = description;
    j["isOnline"] = isOnline;
    return j.dump();
}

AssetInfo AssetInfo::fromJson(const std::string& jsonStr) {
    AssetInfo info;
    try {
        nlohmann::json j = nlohmann::json::parse(jsonStr);
        if (j.contains("id") && j["id"].is_string()) {
            info.id = j["id"];
        }
        if (j.contains("hostname") && j["hostname"].is_string()) {
            info.hostname = j["hostname"];
        }
        if (j.contains("ipAddress") && j["ipAddress"].is_string()) {
            info.ipAddress = j["ipAddress"];
        }
        if (j.contains("osType") && j["osType"].is_string()) {
            info.osType = j["osType"];
        }
        if (j.contains("description") && j["description"].is_string()) {
            info.description = j["description"];
        }
        if (j.contains("isOnline") && j["isOnline"].is_boolean()) {
            info.isOnline = j["isOnline"];
        }
    } catch (const std::exception& e) {
        LOG_ERROR("Failed to parse asset JSON: " + std::string(e.what()));
    }
    return info;
}

AssetInfo AssetInfo::fromAgentInfo(const AgentInfo& agent) {
    AssetInfo asset;
    asset.id = agent.agentId;
    asset.hostname = agent.hostname;
    asset.ipAddress = agent.ipAddress;
    asset.services = agent.services;
    asset.isOnline = agent.isOnline;
    // 可以从 metadata 中提取更多信息
    return asset;
}

// ============================================
// UserPermission 实现
// ============================================

bool UserPermission::canAccess(const std::string& assetId, const std::string& hostname) const {
    // 检查是否被拒绝
    for (const auto& denied : deniedAssets) {
        if (denied == assetId || denied == hostname) {
            return false;
        }
    }
    
    // 检查是否允许所有
    if (allowAll) {
        return true;
    }
    
    // 检查是否在允许列表中
    if (std::find(allowedAssets.begin(), allowedAssets.end(), assetId) != allowedAssets.end()) {
        return true;
    }
    
    // 检查模式匹配
    for (const auto& pattern : allowedPatterns) {
        if (fnmatch(pattern.c_str(), hostname.c_str(), 0) == 0) {
            return true;
        }
    }
    
    return false;
}

// ============================================
// AssetManager 实现
// ============================================

AssetManager::AssetManager()
    : refreshTimer_(std::make_unique<TimerThread>()) {
}

AssetManager::~AssetManager() {
    if (refreshTimer_) {
        refreshTimer_->stop();
    }
}

bool AssetManager::initialize(std::shared_ptr<ClusterManager> clusterManager) {
    clusterManager_ = clusterManager;
    
    // 立即同步一次
    syncFromCluster();
    
    // 启动定时刷新 (每 5 秒，便于快速同步 Agent 变化)
    refreshTimer_->start();
    refreshTimer_->scheduleRepeat(std::chrono::seconds(5), [this]() {
        this->refreshAssets();
    });
    
    LOG_INFO("AssetManager initialized with " + std::to_string(assets_.size()) + " assets");
    return true;
}

std::vector<AssetInfo> AssetManager::getAllAssets(bool onlineOnly) {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    
    std::vector<AssetInfo> result;
    for (const auto& pair : assets_) {
        if (!onlineOnly || pair.second.isOnline) {
            result.push_back(pair.second);
        }
    }
    
    // 按主机名排序
    std::sort(result.begin(), result.end(), 
              [](const AssetInfo& a, const AssetInfo& b) {
                  return std::tie(a.hostname, a.id) < std::tie(b.hostname, b.id);
              });
    
    return result;
}

std::vector<AssetInfo> AssetManager::getUserAssets(const std::string& username, bool onlineOnly) {
    auto allAssets = getAllAssets(onlineOnly);

    // 检查用户权限
    auto perm = getUserPermission(username);
    if (!perm) {
        // 没有配置权限，默认拒绝访问所有资产（安全策略）
        LOG_WARN("User " + username + " has no permission configured, denying access to all assets");
        return {};
    }

    // 过滤有权限访问的资产
    std::vector<AssetInfo> result;
    for (const auto& asset : allAssets) {
        if (perm->canAccess(asset.id, asset.hostname)) {
            result.push_back(asset);
        }
    }

    return result;
}

std::optional<AssetInfo> AssetManager::getAssetById(const std::string& id) {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    
    auto it = assets_.find(id);
    if (it != assets_.end()) {
        return it->second;
    }
    
    return std::nullopt;
}

std::vector<AssetInfo> AssetManager::searchAssetsByHostname(const std::string& pattern) {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    
    std::vector<AssetInfo> result;
    std::string lowerPattern = pattern;
    std::transform(lowerPattern.begin(), lowerPattern.end(), lowerPattern.begin(), ::tolower);
    
    for (const auto& pair : assets_) {
        std::string lowerHostname = pair.second.hostname;
        std::transform(lowerHostname.begin(), lowerHostname.end(), lowerHostname.begin(), ::tolower);
        
        if (lowerHostname.find(lowerPattern) != std::string::npos) {
            result.push_back(pair.second);
        }
    }
    
    return result;
}

std::vector<AssetInfo> AssetManager::searchAssetsByTag(const std::string& tag) {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    
    std::vector<AssetInfo> result;
    
    for (const auto& pair : assets_) {
        for (const auto& assetTag : pair.second.tags) {
            if (assetTag == tag) {
                result.push_back(pair.second);
                break;
            }
        }
    }
    
    return result;
}

void AssetManager::refreshAssets() {
    syncFromCluster();
}

void AssetManager::syncFromCluster() {
    if (!clusterManager_) {
        return;
    }
    
    std::unique_lock<std::shared_mutex> lock(mutex_);
    
    // 获取所有在线 Agent
    auto agents = clusterManager_->getAllAgents();
    
    // 更新资产列表
    std::set<std::string> currentIds;
    for (const auto& agent : agents) {
        if (!agent) continue;
        
        currentIds.insert(agent->agentId);
        
        auto it = assets_.find(agent->agentId);
        if (it == assets_.end()) {
            // 新资产
            AssetInfo asset = AssetInfo::fromAgentInfo(*agent);
            assets_[agent->agentId] = asset;
            
            // 触发新增回调
            for (auto& callback : changeCallbacks_) {
                callback(asset, true);
            }
        } else {
            // 更新现有资产
            it->second.hostname = agent->hostname;
            it->second.ipAddress = agent->ipAddress;
            it->second.services = agent->services;
            it->second.isOnline = agent->isOnline;
        }
    }
    
    // 移除离线的资产
    for (auto it = assets_.begin(); it != assets_.end();) {
        if (currentIds.find(it->first) == currentIds.end()) {
            // 资产离线
            it->second.isOnline = false;
            
            // 触发移除回调
            for (auto& callback : changeCallbacks_) {
                callback(it->second, false);
            }
            ++it;
        } else {
            ++it;
        }
    }
}

bool AssetManager::loadUserPermissions(const std::string& configPath) {
    // Parse and publish a complete snapshot. A failed reload clears old grants.
    std::unordered_map<std::string, UserPermission> next;
    std::ifstream input(configPath);
    std::string line;
    std::set<std::string> keys;
    UserPermission* rule = nullptr;
    size_t number = 0;
    auto reject = [&]() {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        userPermissions_.clear();
        LOG_ERROR("Cannot load permissions at " + configPath + " line " + std::to_string(number));
        return false;
    };
    if (!input) return reject();
    while (std::getline(input, line)) {
        ++number;
        line = trimString(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line[0] == '[') {
            if (line.compare(0, 6, "[user:") || line.back() != ']') return reject();
            auto name = trimString(line.substr(6, line.size() - 7));
            if (name.empty() || next.count(name)) return reject();
            rule = &next[name];
            rule->username = name;
            keys.clear();
            continue;
        }
        const auto pos = line.find('=');
        if (!rule || pos == std::string::npos) return reject();
        auto key = trimString(line.substr(0, pos));
        auto value = trimString(line.substr(pos + 1));
        if (value.empty() || !keys.insert(key).second) return reject();
        if (key == "allow_all" || key == "need_approval") {
            if (value != "true" && value != "false" && value != "1" && value != "0") return reject();
            (key == "allow_all" ? rule->allowAll : rule->needApproval) = value == "true" || value == "1";
        } else if (key == "max_sessions") {
            auto end = value.data() + value.size();
            auto result = std::from_chars(value.data(), end, rule->maxSessions);
            if (result.ec != std::errc{} || result.ptr != end || rule->maxSessions < 1) return reject();
        } else if (key == "target_user") {
            rule->targetUser = value;
        } else {
            auto* list = key == "allowed_assets" ? &rule->allowedAssets :
                         key == "allowed_patterns" ? &rule->allowedPatterns :
                         key == "denied_assets" ? &rule->deniedAssets : nullptr;
            if (!list || value.back() == ',') return reject();
            for (const auto& item : splitString(value, ',')) {
                if (trimString(item).empty()) return reject();
                list->push_back(trimString(item));
            }
        }
    }
    if (input.bad() || next.empty()) return reject();
    std::unique_lock<std::shared_mutex> lock(mutex_);
    userPermissions_.swap(next);
    return true;
}

void AssetManager::upsertUserPermission(const UserPermission& permission) {
    if (permission.username.empty()) {
        return;
    }

    std::unique_lock<std::shared_mutex> lock(mutex_);
    userPermissions_[permission.username] = permission;
}

std::optional<UserPermission> AssetManager::getUserPermission(const std::string& username) {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    
    auto it = userPermissions_.find(username);
    if (it != userPermissions_.end()) {
        return it->second;
    }
    
    // 如果没有找到配置，返回默认权限 (拒绝所有)
    return std::nullopt;
}

bool AssetManager::canUserAccess(const std::string& username, const std::string& assetId) {
    auto perm = getUserPermission(username);
    if (!perm) {
        return false;
    }
    
    auto asset = getAssetById(assetId);
    if (!asset) {
        return false;
    }
    
    return perm->canAccess(assetId, asset->hostname);
}

void AssetManager::onAssetChanged(std::function<void(const AssetInfo&, bool added)> callback) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    changeCallbacks_.push_back(callback);
}

} // namespace sshjump
