#pragma once

#include <Frame.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using MacAddress = std::array<uint8_t, 6>;
using NetworkClock = std::chrono::steady_clock;
using NetworkTimePoint = NetworkClock::time_point;

enum class NetworkRole { Unknown, AccessPoint, AdHoc };
enum class LinkEvidence {
    DataObserved,
    AssociationRequested,
    AssociationSucceeded,
    DisconnectObserved,
};

struct TrafficCounters {
    uint64_t managementFrames = 0;
    uint64_t controlFrames = 0;
    uint64_t dataFrames = 0;
    uint64_t capturedBytes = 0;
    uint64_t uplinkBytes = 0;
    uint64_t downlinkBytes = 0;
    uint64_t retries = 0;
};

struct ActivityStats {
    double dataFramesPerSecond = 0;
    double managementFramesPerSecond = 0;
    double uplinkBytesPerSecond = 0;
    double downlinkBytesPerSecond = 0;
    size_t recentStations = 0;
};

struct NetworkInfo {
    MacAddress bssid{};
    std::optional<std::string> ssid;
    NetworkRole role = NetworkRole::Unknown;
    std::optional<uint16_t> frequencyMhz;
    // Signal is updated only by a frame transmitted by this BSSID.
    std::optional<int8_t> signalDbm;
    NetworkTimePoint firstSeen{};
    NetworkTimePoint lastSeen{};
    std::optional<NetworkTimePoint> lastDataSeen;
    bool stale = false;
    TrafficCounters totals;
    ActivityStats activity;
};

struct StationInfo {
    MacAddress mac{};
    NetworkTimePoint firstSeen{};
    NetworkTimePoint lastSeen{};
    bool stale = false;
    TrafficCounters totals;
};

struct LinkInfo {
    MacAddress bssid{};
    MacAddress station{};
    NetworkTimePoint firstSeen{};
    NetworkTimePoint lastSeen{};
    std::optional<NetworkTimePoint> lastDataSeen;
    std::optional<NetworkTimePoint> associationRequestedAt;
    std::optional<NetworkTimePoint> associationSucceededAt;
    std::optional<NetworkTimePoint> disconnectObservedAt;
    LinkEvidence evidence = LinkEvidence::DataObserved;
    bool stale = false;
    TrafficCounters totals;
};

struct NetworkSnapshot {
    std::vector<NetworkInfo> networks;
    std::vector<StationInfo> stations;
    std::vector<LinkInfo> links;
    uint64_t observedFrames = 0;
    uint64_t unassignedControlFrames = 0;
    uint64_t unassignedDataFrames = 0;
};

// Single-threaded passive observations. A MAC/BSSID is an observed identity;
// links and timestamps do not assert that a station is currently connected.
class NetworkMapModule {
public:
    using Clock = NetworkClock;
    using TimePoint = NetworkTimePoint;
    static constexpr std::chrono::seconds ActivityWindow{5};
    static constexpr std::chrono::seconds RecentStationWindow{10};
    static constexpr std::chrono::seconds StaleAfter{30};

    void observe(const Frame& frame, TimePoint now);
    void tick(TimePoint now);
    NetworkSnapshot snapshot() const;

private:
    struct Bucket {
        int64_t second = std::numeric_limits<int64_t>::min();
        TrafficCounters counters;
    };
    struct NetworkState {
        NetworkInfo info;
        std::array<Bucket, 5> buckets{};
    };

    NetworkState& network(const MacAddress& bssid, TimePoint now);
    StationInfo& station(const MacAddress& mac, TimePoint now);
    LinkInfo& link(const MacAddress& bssid, const MacAddress& mac, TimePoint now);
    void count(NetworkState& network, const TrafficCounters& counters, TimePoint now);

    std::map<MacAddress, NetworkState> networks_;
    std::map<MacAddress, StationInfo> stations_;
    std::map<std::pair<MacAddress, MacAddress>, LinkInfo> links_;
    uint64_t observedFrames_ = 0;
    uint64_t unassignedControlFrames_ = 0;
    uint64_t unassignedDataFrames_ = 0;
};
