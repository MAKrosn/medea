#pragma once

#include <Frame.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

using MacAddress = std::array<uint8_t, 6>;
using NetworkClock = std::chrono::steady_clock;
using NetworkTimePoint = NetworkClock::time_point;

enum class NetworkRole { Unknown, AccessPoint, AdHoc };
enum class LinkEvidence {
    DataObserved,
    PowerSaveObserved,
    ControlObserved,
    AssociationRequested,
    AssociationSucceeded,
    DisconnectObserved,
};

// Association state describes the latest evidence captured for this link.
// Inferred devices have data or control evidence linking them to a BSS;
// an observed successful response is required for Associated.
enum class ConnectionState {
    Inferred,
    AssociationRequested,
    Associated,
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

struct BroadcastStats {
    uint64_t broadcastFrames = 0;
    uint64_t broadcastBytes = 0;
    uint64_t multicastFrames = 0;
    uint64_t multicastBytes = 0;
};

struct ActivityStats {
    double dataFramesPerSecond = 0;
    double managementFramesPerSecond = 0;
    double uplinkBytesPerSecond = 0;
    double downlinkBytesPerSecond = 0;
    size_t recentStations = 0;
};

struct StationInfo {
    MacAddress mac{};
    std::string id;
    NetworkTimePoint firstSeen{};
    NetworkTimePoint lastSeen{};
    bool stale = false;
    std::optional<uint16_t> frequencyMhz;
    std::optional<int8_t> signalDbm;
    std::optional<NetworkTimePoint> lastTransmitted;
    TrafficCounters totals;
};

struct LinkInfo {
    MacAddress bssid{};
    MacAddress station{};
    NetworkTimePoint firstSeen{};
    NetworkTimePoint lastSeen{};
    std::optional<NetworkTimePoint> lastDataSeen;
    std::optional<NetworkTimePoint> lastPowerSaveSeen;
    std::optional<NetworkTimePoint> associationRequestedAt;
    std::optional<NetworkTimePoint> associationSucceededAt;
    std::optional<NetworkTimePoint> disconnectObservedAt;
    LinkEvidence evidence = LinkEvidence::DataObserved;
    ConnectionState state = ConnectionState::Inferred;
    std::optional<uint16_t> frequencyMhz;
    // Signal is updated only by this station's own transmissions.
    std::optional<int8_t> signalDbm;
    bool stale = false;
    TrafficCounters totals;
};

struct NetworkInfo {
    MacAddress bssid{};
    std::string id;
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
    BroadcastStats groupTraffic;
    // Per-BSSID device observations, including pending and historical links.
    // Populated in snapshots; counters belong to this BSSID alone.
    std::vector<LinkInfo> devices;
};

// One unicast conversation per unordered endpoint pair, across network contexts,
// frame types and capture frequencies. Up means A -> B; down means B -> A. A known
// BSSID endpoint is placed at B. A receiver-only frame uses A=receiver, B=unknown.
struct CommunicationInfo {
    std::optional<MacAddress> endpointA;
    std::optional<MacAddress> endpointB;
    // Context comes from an explicit BSSID or a uniquely identified AP endpoint.
    std::optional<MacAddress> bssid;
    std::vector<MacAddress> observedBssids;
    std::optional<uint16_t> frequencyMhz;
    uint64_t frames = 0;
    uint64_t capturedBytes = 0;
    uint64_t capturedDataBytes = 0;
    uint64_t uplinkFrames = 0;
    uint64_t downlinkFrames = 0;
    uint64_t uplinkBytes = 0;
    uint64_t downlinkBytes = 0;
    NetworkTimePoint firstSeen{};
    NetworkTimePoint lastSeen{};
};

struct UnparsedCaptureInfo {
    std::string reason;
    uint64_t frames = 0;
    // Raw capture bytes, including radiotap when present/valid.
    uint64_t capturedBytes = 0;
    NetworkTimePoint firstSeen{};
    NetworkTimePoint lastSeen{};
};

struct CaptureTypeStats {
    // Frame-control classification of all received captures, including rejected
    // payloads and unsupported subtypes. Unreadable frame controls stay unknown.
    std::array<std::array<uint64_t, 16>, 4> bySubtype{};
    uint64_t unknown = 0;
};

struct NetworkSnapshot {
    std::vector<NetworkInfo> networks;
    std::vector<StationInfo> stations;
    std::map<MacAddress, std::string> groupTransmitters;
    std::vector<LinkInfo> links;
    std::vector<CommunicationInfo> communications;
    std::vector<UnparsedCaptureInfo> unparsedCaptures;
    std::vector<UnparsedCaptureInfo> headerOnlyReasons;
    CaptureTypeStats captureTypes;
    BroadcastStats unassignedGroupTraffic;
    uint64_t receivedCaptures = 0;
    uint64_t rejectedCaptures = 0;
    uint64_t observedFrames = 0;
    uint64_t headerOnlyFrames = 0;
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
    static constexpr std::chrono::seconds PendingControlWindow{5};
    static constexpr size_t MaximumPendingControls = 256;

    void observe(const Frame& frame, TimePoint now);
    // Account for every raw capture, including parser failures. On success the
    // optional output receives the normalized frame; failure leaves it intact.
    bool observeCapture(const uint8_t* buffer, size_t length, TimePoint now, Frame* parsed = nullptr);
    void tick(TimePoint now);
    NetworkSnapshot snapshot() const;
    // Look up an observed identity without allocating a new ID.
    std::optional<std::string> findIdentityId(const MacAddress& mac) const;

private:
    struct Bucket {
        int64_t second = std::numeric_limits<int64_t>::min();
        TrafficCounters counters;
    };
    struct NetworkState {
        NetworkInfo info;
        std::array<Bucket, 5> buckets{};
    };
    struct ControlObservation {
        MacAddress receiver{};
        MacAddress transmitter{};
        std::optional<uint16_t> frequencyMhz;
        std::optional<int8_t> signalDbm;
        TrafficCounters counters;
        TimePoint seen{};
    };
    struct CommunicationState {
        // Counts are stored in stable MAC order. Snapshot orientation can put
        // an identified AP at B without changing the key or losing history.
        CommunicationInfo info;
        std::set<MacAddress> bssids;
        std::optional<TimePoint> frequencySeen;
    };

    std::string identityId(const MacAddress& mac);
    NetworkState& network(const MacAddress& bssid, TimePoint now);
    StationInfo& station(const MacAddress& mac, TimePoint now);
    LinkInfo& link(const MacAddress& bssid, const MacAddress& mac, TimePoint now);
    void count(NetworkState& network, const TrafficCounters& counters, TimePoint now);
    bool assignControl(const ControlObservation& observation);
    void resolvePendingControls(TimePoint now);
    void rememberControl(ControlObservation observation, TimePoint now);
    bool isAccessPoint(const MacAddress& mac) const;
    void recordCommunication(const Frame& frame, TimePoint now);
    void observeFrame(const Frame& frame, TimePoint now, bool countType);

    // Full MAC addresses encoded in base64 stay stable across runs and roles.
    std::map<MacAddress, std::string> identityIds_;
    std::map<MacAddress, NetworkState> networks_;
    std::map<MacAddress, StationInfo> stations_;
    std::map<MacAddress, std::string> groupTransmitters_;
    std::map<std::pair<MacAddress, MacAddress>, LinkInfo> links_;
    std::deque<ControlObservation> pendingControls_;
    using CommunicationKey = std::pair<std::optional<MacAddress>, std::optional<MacAddress>>;
    std::map<CommunicationKey, CommunicationState> communications_;
    std::map<std::optional<MacAddress>, BroadcastStats> groupTraffic_;
    std::map<std::string, UnparsedCaptureInfo> unparsedCaptures_;
    std::map<std::string, UnparsedCaptureInfo> headerOnlyReasons_;
    CaptureTypeStats captureTypes_;
    uint64_t headerOnlyFrames_ = 0;
    uint64_t rejectedCaptures_ = 0;
    uint64_t observedFrames_ = 0;
    uint64_t unassignedControlFrames_ = 0;
    uint64_t unassignedDataFrames_ = 0;
};
