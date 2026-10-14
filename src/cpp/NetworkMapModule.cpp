#include <NetworkMapModule.hpp>

#include <algorithm>

namespace {

MacAddress addressAt(const std::vector<uint8_t>& bytes, size_t offset)
{
    MacAddress result{};
    std::copy_n(bytes.begin() + offset, result.size(), result.begin());
    return result;
}

bool isIndividual(const MacAddress& mac)
{
    return !(mac[0] & 1) &&
           std::any_of(mac.begin(), mac.end(), [](uint8_t byte) { return byte != 0; });
}

void add(TrafficCounters& target, const TrafficCounters& value)
{
    target.managementFrames += value.managementFrames;
    target.controlFrames += value.controlFrames;
    target.dataFrames += value.dataFrames;
    target.capturedBytes += value.capturedBytes;
    target.uplinkBytes += value.uplinkBytes;
    target.downlinkBytes += value.downlinkBytes;
    target.retries += value.retries;
}

int64_t secondOf(NetworkTimePoint now)
{
    return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
}

// SSIDs are byte strings. Rendering is responsible for escaping them.
bool readElements(const std::vector<uint8_t>& bytes, size_t offset,
                  std::optional<std::string>& ssid)
{
    while (offset < bytes.size()) {
        if (bytes.size() - offset < 2)
            return false;
        const uint8_t id = bytes[offset++];
        const size_t length = bytes[offset++];
        if (length > bytes.size() - offset || (id == 0 && length > 32))
            return false;
        if (id == 0 && !ssid)
            ssid = std::string(bytes.begin() + offset, bytes.begin() + offset + length);
        offset += length;
    }
    return true;
}

void updateMetadata(NetworkInfo& network, const Frame& frame, const MacAddress& transmitter)
{
    if (frame.frequencyMhz)
        network.frequencyMhz = frame.frequencyMhz;
    if (transmitter == network.bssid && frame.signalDbm)
        network.signalDbm = frame.signalDbm;
}

} // namespace

NetworkMapModule::NetworkState& NetworkMapModule::network(const MacAddress& bssid, TimePoint now)
{
    auto [position, inserted] = networks_.try_emplace(bssid);
    auto& state = position->second;
    if (inserted) {
        state.info.bssid = bssid;
        state.info.firstSeen = now;
    }
    state.info.lastSeen = now;
    state.info.stale = false;
    return state;
}

StationInfo& NetworkMapModule::station(const MacAddress& mac, TimePoint now)
{
    auto [position, inserted] = stations_.try_emplace(mac);
    auto& info = position->second;
    if (inserted) {
        info.mac = mac;
        info.firstSeen = now;
    }
    info.lastSeen = now;
    info.stale = false;
    return info;
}

LinkInfo& NetworkMapModule::link(const MacAddress& bssid, const MacAddress& mac, TimePoint now)
{
    auto [position, inserted] = links_.try_emplace(std::make_pair(bssid, mac));
    auto& info = position->second;
    if (inserted) {
        info.bssid = bssid;
        info.station = mac;
        info.firstSeen = now;
    }
    info.lastSeen = now;
    info.stale = false;
    return info;
}

void NetworkMapModule::count(NetworkState& state, const TrafficCounters& counters, TimePoint now)
{
    add(state.info.totals, counters);
    const int64_t second = secondOf(now);
    const size_t index = static_cast<size_t>((second % 5 + 5) % 5);
    auto& bucket = state.buckets[index];
    if (bucket.second != second) {
        bucket = Bucket{};
        bucket.second = second;
    }
    add(bucket.counters, counters);
}

void NetworkMapModule::observe(const Frame& frame, TimePoint now)
{
    const auto& bytes = frame.bytes;
    if (bytes.size() < 10 || (bytes[0] & 3) != 0)
        return;
    const unsigned type = (bytes[0] >> 2) & 3;
    const unsigned subtype = bytes[0] >> 4;
    const uint8_t flags = bytes[1];
    const auto receiver = addressAt(bytes, 4);
    const uint64_t capturedBytes = frame.capturedBytes ? frame.capturedBytes : bytes.size();
    TrafficCounters counters;
    counters.capturedBytes = capturedBytes;
    // Retry is meaningful for management/data, not the control FC bit layout.
    counters.retries = type != 1 && (flags & 0x08) ? 1 : 0;

    if (type == 0) {
        const size_t headerLength = 24 + ((flags & 0x80) ? 4 : 0);
        if (bytes.size() < headerLength || (flags & 3))
            return;
        const auto transmitter = addressAt(bytes, 10);
        const auto bssid = addressAt(bytes, 16);
        const bool clearBody = !(flags & 0x44) && !(bytes[22] & 0x0f);
        std::optional<std::string> ssid;
        NetworkRole advertisedRole = NetworkRole::Unknown;
        if (clearBody) {
            size_t fixedLength = 0;
            bool hasElements = false;
            switch (static_cast<ManagementSubtype>(subtype)) {
            case ManagementSubtype::AssociationRequest:
                fixedLength = 4;
                hasElements = true;
                break;
            case ManagementSubtype::AssociationResponse:
            case ManagementSubtype::ReassociationResponse:
                fixedLength = 6;
                hasElements = true;
                break;
            case ManagementSubtype::ReassociationRequest:
                fixedLength = 10;
                hasElements = true;
                break;
            case ManagementSubtype::ProbeRequest:
                hasElements = true;
                break;
            case ManagementSubtype::Beacon:
            case ManagementSubtype::ProbeResponse:
                fixedLength = 12;
                hasElements = true;
                break;
            case ManagementSubtype::Authentication:
                fixedLength = 6;
                break;
            case ManagementSubtype::Disassociation:
            case ManagementSubtype::Deauthentication:
            case ManagementSubtype::Action:
            case ManagementSubtype::ActionNoAck:
                fixedLength = 2;
                break;
            default:
                break;
            }
            if (bytes.size() - headerLength < fixedLength ||
                (hasElements && !readElements(bytes, headerLength + fixedLength, ssid)))
                return;
            if (subtype == 8 || subtype == 5) {
                const uint8_t capabilities = bytes[headerLength + 10];
                if ((capabilities & 3) == 1)
                    advertisedRole = NetworkRole::AccessPoint;
                else if ((capabilities & 3) == 2)
                    advertisedRole = NetworkRole::AdHoc;
            }
        }

        ++observedFrames_;
        counters.managementFrames = 1;
        NetworkState* state = nullptr;
        if (isIndividual(bssid)) {
            state = &network(bssid, now);
            count(*state, counters, now);
            updateMetadata(state->info, frame, transmitter);
            if (clearBody && (subtype == 8 || subtype == 5)) {
                state->info.role = advertisedRole;
                // Hidden advertisements may use an empty or zero-filled SSID.
                // Preserve a previously learned name in either case.
                if (ssid) {
                    const bool hidden = std::all_of(ssid->begin(), ssid->end(),
                        [](char byte) { return byte == 0; });
                    if (!hidden)
                        state->info.ssid = ssid;
                    else if (!state->info.ssid)
                        state->info.ssid = std::string{};
                }
            }
        }

        if (isIndividual(transmitter) && transmitter != bssid)
            add(station(transmitter, now).totals, counters);
        if (subtype != 4 && isIndividual(receiver) && receiver != bssid &&
            receiver != transmitter)
            add(station(receiver, now).totals, counters);

        if (!state || !clearBody)
            return;
        const bool request = subtype == 0 || subtype == 2;
        const bool response = subtype == 1 || subtype == 3;
        const bool disconnect = subtype == 10 || subtype == 12;
        if (!request && !response && !disconnect)
            return;
        // Only an explicit BSSID endpoint can establish this relationship.
        MacAddress stationMac{};
        if (transmitter == bssid)
            stationMac = receiver;
        else if (receiver == bssid)
            stationMac = transmitter;
        if (!isIndividual(stationMac) || stationMac == bssid)
            return;
        if (request && receiver != bssid)
            return;
        if (response && (transmitter != bssid || bytes[headerLength + 2] != 0 ||
                         bytes[headerLength + 3] != 0))
            return;

        auto& relationship = link(bssid, stationMac, now);
        add(relationship.totals, counters);
        if (request) {
            relationship.evidence = LinkEvidence::AssociationRequested;
            relationship.associationRequestedAt = now;
        } else if (response) {
            relationship.evidence = LinkEvidence::AssociationSucceeded;
            relationship.associationSucceededAt = now;
        } else {
            relationship.evidence = LinkEvidence::DisconnectObserved;
            relationship.disconnectObservedAt = now;
        }
        return;
    }

    if (type == 2) {
        const bool toDS = flags & 1;
        const bool fromDS = flags & 2;
        const bool qos = subtype & 8;
        const size_t headerLength = 24 + (toDS && fromDS ? 6 : 0) +
                                    (qos ? 2 : 0) + (qos && (flags & 0x80) ? 4 : 0);
        if (bytes.size() < headerLength || subtype == 13)
            return;
        ++observedFrames_;
        if (toDS == fromDS) {
            ++unassignedDataFrames_;
            return;
        }
        const auto transmitter = addressAt(bytes, 10);
        const auto bssid = toDS ? receiver : transmitter;
        if (!isIndividual(bssid)) {
            ++unassignedDataFrames_;
            return;
        }
        const auto stationMac = toDS ? transmitter : receiver;
        counters.dataFrames = 1;
        if (toDS)
            counters.uplinkBytes = capturedBytes;
        else
            counters.downlinkBytes = capturedBytes;
        auto& state = network(bssid, now);
        if (state.info.role == NetworkRole::Unknown)
            state.info.role = NetworkRole::AccessPoint;
        state.info.lastDataSeen = now;
        updateMetadata(state.info, frame, transmitter);
        count(state, counters, now);
        if (isIndividual(stationMac) && stationMac != bssid) {
            add(station(stationMac, now).totals, counters);
            auto& relationship = link(bssid, stationMac, now);
            add(relationship.totals, counters);
            relationship.lastDataSeen = now;
            relationship.evidence = LinkEvidence::DataObserved;
        }
        return;
    }

    if (type == 1) {
        ++observedFrames_;
        counters.controlFrames = 1;
        // These subtypes explicitly carry a BSSID. RA-only ACK/CTS and
        // RA/TA-only RTS/BlockAck cannot safely be assigned during roaming.
        if ((subtype == 10 || subtype == 14 || subtype == 15) && bytes.size() >= 16) {
            const auto bssid = subtype == 10 ? receiver : addressAt(bytes, 10);
            if (isIndividual(bssid)) {
                auto& state = network(bssid, now);
                count(state, counters, now);
                if (frame.frequencyMhz)
                    state.info.frequencyMhz = frame.frequencyMhz;
                if (subtype == 10) {
                    const auto stationMac = addressAt(bytes, 10);
                    if (isIndividual(stationMac) && stationMac != bssid) {
                        add(station(stationMac, now).totals, counters);
                        const auto position = links_.find(std::make_pair(bssid, stationMac));
                        if (position != links_.end()) {
                            add(position->second.totals, counters);
                            position->second.lastSeen = now;
                            position->second.stale = false;
                        }
                    }
                }
                return;
            }
        }
        ++unassignedControlFrames_;
    }
}

void NetworkMapModule::tick(TimePoint now)
{
    const int64_t currentSecond = secondOf(now);
    for (auto& [bssid, state] : networks_) {
        TrafficCounters recent;
        for (auto& bucket : state.buckets) {
            if (bucket.second == std::numeric_limits<int64_t>::min())
                continue;
            if (bucket.second <= currentSecond && currentSecond - bucket.second < 5)
                add(recent, bucket.counters);
            else
                bucket = Bucket{};
        }
        auto& info = state.info;
        // Start-up rates use at least one covered second; established networks
        // use the full five-second, one-second-bucket observation window.
        const double seconds = std::clamp(std::chrono::duration<double>(now - info.firstSeen).count(),
                                          1.0, static_cast<double>(ActivityWindow.count()));
        info.activity.dataFramesPerSecond = recent.dataFrames / seconds;
        info.activity.managementFramesPerSecond = recent.managementFrames / seconds;
        info.activity.uplinkBytesPerSecond = recent.uplinkBytes / seconds;
        info.activity.downlinkBytesPerSecond = recent.downlinkBytes / seconds;
        info.activity.recentStations = 0;
        info.stale = now - info.lastSeen >= StaleAfter;
    }
    for (auto& [mac, info] : stations_)
        info.stale = now - info.lastSeen >= StaleAfter;
    for (auto& [key, info] : links_) {
        info.stale = now - info.lastSeen >= StaleAfter;
        if (info.lastDataSeen && now >= *info.lastDataSeen &&
            now - *info.lastDataSeen < RecentStationWindow)
            ++networks_.at(info.bssid).info.activity.recentStations;
    }
}

NetworkSnapshot NetworkMapModule::snapshot() const
{
    NetworkSnapshot result;
    result.observedFrames = observedFrames_;
    result.unassignedControlFrames = unassignedControlFrames_;
    result.unassignedDataFrames = unassignedDataFrames_;
    result.networks.reserve(networks_.size());
    result.stations.reserve(stations_.size());
    result.links.reserve(links_.size());
    for (const auto& [bssid, state] : networks_)
        result.networks.push_back(state.info);
    for (const auto& [mac, info] : stations_)
        result.stations.push_back(info);
    for (const auto& [key, info] : links_)
        result.links.push_back(info);
    return result;
}
