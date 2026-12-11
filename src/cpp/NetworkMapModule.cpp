#include <NetworkMapModule.hpp>
#include <FrameParser.hpp>

#include <algorithm>
#include <set>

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

bool isGroup(const MacAddress& mac)
{
    return (mac[0] & 1) != 0;
}

void add(BroadcastStats& target, const BroadcastStats& value)
{
    target.broadcastFrames += value.broadcastFrames;
    target.broadcastBytes += value.broadcastBytes;
    target.multicastFrames += value.multicastFrames;
    target.multicastBytes += value.multicastBytes;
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

void updateDeviceMetadata(LinkInfo& device, const Frame& frame, bool transmittedByDevice)
{
    if (frame.frequencyMhz)
        device.frequencyMhz = frame.frequencyMhz;
    if (transmittedByDevice && frame.signalDbm)
        device.signalDbm = frame.signalDbm;
}

void inferActivity(LinkInfo& device)
{
    // Keep a successful association visible when subsequent traffic arrives.
    // Traffic after a disconnect is new inferred activity, not confirmation of
    // an earlier association whose disconnect was already observed.
    if (device.state != ConnectionState::Associated)
        device.state = ConnectionState::Inferred;
}

} // namespace

std::string NetworkMapModule::identityId(const MacAddress& mac)
{
    const auto [position, inserted] = identityIds_.try_emplace(mac);
    if (inserted) {
        constexpr char alphabet[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        auto& id = position->second;
        id.reserve(8);
        // Six MAC bytes form two complete base64 blocks, without padding.
        for (size_t offset = 0; offset < mac.size(); offset += 3) {
            const uint32_t block = (static_cast<uint32_t>(mac[offset]) << 16) |
                                   (static_cast<uint32_t>(mac[offset + 1]) << 8) |
                                   mac[offset + 2];
            id.push_back(alphabet[(block >> 18) & 0x3f]);
            id.push_back(alphabet[(block >> 12) & 0x3f]);
            id.push_back(alphabet[(block >> 6) & 0x3f]);
            id.push_back(alphabet[block & 0x3f]);
        }
    }
    return position->second;
}

std::optional<std::string> NetworkMapModule::findIdentityId(const MacAddress& mac) const
{
    const auto found = identityIds_.find(mac);
    if (found == identityIds_.end())
        return std::nullopt;
    return found->second;
}

NetworkMapModule::NetworkState& NetworkMapModule::network(const MacAddress& bssid, TimePoint now)
{
    auto [position, inserted] = networks_.try_emplace(bssid);
    auto& state = position->second;
    if (inserted) {
        state.info.bssid = bssid;
        state.info.id = identityId(bssid);
        state.info.firstSeen = now;
        state.info.lastSeen = now;
    }
    state.info.firstSeen = std::min(state.info.firstSeen, now);
    state.info.lastSeen = std::max(state.info.lastSeen, now);
    state.info.stale = false;
    return state;
}

StationInfo& NetworkMapModule::station(const MacAddress& mac, TimePoint now)
{
    auto [position, inserted] = stations_.try_emplace(mac);
    auto& info = position->second;
    if (inserted) {
        info.mac = mac;
        info.id = identityId(mac);
        info.firstSeen = now;
        info.lastSeen = now;
    }
    info.firstSeen = std::min(info.firstSeen, now);
    info.lastSeen = std::max(info.lastSeen, now);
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
        info.lastSeen = now;
    }
    info.firstSeen = std::min(info.firstSeen, now);
    info.lastSeen = std::max(info.lastSeen, now);
    info.stale = false;
    return info;
}

void NetworkMapModule::count(NetworkState& state, const TrafficCounters& counters, TimePoint now)
{
    add(state.info.totals, counters);
    const int64_t second = secondOf(now);
    const size_t index = static_cast<size_t>((second % 5 + 5) % 5);
    auto& bucket = state.buckets[index];
    // Late control attribution can add lifetime totals, but must not replace a
    // newer bucket that occupies the same slot in the rolling window.
    if (bucket.second > second)
        return;
    if (bucket.second != second) {
        bucket = Bucket{};
        bucket.second = second;
    }
    add(bucket.counters, counters);
}

bool NetworkMapModule::isAccessPoint(const MacAddress& mac) const
{
    const auto found = networks_.find(mac);
    return found != networks_.end() && found->second.info.role == NetworkRole::AccessPoint;
}

bool NetworkMapModule::assignControl(const ControlObservation& observation)
{
    if (!isIndividual(observation.receiver) || !isIndividual(observation.transmitter) ||
        observation.receiver == observation.transmitter)
        return false;
    const bool receiverIsAp = isAccessPoint(observation.receiver);
    const bool transmitterIsAp = isAccessPoint(observation.transmitter);
    // RA/TA pair evidence is weaker than an explicit BSSID: require exactly
    // one independently identified AP, on a compatible capture frequency.
    if (receiverIsAp == transmitterIsAp)
        return false;
    const auto bssid = receiverIsAp ? observation.receiver : observation.transmitter;
    const auto stationMac = receiverIsAp ? observation.transmitter : observation.receiver;
    const auto& knownNetwork = networks_.at(bssid).info;
    if (knownNetwork.frequencyMhz && observation.frequencyMhz &&
        knownNetwork.frequencyMhz != observation.frequencyMhz)
        return false;
    const bool newestNetwork = observation.seen >= knownNetwork.lastSeen;
    auto& state = network(bssid, observation.seen);
    count(state, observation.counters, observation.seen);
    if (!state.info.frequencyMhz && observation.frequencyMhz)
        state.info.frequencyMhz = observation.frequencyMhz;
    if ((newestNetwork || !state.info.signalDbm) && transmitterIsAp && observation.signalDbm)
        state.info.signalDbm = observation.signalDbm;

    const auto previous = links_.find(std::make_pair(bssid, stationMac));
    const bool newestDevice = previous == links_.end() || observation.seen >= previous->second.lastSeen;
    auto& device = link(bssid, stationMac, observation.seen);
    add(device.totals, observation.counters);
    if (newestDevice) {
        device.evidence = LinkEvidence::ControlObserved;
        inferActivity(device);
        if (observation.frequencyMhz)
            device.frequencyMhz = observation.frequencyMhz;
        if (observation.transmitter == stationMac && observation.signalDbm)
            device.signalDbm = observation.signalDbm;
    }
    // A newer receive-only frame has no signal measurement for the device.
    // Older own-transmission evidence can still fill a missing measurement.
    if (!device.signalDbm && observation.transmitter == stationMac && observation.signalDbm)
        device.signalDbm = observation.signalDbm;
    if (!device.frequencyMhz && observation.frequencyMhz)
        device.frequencyMhz = observation.frequencyMhz;
    return true;
}

void NetworkMapModule::resolvePendingControls(TimePoint now)
{
    for (auto position = pendingControls_.begin(); position != pendingControls_.end();) {
        if (now >= position->seen && now - position->seen >= PendingControlWindow) {
            position = pendingControls_.erase(position);
        } else if (assignControl(*position)) {
            --unassignedControlFrames_;
            position = pendingControls_.erase(position);
        } else {
            ++position;
        }
    }
}

void NetworkMapModule::rememberControl(ControlObservation observation, TimePoint now)
{
    while (!pendingControls_.empty() && now >= pendingControls_.front().seen &&
           now - pendingControls_.front().seen >= PendingControlWindow)
        pendingControls_.pop_front();
    if (pendingControls_.size() == MaximumPendingControls)
        pendingControls_.pop_front();
    pendingControls_.push_back(std::move(observation));
}

void NetworkMapModule::recordCommunication(const Frame& frame, TimePoint now)
{
    if (frame.headerOnly)
        ++headerOnlyFrames_;
    const auto& bytes = frame.bytes;
    const uint8_t type = (bytes[0] >> 2) & 3;
    const uint8_t subtype = bytes[0] >> 4;
    const auto receiver = addressAt(bytes, 4);
    std::optional<MacAddress> transmitter;
    std::optional<MacAddress> bssid;
    if (frame.hasTransmitter && bytes.size() >= 16)
        transmitter = addressAt(bytes, 10);
    if (type == 0 && bytes.size() >= 24) {
        bssid = addressAt(bytes, 16);
    } else if (type == 2 && bytes.size() >= 24) {
        switch (bytes[1] & 3) {
        case 0: bssid = addressAt(bytes, 16); break;
        case 1: bssid = receiver; break;
        case 2: bssid = addressAt(bytes, 10); break;
        default: break; // Four-address frames do not carry a BSSID.
        }
    } else if (type == 1) {
        if (subtype == 10)
            bssid = receiver;
        else if ((subtype == 14 || subtype == 15) && bytes.size() >= 16)
            bssid = addressAt(bytes, 10);
    }
    if (bssid && !isIndividual(*bssid))
        bssid.reset();
    const uint64_t capturedBytes = frame.capturedBytes ? frame.capturedBytes : bytes.size();
    if (isGroup(receiver)) {
        if (transmitter && isIndividual(*transmitter) &&
            groupTransmitters_.find(*transmitter) == groupTransmitters_.end())
            groupTransmitters_.emplace(*transmitter, identityId(*transmitter));
        auto& stats = groupTraffic_[bssid];
        if (std::all_of(receiver.begin(), receiver.end(), [](uint8_t byte) { return byte == 0xff; })) {
            ++stats.broadcastFrames;
            stats.broadcastBytes += capturedBytes;
        } else {
            ++stats.multicastFrames;
            stats.multicastBytes += capturedBytes;
        }
        return;
    }
    // Every individual address in a unicast exchange is a visible device,
    // independently of AP role or whether network association is known.
    TrafficCounters observed;
    observed.managementFrames = type == 0 ? 1 : 0;
    observed.controlFrames = type == 1 ? 1 : 0;
    observed.dataFrames = type == 2 ? 1 : 0;
    observed.capturedBytes = capturedBytes;
    observed.retries = type != 1 && (bytes[1] & 0x08) ? 1 : 0;
    const std::array<std::optional<MacAddress>, 2> endpoints{receiver, transmitter};
    for (size_t index = 0; index < endpoints.size(); ++index) {
        const auto& mac = endpoints[index];
        if (!mac || !isIndividual(*mac) || (index == 1 && transmitter == receiver))
            continue;
        const bool transmitted = transmitter && *mac == *transmitter;
        auto counters = observed;
        counters.uplinkBytes = transmitted ? capturedBytes : 0;
        counters.downlinkBytes = !transmitted && *mac == receiver ? capturedBytes : 0;
        auto& device = station(*mac, now);
        add(device.totals, counters);
        if (now >= device.lastSeen && frame.frequencyMhz)
            device.frequencyMhz = frame.frequencyMhz;
        if (transmitted) {
            if (frame.signalDbm && (!device.signalDbm || !device.lastTransmitted ||
                                   now >= *device.lastTransmitted))
                device.signalDbm = frame.signalDbm;
            if (!device.lastTransmitted || now >= *device.lastTransmitted)
                device.lastTransmitted = now;
        }
    }

    std::optional<MacAddress> endpointA = receiver;
    auto endpointB = transmitter;
    if (endpointB && *endpointB < *endpointA)
        std::swap(endpointA, endpointB);
    const CommunicationKey key{endpointA, endpointB};
    auto [position, inserted] = communications_.try_emplace(key);
    auto& state = position->second;
    auto& info = state.info;
    if (inserted) {
        info.endpointA = endpointA;
        info.endpointB = endpointB;
        info.firstSeen = now;
        info.lastSeen = now;
    }
    if (bssid)
        state.bssids.insert(*bssid);
    if (frame.frequencyMhz && (!state.frequencySeen || now >= *state.frequencySeen)) {
        info.frequencyMhz = frame.frequencyMhz;
        state.frequencySeen = now;
    }
    ++info.frames;
    info.capturedBytes += capturedBytes;
    if (type == 2)
        info.capturedDataBytes += capturedBytes;
    if (transmitter && transmitter == endpointA) {
        ++info.uplinkFrames;
        info.uplinkBytes += capturedBytes;
    } else {
        ++info.downlinkFrames;
        info.downlinkBytes += capturedBytes;
    }
    info.firstSeen = std::min(info.firstSeen, now);
    info.lastSeen = std::max(info.lastSeen, now);
}

bool NetworkMapModule::observeCapture(const uint8_t* buffer, size_t length,
                                     TimePoint now, Frame* parsed)
{
    uint8_t type = 0;
    uint8_t subtype = 0;
    if (captureFrameControl(buffer, length, type, subtype))
        ++captureTypes_.bySubtype[type][subtype];
    else
        ++captureTypes_.unknown;
    Frame frame;
    FrameParseError error = FrameParseError::None;
    const bool complete = parseFrame(buffer, length, frame, &error);
    if (complete || parseCaptureHeader(buffer, length, frame)) {
        const uint64_t before = observedFrames_;
        observeFrame(frame, now, false);
        if (observedFrames_ != before) {
            if (!complete) {
                const std::string reason = frameParseErrorName(error);
                auto [position, inserted] = headerOnlyReasons_.try_emplace(reason);
                auto& info = position->second;
                if (inserted) {
                    info.reason = reason;
                    info.firstSeen = now;
                    info.lastSeen = now;
                }
                ++info.frames;
                info.capturedBytes += frame.capturedBytes;
                info.firstSeen = std::min(info.firstSeen, now);
                info.lastSeen = std::max(info.lastSeen, now);
            }
            if (parsed)
                *parsed = std::move(frame);
            return true;
        }
        error = FrameParseError::UnsupportedMacLayout;
    }
    ++rejectedCaptures_;
    const std::string reason = frameParseErrorName(error);
    auto [position, inserted] = unparsedCaptures_.try_emplace(reason);
    auto& info = position->second;
    if (inserted) {
        info.reason = reason;
        info.firstSeen = now;
        info.lastSeen = now;
    }
    ++info.frames;
    info.capturedBytes += length;
    info.firstSeen = std::min(info.firstSeen, now);
    info.lastSeen = std::max(info.lastSeen, now);
    return false;
}

void NetworkMapModule::observe(const Frame& frame, TimePoint now)
{
    observeFrame(frame, now, true);
}

void NetworkMapModule::observeFrame(const Frame& frame, TimePoint now, bool countType)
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
        const bool clearBody = !frame.headerOnly && !(flags & 0x44) && !(bytes[22] & 0x0f);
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
        if (countType)
            ++captureTypes_.bySubtype[type][subtype];
        recordCommunication(frame, now);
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

        if (state && state->info.role == NetworkRole::AccessPoint)
            resolvePendingControls(now);
        // Group traffic contributes network statistics and discovery metadata,
        // but does not introduce a device or a point-to-point conversation.
        if (isGroup(receiver))
            return;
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

        // Association requests can reveal a hidden BSS name, but a station's
        // requested name must not overwrite an already learned network name.
        if (request && ssid && (!state->info.ssid || state->info.ssid->empty()) &&
            std::any_of(ssid->begin(), ssid->end(), [](char byte) { return byte != 0; }))
            state->info.ssid = ssid;

        auto& relationship = link(bssid, stationMac, now);
        add(relationship.totals, counters);
        updateDeviceMetadata(relationship, frame, transmitter == stationMac);
        if (request) {
            relationship.evidence = LinkEvidence::AssociationRequested;
            relationship.state = ConnectionState::AssociationRequested;
            relationship.associationRequestedAt = now;
        } else if (response) {
            relationship.evidence = LinkEvidence::AssociationSucceeded;
            relationship.state = ConnectionState::Associated;
            relationship.associationSucceededAt = now;
        } else {
            relationship.evidence = LinkEvidence::DisconnectObserved;
            relationship.state = ConnectionState::DisconnectObserved;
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
        if (countType)
            ++captureTypes_.bySubtype[type][subtype];
        recordCommunication(frame, now);
        const auto transmitter = addressAt(bytes, 10);
        if (!toDS && !fromDS) {
            // A3 is the BSSID in direct/IBSS data, even though there is no
            // distribution-system direction. Both radio endpoints can be
            // observed devices; A3 itself is not a station endpoint.
            const auto bssid = addressAt(bytes, 16);
            counters.dataFrames = 1;
            if (isIndividual(bssid)) {
                auto& state = network(bssid, now);
                state.info.lastDataSeen = now;
                updateMetadata(state.info, frame, transmitter);
                count(state, counters, now);
                if (isGroup(receiver))
                    return;
                const std::array<MacAddress, 2> endpoints{transmitter, receiver};
                for (size_t index = 0; index < endpoints.size(); ++index) {
                    const auto& endpoint = endpoints[index];
                    if (!isIndividual(endpoint) || endpoint == bssid || isAccessPoint(endpoint) ||
                        (index == 1 && receiver == transmitter))
                        continue;
                    auto& device = link(bssid, endpoint, now);
                    add(device.totals, counters);
                    device.lastDataSeen = now;
                    device.evidence = LinkEvidence::DataObserved;
                    inferActivity(device);
                    updateDeviceMetadata(device, frame, endpoint == transmitter);
                }
                return;
            }
            ++unassignedDataFrames_;
            if (isGroup(receiver))
                return;
            return;
        }
        if (toDS && fromDS) {
            ++unassignedDataFrames_;
            counters.dataFrames = 1;
            if (isGroup(receiver))
                return;
            return;
        }
        const auto bssid = toDS ? receiver : transmitter;
        counters.dataFrames = 1;
        if (!isIndividual(bssid)) {
            ++unassignedDataFrames_;
            if (isGroup(receiver))
                return;
            return;
        }
        const auto stationMac = toDS ? transmitter : receiver;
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
        resolvePendingControls(now);
        if (isGroup(receiver))
            return;
        if (isIndividual(stationMac) && stationMac != bssid) {
            auto& relationship = link(bssid, stationMac, now);
            add(relationship.totals, counters);
            relationship.lastDataSeen = now;
            relationship.evidence = LinkEvidence::DataObserved;
            inferActivity(relationship);
            updateDeviceMetadata(relationship, frame, transmitter == stationMac);
        }
        return;
    }

    if (type == 1) {
        ++observedFrames_;
        if (countType)
            ++captureTypes_.bySubtype[type][subtype];
        recordCommunication(frame, now);
        counters.controlFrames = 1;
        // These subtypes explicitly carry a BSSID. Other controls require
        // independent AP evidence, or remain visible without network attribution.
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
                        auto& relationship = link(bssid, stationMac, now);
                        add(relationship.totals, counters);
                        relationship.lastPowerSaveSeen = now;
                        relationship.evidence = LinkEvidence::PowerSaveObserved;
                        inferActivity(relationship);
                        updateDeviceMetadata(relationship, frame, true);
                    }
                }
                return;
            }
        }
        if (isGroup(receiver)) {
            ++unassignedControlFrames_;
            return;
        }
        // Preserve radio identities even if a BSSID cannot yet be assigned.
        if (frame.hasTransmitter && bytes.size() >= 16) {
            const auto transmitter = addressAt(bytes, 10);
            if (subtype == 8 || subtype == 9 || subtype == 11) {
                ControlObservation observation{receiver, transmitter, frame.frequencyMhz,
                                               frame.signalDbm, counters, now};
                if (assignControl(observation))
                    return;
                ++unassignedControlFrames_;
                if (isIndividual(receiver) && isIndividual(transmitter) && receiver != transmitter)
                    rememberControl(std::move(observation), now);
                return;
            }
        }
        ++unassignedControlFrames_;
    }
}

void NetworkMapModule::tick(TimePoint now)
{
    resolvePendingControls(now);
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
    result.groupTransmitters = groupTransmitters_;
    result.observedFrames = observedFrames_;
    result.headerOnlyFrames = headerOnlyFrames_;
    result.captureTypes = captureTypes_;
    result.receivedCaptures = observedFrames_ + rejectedCaptures_;
    result.rejectedCaptures = rejectedCaptures_;
    result.unassignedControlFrames = unassignedControlFrames_;
    result.unassignedDataFrames = unassignedDataFrames_;
    result.networks.reserve(networks_.size());
    result.stations.reserve(stations_.size());
    result.links.reserve(links_.size());
    result.communications.reserve(communications_.size());
    result.unparsedCaptures.reserve(unparsedCaptures_.size());
    for (const auto& [bssid, state] : networks_)
        result.networks.push_back(state.info);
    for (const auto& [mac, info] : stations_)
        result.stations.push_back(info);
    for (const auto& [key, info] : links_) {
        result.links.push_back(info);
        const auto owner = std::lower_bound(result.networks.begin(), result.networks.end(), info.bssid,
            [](const NetworkInfo& networkInfo, const MacAddress& bssid) {
                return networkInfo.bssid < bssid;
            });
        if (owner != result.networks.end() && owner->bssid == info.bssid)
            owner->devices.push_back(info);
    }
    for (const auto& [bssid, stats] : groupTraffic_) {
        const auto found = bssid ? std::lower_bound(result.networks.begin(), result.networks.end(), *bssid,
            [](const NetworkInfo& info, const MacAddress& address) { return info.bssid < address; })
            : result.networks.end();
        if (found != result.networks.end() && found->bssid == *bssid)
            add(found->groupTraffic, stats);
        else
            add(result.unassignedGroupTraffic, stats);
    }

    for (const auto& [key, state] : communications_) {
        auto info = state.info;
        info.observedBssids.assign(state.bssids.begin(), state.bssids.end());
        if (state.bssids.size() == 1)
            info.bssid = *state.bssids.begin();
        // BSSID is metadata only. Conflicting or newly learned network context
        // never changes the unordered pair key and never splits its counters.
        const bool firstIsAp = info.endpointA && isAccessPoint(*info.endpointA);
        const bool secondIsAp = info.endpointB && isAccessPoint(*info.endpointB);
        if (state.bssids.empty() && info.endpointA && info.endpointB && firstIsAp != secondIsAp)
            info.bssid = firstIsAp ? info.endpointA : info.endpointB;
        const bool putFirstAtB = info.endpointA && info.endpointB &&
            ((firstIsAp && !secondIsAp) ||
             (!firstIsAp && !secondIsAp && info.bssid == info.endpointA));
        if (putFirstAtB) {
            std::swap(info.endpointA, info.endpointB);
            std::swap(info.uplinkFrames, info.downlinkFrames);
            std::swap(info.uplinkBytes, info.downlinkBytes);
        }
        result.communications.push_back(info);
    }
    for (const auto& [reason, info] : unparsedCaptures_)
        result.unparsedCaptures.push_back(info);
    for (const auto& [reason, info] : headerOnlyReasons_)
        result.headerOnlyReasons.push_back(info);
    return result;
}
