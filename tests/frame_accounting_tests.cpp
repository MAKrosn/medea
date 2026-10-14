#include <FrameParser.hpp>
#include <NetworkMapModule.hpp>
#include <NetworkMapView.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
const MacAddress ap{0x02, 0, 0, 0, 0, 1};
const MacAddress otherAp{0x02, 0, 0, 0, 0, 2};
const MacAddress client{0x02, 0, 0, 0, 1, 1};
const MacAddress otherClient{0x02, 0, 0, 0, 1, 2};
const MacAddress wired{0x02, 0, 0, 0, 2, 1};
const MacAddress broadcast{0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
const MacAddress multicast{0x01, 0, 0x5e, 0, 0, 1};

void check(bool condition, const std::string& message)
{
    if (!condition)
        throw std::runtime_error(message);
}

NetworkTimePoint at(int seconds)
{
    return NetworkTimePoint{} + std::chrono::seconds(seconds);
}

void address(Bytes& bytes, size_t offset, const MacAddress& mac)
{
    check(offset + mac.size() <= bytes.size(), "invalid test address offset");
    std::copy(mac.begin(), mac.end(), bytes.begin() + offset);
}

Bytes beacon()
{
    Bytes bytes(36);
    bytes[0] = 0x80;
    address(bytes, 4, broadcast);
    address(bytes, 10, ap);
    address(bytes, 16, ap);
    bytes[34] = 1;
    bytes.insert(bytes.end(), {0, 3, 'l', 'a', 'b'});
    return bytes;
}

Bytes data(uint8_t flags, const MacAddress& receiver = ap,
           const MacAddress& transmitter = client, const MacAddress& third = wired)
{
    Bytes bytes((flags & 3) == 3 ? 38 : 32);
    bytes[0] = 0x08;
    bytes[1] = flags;
    address(bytes, 4, receiver);
    address(bytes, 10, transmitter);
    address(bytes, 16, third);
    if ((flags & 3) == 3)
        address(bytes, 24, otherClient);
    return bytes;
}

Bytes control(uint8_t subtype, const MacAddress& receiver = client,
              const MacAddress& transmitter = ap)
{
    const bool hasTransmitter = subtype == 11;
    Bytes bytes(hasTransmitter ? 16 : 10);
    bytes[0] = static_cast<uint8_t>((subtype << 4) | 0x04);
    address(bytes, 4, receiver);
    if (hasTransmitter)
        address(bytes, 10, transmitter);
    return bytes;
}

Bytes probe(const MacAddress& receiver, const MacAddress& transmitter)
{
    Bytes bytes(24);
    bytes[0] = 0x40;
    address(bytes, 4, receiver);
    address(bytes, 10, transmitter);
    address(bytes, 16, ap);
    return bytes;
}

Bytes capture(const Bytes& mac, std::optional<uint16_t> frequency = std::nullopt)
{
    Bytes bytes{0, 0, 8, 0, 0, 0, 0, 0};
    if (frequency) {
        bytes[2] = 12;
        bytes[4] = 8;
        bytes.push_back(static_cast<uint8_t>(*frequency));
        bytes.push_back(static_cast<uint8_t>(*frequency >> 8));
        bytes.insert(bytes.end(), {0xa0, 0});
    }
    bytes.insert(bytes.end(), mac.begin(), mac.end());
    return bytes;
}

Bytes badFcs()
{
    Bytes bytes{0, 0, 9, 0, 2, 0, 0, 0, 0x40};
    const auto mac = data(1);
    bytes.insert(bytes.end(), mac.begin(), mac.end());
    return bytes;
}

void accept(NetworkMapModule& map, const Bytes& bytes, int seconds)
{
    check(map.observeCapture(bytes.data(), bytes.size(), at(seconds)),
          "valid radiotap fixture was rejected");
}

uint64_t groupFrames(const NetworkSnapshot& snapshot)
{
    uint64_t total = snapshot.unassignedGroupTraffic.broadcastFrames +
                     snapshot.unassignedGroupTraffic.multicastFrames;
    for (const auto& network : snapshot.networks)
        total += network.groupTraffic.broadcastFrames + network.groupTraffic.multicastFrames;
    return total;
}

uint64_t groupBytes(const NetworkSnapshot& snapshot)
{
    uint64_t total = snapshot.unassignedGroupTraffic.broadcastBytes +
                     snapshot.unassignedGroupTraffic.multicastBytes;
    for (const auto& network : snapshot.networks)
        total += network.groupTraffic.broadcastBytes + network.groupTraffic.multicastBytes;
    return total;
}

void accounted(const NetworkSnapshot& snapshot)
{
    uint64_t communications = 0;
    for (const auto& entry : snapshot.communications) {
        communications += entry.frames;
        check(entry.uplinkFrames + entry.downlinkFrames == entry.frames &&
              entry.uplinkBytes + entry.downlinkBytes == entry.capturedBytes,
              "directional counters must partition communication frames and bytes");
    }
    uint64_t unparsed = 0;
    for (const auto& entry : snapshot.unparsedCaptures)
        unparsed += entry.frames;
    uint64_t classified = snapshot.captureTypes.unknown;
    for (const auto& type : snapshot.captureTypes.bySubtype)
        for (const auto count : type)
            classified += count;
    uint64_t recovered = 0;
    for (const auto& entry : snapshot.headerOnlyReasons)
        recovered += entry.frames;
    check(snapshot.receivedCaptures == snapshot.observedFrames + snapshot.rejectedCaptures,
          "received captures must equal accepted frames plus rejected captures");
    check(communications + groupFrames(snapshot) == snapshot.observedFrames,
          "accepted frames must appear once in unicast communication or network group totals");
    check(unparsed == snapshot.rejectedCaptures,
          "every rejected capture must appear exactly once in unparsed totals");
    check(classified == snapshot.receivedCaptures,
          "all received captures must be classified by frame control or explicitly unknown");
    check(recovered == snapshot.headerOnlyFrames && recovered <= snapshot.observedFrames,
          "header-only reasons must describe an accepted subset without duplicating captures");
}

const CommunicationInfo& communication(const NetworkSnapshot& snapshot,
                                      const std::optional<MacAddress>& bssid,
                                      const std::optional<MacAddress>& endpointA,
                                      const std::optional<MacAddress>& endpointB)
{
    const auto found = std::find_if(snapshot.communications.begin(), snapshot.communications.end(),
        [&](const auto& entry) {
            return entry.bssid == bssid && entry.endpointA == endpointA &&
                   entry.endpointB == endpointB;
        });
    check(found != snapshot.communications.end(), "expected communication row absent");
    return *found;
}

void mixedCaptureAccounting()
{
    NetworkMapModule map;
    auto shortBody = data(1);
    shortBody.resize(24);
    auto malformedElements = beacon();
    malformedElements[37] = 32;
    const std::vector<Bytes> accepted{
        capture(beacon()),
        capture(control(11, ap, client)),
        capture(control(13)),
        capture(data(0, client, otherClient, ap)),
        capture(data(3)),
        capture(data(0x41)), // The protected payload remains opaque.
        capture(control(13, broadcast)),
        capture(shortBody),
        capture(malformedElements),
    };
    uint64_t acceptedBytes = 0;
    for (size_t index = 0; index < accepted.size(); ++index) {
        accept(map, accepted[index], static_cast<int>(index));
        acceptedBytes += accepted[index].size() - 8;
        accounted(map.snapshot());
    }
    Bytes unsupported(10);
    unsupported[0] = 0x0c;
    const std::vector<Bytes> rejected{
        badFcs(),
        Bytes{0, 0, 20, 0, 0, 0, 0, 0},
        capture(unsupported),
    };
    uint64_t rejectedBytes = 0;
    for (size_t index = 0; index < rejected.size(); ++index) {
        const auto& bytes = rejected[index];
        check(!map.observeCapture(bytes.data(), bytes.size(), at(10 + static_cast<int>(index))),
              "invalid capture was accepted");
        rejectedBytes += bytes.size();
        accounted(map.snapshot());
    }
    const auto snapshot = map.snapshot();
    check(snapshot.receivedCaptures == 12 && snapshot.observedFrames == 9 &&
          snapshot.rejectedCaptures == 3 && snapshot.headerOnlyFrames == 2,
          "mixed captures must recover complete headers without omitting or double-counting captures");
    uint64_t communicationBytes = 0;
    for (const auto& entry : snapshot.communications)
        communicationBytes += entry.capturedBytes;
    uint64_t unparsedBytes = 0;
    for (const auto& entry : snapshot.unparsedCaptures)
        unparsedBytes += entry.capturedBytes;
    check(communicationBytes + groupBytes(snapshot) == acceptedBytes &&
          unparsedBytes == rejectedBytes,
          "accepted MAC bytes and rejected raw capture bytes must retain their respective lengths");
    check(communication(snapshot, ap, client, otherClient).frames == 1,
          "00 DS communication must preserve its explicit address3 network context");
}

void completeHeadersRecoverDevicesAcrossFrameClasses()
{
    auto emptyData = data(1);
    emptyData.resize(24);
    auto emptyQosData = data(2, client, ap);
    emptyQosData[0] = 0x88;
    emptyQosData.resize(26);
    auto request = probe(ap, client);
    request[0] = 0; // Association request with no fixed body.
    auto response = probe(client, ap);
    response[0] = 0x10; // Association response with no fixed body.
    Bytes modernBlockAck(18);
    modernBlockAck[0] = 0x94;
    address(modernBlockAck, 4, ap);
    address(modernBlockAck, 10, client);
    modernBlockAck[16] = 8; // A BA-control variant unsupported by the body parser.

    const std::vector<Bytes> fixtures{
        emptyData, emptyQosData, request, response, modernBlockAck,
    };
    for (const auto& bytes : fixtures) {
        NetworkMapModule map;
        const auto raw = capture(bytes, 2412);
        Frame parsed;
        FrameParseError error = FrameParseError::None;
        check(!parseFrame(raw.data(), raw.size(), parsed, &error),
              "recovery fixture must continue to fail strict body parsing");
        const auto reason = error;
        check(map.observeCapture(raw.data(), raw.size(), at(2), &parsed),
              "a valid complete MAC header must survive a missing or unsupported body");
        const auto snapshot = map.snapshot();
        accounted(snapshot);
        check(parsed.headerOnly && parsed.hasTransmitter && parsed.bytes == bytes &&
              parsed.frequencyMhz == 2412 && parsed.capturedBytes == bytes.size(),
              "recovered frames must retain complete radio identities, bytes, and capture metadata");
        check(snapshot.stations.size() == 2 &&
              std::any_of(snapshot.stations.begin(), snapshot.stations.end(),
                          [](const auto& station) { return station.mac == ap; }) &&
              std::any_of(snapshot.stations.begin(), snapshot.stations.end(),
                          [](const auto& station) { return station.mac == client; }),
              "complete unicast headers must expose both devices despite body validation failure");
        check(snapshot.communications.size() == 1 &&
              snapshot.communications.front().frames == 1 &&
              snapshot.communications.front().capturedBytes == bytes.size() &&
              snapshot.observedFrames == 1 && snapshot.rejectedCaptures == 0 &&
              snapshot.headerOnlyFrames == 1,
              "header recovery must count exactly one unordered MAC pair and one accepted frame");
        check(snapshot.headerOnlyReasons.size() == 1 &&
              snapshot.headerOnlyReasons.front().reason == frameParseErrorName(reason) &&
              snapshot.headerOnlyReasons.front().frames == 1 &&
              snapshot.headerOnlyReasons.front().capturedBytes == bytes.size(),
              "header recovery must retain the original strict-parser reason without rejecting its header");
        const auto output = renderNetworkMap(snapshot, at(3), "mon0", "hopping", true);
        const auto start = output.find("Devices:");
        const auto end = output.find("Communications:", start);
        check(start != std::string::npos && end != std::string::npos &&
              output.substr(start, end - start).find("02:00:00:00:01:01") != std::string::npos &&
              output.substr(start, end - start).find("02:00:00:00:00:01") != std::string::npos,
              "header-only devices must appear in the rendered Devices table");
    }
}

void recoveredManagementDoesNotInterpretBodies()
{
    NetworkMapModule map;
    auto malformedRequest = probe(ap, client);
    malformedRequest[0] = 0;
    malformedRequest.resize(28);
    malformedRequest.insert(malformedRequest.end(), {0, 4, 'e', 'v', 'i', 'l', 1, 5});
    auto malformedBeacon = beacon();
    malformedBeacon.insert(malformedBeacon.end(), {1, 9});
    auto shortResponse = probe(client, ap);
    shortResponse[0] = 0x10;
    auto shortDisconnect = probe(client, ap);
    shortDisconnect[0] = 0xc0;
    accept(map, capture(malformedRequest), 0);
    accept(map, capture(malformedBeacon), 1);
    accept(map, capture(shortResponse), 2);
    accept(map, capture(shortDisconnect), 3);
    const auto snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.headerOnlyFrames == 4 && snapshot.observedFrames == 4 &&
          snapshot.rejectedCaptures == 0 && snapshot.networks.size() == 1 &&
          !snapshot.networks.front().ssid &&
          snapshot.networks.front().role == NetworkRole::Unknown && snapshot.links.empty(),
          "recovered management bodies must not infer SSID, AP capability, association, or disconnect");
    check(snapshot.stations.size() == 2 && snapshot.communications.size() == 1 &&
          snapshot.communications.front().frames == 3 &&
          snapshot.networks.front().groupTraffic.broadcastFrames == 1,
          "malformed management bodies must retain header communication and group statistics");
    check(snapshot.captureTypes.bySubtype[0][0] == 1 &&
          snapshot.captureTypes.bySubtype[0][8] == 1 &&
          snapshot.captureTypes.bySubtype[0][1] == 1 &&
          snapshot.captureTypes.bySubtype[0][12] == 1,
          "recovered management captures must retain their actual subtype counters");
}

void everyFrameControlClassIsCountedEvenWhenRejected()
{
    NetworkMapModule map;
    int seen = 0;
    for (uint8_t type = 0; type < 4; ++type) {
        for (uint8_t subtype = 0; subtype < 16; ++subtype) {
            const Bytes raw = capture(Bytes{static_cast<uint8_t>((subtype << 4) | (type << 2)), 0});
            check(!map.observeCapture(raw.data(), raw.size(), at(seen++)),
                  "a frame-control prefix without a complete known header must be rejected");
        }
    }
    const std::vector<Bytes> unreadable{
        Bytes{0, 0, 20, 0, 0, 0, 0, 0},
        capture(Bytes{0x09, 0}), // Protocol version 1 has different layouts.
        capture(Bytes{0x08}),
    };
    for (const auto& raw : unreadable)
        check(!map.observeCapture(raw.data(), raw.size(), at(seen++)),
              "unreadable frame-control prefixes must be rejected");
    auto snapshot = map.snapshot();
    accounted(snapshot);
    for (const auto& type : snapshot.captureTypes.bySubtype)
        for (const auto count : type)
            check(count == 1, "each rejected frame-control class must still be counted once");
    check(snapshot.receivedCaptures == 67 && snapshot.rejectedCaptures == 67 &&
          snapshot.captureTypes.unknown == 3 && snapshot.observedFrames == 0 &&
          snapshot.headerOnlyFrames == 0 && snapshot.stations.empty() &&
          snapshot.communications.empty() && snapshot.networks.empty(),
          "classification must account for every received subtype without fabricating device endpoints");

    Bytes unsupportedControl(24);
    unsupportedControl[0] = 0x74;
    address(unsupportedControl, 4, client);
    address(unsupportedControl, 10, ap);
    auto extension = unsupportedControl;
    extension[0] = 0x0c;
    const std::vector<Bytes> rejected{
        capture(unsupportedControl), capture(extension), badFcs(),
    };
    for (const auto& raw : rejected)
        check(!map.observeCapture(raw.data(), raw.size(), at(seen++)),
              "unknown header layouts and bad-FCS captures must remain rejected");
    snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.captureTypes.bySubtype[1][7] == 2 &&
          snapshot.captureTypes.bySubtype[3][0] == 2 &&
          snapshot.captureTypes.bySubtype[2][0] == 2 &&
          snapshot.receivedCaptures == 70 && snapshot.rejectedCaptures == 70 &&
          snapshot.stations.empty() && snapshot.communications.empty() && snapshot.links.empty(),
          "unsupported controls, extensions, and bad-FCS data need visible counts without invented MACs");
}

void communicationAggregationAndUnknownAddresses()
{
    NetworkMapModule map;
    const auto ack = control(13);
    accept(map, capture(ack, 2412), 0);
    accept(map, capture(ack, 2412), 2);
    accept(map, capture(ack, 2437), 3);
    accept(map, capture(control(12), 2412), 4);
    accept(map, capture(control(13, otherClient), 2412), 5);
    accept(map, capture(control(13, broadcast), 2412), 6);
    auto snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.communications.size() == 2,
          "receiver-only rows must aggregate across subtypes and channel hops, excluding group traffic");
    const auto& same = communication(snapshot, std::nullopt, client, std::nullopt);
    check(same.frames == 4 && same.capturedBytes == 4 * ack.size() &&
          same.uplinkFrames == 0 && same.downlinkFrames == 4 && same.frequencyMhz == 2412 &&
          same.firstSeen == at(0) && same.lastSeen == at(4),
          "receiver-only rows must retain unknown sender, latest channel and incoming counters");
    check(!same.endpointB && !same.bssid && snapshot.links.empty() && snapshot.networks.empty(),
          "receiver-only ACK must not invent a transmitter, BSSID or network membership");
    check(snapshot.unassignedGroupTraffic.broadcastFrames == 1 &&
          snapshot.unassignedGroupTraffic.broadcastBytes == 10 &&
          std::none_of(snapshot.stations.begin(), snapshot.stations.end(),
              [](const auto& station) { return station.mac == broadcast; }),
          "unassignable broadcast belongs to network summary statistics, without a station");

    accept(map, capture(data(3, client, otherClient)), 7);
    snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.communications.size() == 3 &&
          communication(snapshot, std::nullopt, client, std::nullopt).frames == 4,
          "known-peer traffic must not merge into receiver-only unknown-peer traffic");

    NetworkMapModule bssids;
    accept(bssids, capture(data(0, client, otherClient, ap)), 0);
    accept(bssids, capture(data(0, client, otherClient, otherAp)), 1);
    snapshot = bssids.snapshot();
    const auto& pair = communication(snapshot, std::nullopt, client, otherClient);
    check(snapshot.communications.size() == 1 && pair.frames == 2 &&
          pair.uplinkFrames == 0 && pair.downlinkFrames == 2 &&
          pair.observedBssids == std::vector<MacAddress>{ap, otherAp},
          "explicit BSSID metadata must not split one unordered endpoint pair");
    accounted(snapshot);
}

void pendingControlDoesNotDuplicateCommunications()
{
    NetworkMapModule map;
    accept(map, capture(control(11, ap, client), 2412), 0);
    accept(map, capture(beacon(), 2412), 1);
    auto snapshot = map.snapshot();
    accounted(snapshot);
    const auto& rts = communication(snapshot, ap, client, ap);
    check(snapshot.observedFrames == 2 && snapshot.receivedCaptures == 2 &&
          snapshot.links.size() == 1 && snapshot.unassignedControlFrames == 0 &&
          snapshot.communications.size() == 1 && rts.frames == 1 &&
          rts.capturedBytes == 16 && rts.uplinkFrames == 1,
          "AP discovery must migrate control context without recounting the capture");
    accept(map, capture(data(2, client, ap), 2437), 2);
    accept(map, capture(beacon(), 2412), 3);
    snapshot = map.snapshot();
    accounted(snapshot);
    const auto& merged = communication(snapshot, ap, client, ap);
    check(snapshot.communications.size() == 1 && merged.frames == 2 &&
          merged.uplinkFrames == 1 && merged.downlinkFrames == 1 &&
          snapshot.networks.front().groupTraffic.broadcastFrames == 2,
          "AP advertisements and explicit data must retain one duplex row without recounting");
    check(snapshot.captureTypes.bySubtype[1][11] == 1 &&
          snapshot.captureTypes.bySubtype[0][8] == 2 &&
          snapshot.captureTypes.bySubtype[2][0] == 1 &&
          snapshot.captureTypes.unknown == 0,
          "pending control replay must not increment frame-class or subtype counters");
}

void duplexCommunicationAcrossTypesAndChannels()
{
    NetworkMapModule map;
    accept(map, capture(beacon()), 0);
    auto qos = data(1);
    qos[0] = 0x88;
    const auto up = data(1);
    const auto down = data(2, client, ap);
    const auto request = probe(ap, client);
    const auto rts = control(11, client, ap);
    accept(map, capture(up, 2412), 1);
    accept(map, capture(down, 2437), 2);
    accept(map, capture(request, 2462), 3);
    accept(map, capture(rts, 2437), 4);
    accept(map, capture(qos, 2412), 5);
    const auto snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.communications.size() == 1,
          "opposite directions, frame types, subtypes and channel hops must share one exchange");
    const auto& exchange = communication(snapshot, ap, client, ap);
    check(exchange.frames == 5 && exchange.uplinkFrames == 3 && exchange.downlinkFrames == 2 &&
          exchange.uplinkBytes == up.size() + request.size() + qos.size() &&
          exchange.downlinkBytes == down.size() + rts.size() &&
          exchange.frequencyMhz == 2412 && exchange.firstSeen == at(1) &&
          exchange.lastSeen == at(5),
          "AP exchange needs exact station-to-AP and AP-to-station byte and frame totals");
}

void stableOrientationAcrossNetworkContexts()
{
    NetworkMapModule downFirst;
    accept(downFirst, capture(beacon()), 0);
    accept(downFirst, capture(data(2, client, ap)), 1);
    accept(downFirst, capture(data(1)), 2);
    const auto snapshot = downFirst.snapshot();
    accounted(snapshot);
    const auto& exchange = communication(snapshot, ap, client, ap);
    check(snapshot.communications.size() == 1 && exchange.uplinkFrames == 1 &&
          exchange.downlinkFrames == 1,
          "a downlink-first exchange must keep the station/AP orientation");

    NetworkMapModule peers;
    accept(peers, capture(data(0, otherClient, client, ap)), 0);
    accept(peers, capture(data(0, client, otherClient, ap)), 1);
    accept(peers, capture(data(0, client, otherClient, otherAp)), 2);
    const auto peerSnapshot = peers.snapshot();
    accounted(peerSnapshot);
    const auto& peer = communication(peerSnapshot, std::nullopt, client, otherClient);
    check(peerSnapshot.communications.size() == 1 && peer.frames == 3 &&
          peer.uplinkFrames == 1 && peer.downlinkFrames == 2 &&
          peer.uplinkBytes == 32 && peer.downlinkBytes == 64,
          "peer exchanges must retain MAC orientation and counts across BSSID metadata changes");

    NetworkMapModule ambiguous;
    accept(ambiguous, capture(beacon()), 0);
    accept(ambiguous, capture(data(0, ap, client, ap)), 1);
    accept(ambiguous, capture(data(0, ap, client, otherAp)), 2);
    accept(ambiguous, capture(control(11, ap, client)), 3);
    const auto ambiguousSnapshot = ambiguous.snapshot();
    accounted(ambiguousSnapshot);
    check(ambiguousSnapshot.communications.size() == 1,
          "BSSID conflicts and unknown control metadata must retain one endpoint-pair row");
    const auto& combined = communication(ambiguousSnapshot, std::nullopt, client, ap);
    check(combined.frames == 3 && combined.uplinkFrames == 3 &&
          combined.downlinkFrames == 0 && combined.uplinkBytes == 80 &&
          combined.downlinkBytes == 0 &&
          combined.observedBssids == std::vector<MacAddress>{ap, otherAp},
          "conflicting BSSID metadata must remain unknown without losing AP-oriented counts");
}

void lateApDiscoveryReorientsExistingPair()
{
    NetworkMapModule map;
    const auto first = control(11, ap, client);
    const auto reverse = data(3, client, ap);
    accept(map, capture(first, 2412), 0);
    accept(map, capture(reverse, 2437), 1);
    auto snapshot = map.snapshot();
    accounted(snapshot);
    const auto& before = communication(snapshot, std::nullopt, ap, client);
    check(snapshot.communications.size() == 1 && before.frames == 2 &&
          before.uplinkFrames == 1 && before.downlinkFrames == 1 &&
          before.uplinkBytes == reverse.size() && before.downlinkBytes == first.size(),
          "unknown AP endpoints must initially use stable MAC ordering");

    accept(map, capture(beacon(), 2462), 2);
    accept(map, capture(data(1), 5180), 3);
    snapshot = map.snapshot();
    accounted(snapshot);
    const auto& after = communication(snapshot, ap, client, ap);
    check(snapshot.communications.size() == 1 && after.frames == 3 &&
          after.uplinkFrames == 2 && after.downlinkFrames == 1 &&
          after.uplinkBytes == first.size() + data(1).size() &&
          after.downlinkBytes == reverse.size() && after.firstSeen == at(0) &&
          after.lastSeen == at(3) && after.frequencyMhz == 5180,
          "learning an AP must swap display orientation and preserve every directional counter");
}

void repeatedPairRemainsOneEntry()
{
    NetworkMapModule map;
    uint64_t uplinkBytes = 0;
    uint64_t downlinkBytes = 0;
    constexpr int frames = 4096;
    for (int index = 0; index < frames; ++index) {
        const bool forward = index % 2 == 0;
        const auto receiver = forward ? otherClient : client;
        const auto transmitter = forward ? client : otherClient;
        Bytes bytes;
        switch (index % 3) {
        case 0:
            bytes = data(0, receiver, transmitter, index % 4 == 0 ? ap : otherAp);
            break;
        case 1:
            bytes = control(11, receiver, transmitter);
            break;
        default:
            bytes = probe(receiver, transmitter);
            break;
        }
        accept(map, capture(bytes, index % 5 == 0 ? 5180 : 2412), index);
        if (forward)
            uplinkBytes += bytes.size();
        else
            downlinkBytes += bytes.size();
    }
    const auto snapshot = map.snapshot();
    accounted(snapshot);
    const auto& pair = communication(snapshot, std::nullopt, client, otherClient);
    check(snapshot.communications.size() == 1 && pair.frames == frames &&
          pair.uplinkFrames == frames / 2 && pair.downlinkFrames == frames / 2 &&
          pair.uplinkBytes == uplinkBytes && pair.downlinkBytes == downlinkBytes &&
          pair.capturedBytes == uplinkBytes + downlinkBytes &&
          pair.firstSeen == at(0) && pair.lastSeen == at(frames - 1),
          "many reversed frames with different types, channels and BSSIDs must share one pair entry");
}

void broadcastAndMulticastStayInNetworkStatistics()
{
    NetworkMapModule map;
    const auto advertisement = beacon();
    const auto downBroadcast = data(2, broadcast, ap);
    const auto downMulticast = data(2, multicast, ap);
    const auto unassignedBroadcast = control(11, broadcast, ap);
    accept(map, capture(advertisement), 0);
    accept(map, capture(downBroadcast), 1);
    accept(map, capture(downMulticast), 2);
    accept(map, capture(unassignedBroadcast), 3);
    const auto snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.networks.size() == 1 && snapshot.communications.empty() &&
          snapshot.stations.empty() && snapshot.links.empty(),
          "group-only captures must not generate communication or device rows");
    const auto& group = snapshot.networks.front().groupTraffic;
    check(group.broadcastFrames == 2 && group.multicastFrames == 1 &&
          group.broadcastBytes == advertisement.size() + downBroadcast.size() &&
          group.multicastBytes == downMulticast.size() &&
          snapshot.unassignedGroupTraffic.broadcastFrames == 1 &&
          snapshot.unassignedGroupTraffic.broadcastBytes == unassignedBroadcast.size(),
          "network group statistics must distinguish broadcast and multicast MAC bytes");
}

void unknownGroupTrafficStaysUnassigned()
{
    NetworkMapModule map;
    accept(map, capture(control(13, broadcast)), 0);
    accept(map, capture(control(11, multicast, otherClient)), 1);
    const auto snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.networks.empty() && snapshot.communications.empty() &&
          snapshot.stations.empty() && snapshot.links.empty() &&
          snapshot.unassignedGroupTraffic.broadcastFrames == 1 &&
          snapshot.unassignedGroupTraffic.multicastFrames == 1 &&
          snapshot.unassignedGroupTraffic.broadcastBytes == 10 &&
          snapshot.unassignedGroupTraffic.multicastBytes == 16,
          "unknown-network group traffic needs summary statistics without invented identities");
}

void rejectedReasonsAndOutputPreservation()
{
    NetworkMapModule map;
    Frame parsed;
    const auto valid = capture(control(11, ap, client), 2412);
    check(map.observeCapture(valid.data(), valid.size(), at(0), &parsed),
          "valid capture output was not produced");
    const Frame original = parsed;
    const auto rejected = badFcs();
    check(!map.observeCapture(rejected.data(), rejected.size(), at(1), &parsed),
          "bad-FCS capture was accepted");
    check(!map.observeCapture(rejected.data(), rejected.size(), at(3), &parsed),
          "second bad-FCS capture was accepted");
    check(parsed.bytes == original.bytes && parsed.type == original.type &&
          parsed.subtype == original.subtype && parsed.receiver == original.receiver &&
          parsed.hasTransmitter == original.hasTransmitter &&
          parsed.transmitter == original.transmitter &&
          parsed.frequencyMhz == original.frequencyMhz && parsed.signalDbm == original.signalDbm &&
          parsed.capturedBytes == original.capturedBytes,
          "failed capture parsing must leave the caller's parsed frame unchanged");
    const auto snapshot = map.snapshot();
    accounted(snapshot);
    check(snapshot.unparsedCaptures.size() == 1 && snapshot.rejectedCaptures == 2,
          "equal parse failures must aggregate into one reason row");
    const auto& error = snapshot.unparsedCaptures.front();
    check(error.reason == frameParseErrorName(FrameParseError::BadFcs) && error.frames == 2 &&
          error.capturedBytes == 2 * rejected.size() &&
          error.firstSeen == at(1) && error.lastSeen == at(3),
          "unparsed reason rows must retain the actual reason, raw bytes and observation times");

    NetworkMapModule rejectedOnly;
    check(!rejectedOnly.observeCapture(nullptr, 0, at(0)), "empty capture was accepted");
    const auto empty = rejectedOnly.snapshot();
    accounted(empty);
    check(empty.receivedCaptures == 1 && empty.rejectedCaptures == 1 &&
          empty.communications.empty() && empty.networks.empty() && empty.stations.empty() &&
          empty.links.empty() && empty.unparsedCaptures.size() == 1 &&
          empty.unparsedCaptures.front().capturedBytes == 0,
          "an undecodable capture must be counted without invented device identities");
}

void rendererIncludesAcceptedAndRejectedTotals()
{
    NetworkMapModule map;
    for (int index = 0; index < 17; ++index)
        accept(map, capture(control(13)), index);
    const auto rejected = badFcs();
    for (int index = 0; index < 9; ++index)
        check(!map.observeCapture(rejected.data(), rejected.size(), at(20 + index)),
              "render fixture bad-FCS packet was accepted");
    const auto snapshot = map.snapshot();
    accounted(snapshot);
    const auto output = renderNetworkMap(snapshot, at(30), "mon0", "hopping", true);
    const auto communications = output.find("Communications");
    const auto unparsed = output.find("Unparsed");
    check(communications != std::string::npos && unparsed != std::string::npos &&
          unparsed > communications, "accepted and rejected captures need separate visible tables");
    const auto acceptedTable = output.substr(communications, unparsed - communications);
    const auto rejectedTable = output.substr(unparsed);
    check(acceptedTable.find("02:00:00:00:01:01") != std::string::npos &&
          acceptedTable.find("17") != std::string::npos,
          "communication table must display receiver identity and aggregate accepted frame count");
    check(rejectedTable.find(frameParseErrorName(FrameParseError::BadFcs)) != std::string::npos &&
          rejectedTable.find('9') != std::string::npos,
          "unparsed table must display rejection reason and aggregate capture count");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"mixed captures are all accounted", mixedCaptureAccounting},
        {"complete MAC headers recover devices across frame classes", completeHeadersRecoverDevicesAcrossFrameClasses},
        {"recovered management bodies do not infer connection metadata", recoveredManagementDoesNotInterpretBodies},
        {"every received frame-control class is counted", everyFrameControlClassIsCountedEvenWhenRejected},
        {"receiver-only exchanges aggregate across channel hops", communicationAggregationAndUnknownAddresses},
        {"duplex exchanges aggregate across frame types and channels", duplexCommunicationAcrossTypesAndChannels},
        {"orientation is stable across network metadata changes", stableOrientationAcrossNetworkContexts},
        {"late AP discovery preserves pair counters", lateApDiscoveryReorientsExistingPair},
        {"many reversed frames remain one pair entry", repeatedPairRemainsOneEntry},
        {"pending inference does not duplicate communications", pendingControlDoesNotDuplicateCommunications},
        {"broadcast and multicast remain network statistics", broadcastAndMulticastStayInNetworkStatistics},
        {"unknown group traffic remains an unassigned statistic", unknownGroupTrafficStaysUnassigned},
        {"rejected reasons preserve parsed output", rejectedReasonsAndOutputPreservation},
        {"renderer shows accepted and rejected capture totals", rendererIncludesAcceptedAndRejectedTotals},
    };
    size_t failures = 0;
    for (const auto& test : tests) {
        try {
            test.second();
            std::cout << "PASS " << test.first << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL " << test.first << ": " << error.what() << '\n';
        }
    }
    std::cout << tests.size() - failures << '/' << tests.size() << " accounting tests passed\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
