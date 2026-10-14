#include <FrameParser.hpp>
#include <NetworkMapModule.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
using Mac = std::array<uint8_t, 6>;
using TimePoint = NetworkMapModule::TimePoint;

const Mac ap{0x02, 0x10, 0x20, 0x30, 0x40, 0x50};
const Mac client{0x02, 0x60, 0x70, 0x80, 0x90, 0xa0};
const Mac wired{0x02, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0};
const Mac broadcast{0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

void check(bool condition, const std::string &message)
{
    if (!condition)
        throw std::runtime_error(message);
}

void near(double actual, double expected, const std::string &message)
{
    check(std::isfinite(actual) && std::abs(actual - expected) < 0.000001,
          message + ": expected " + std::to_string(expected) + ", got " +
              std::to_string(actual));
}

TimePoint at(int seconds)
{
    return TimePoint{} + std::chrono::seconds(seconds);
}

void macAt(Bytes &bytes, size_t offset, const Mac &mac)
{
    check(offset + mac.size() <= bytes.size(), "invalid test fixture MAC offset");
    std::copy(mac.begin(), mac.end(), bytes.begin() + offset);
}

void appendLe16(Bytes &bytes, uint16_t value)
{
    bytes.push_back(static_cast<uint8_t>(value));
    bytes.push_back(static_cast<uint8_t>(value >> 8));
}

Bytes management(uint8_t subtype, const Mac &receiver, const Mac &transmitter,
                 const Mac &bssid)
{
    Bytes bytes(24, 0);
    bytes[0] = static_cast<uint8_t>(subtype << 4);
    macAt(bytes, 4, receiver);
    macAt(bytes, 10, transmitter);
    macAt(bytes, 16, bssid);
    return bytes;
}

Bytes advertisement(uint8_t subtype, const std::string &ssid, uint16_t capabilities)
{
    auto bytes = management(subtype, broadcast, ap, ap);
    bytes.insert(bytes.end(), 8, 0); // TSF timestamp.
    appendLe16(bytes, 100);         // Beacon interval.
    appendLe16(bytes, capabilities);
    bytes.push_back(0);            // SSID information element.
    bytes.push_back(static_cast<uint8_t>(ssid.size()));
    bytes.insert(bytes.end(), ssid.begin(), ssid.end());
    return bytes;
}

Bytes data(uint8_t ds, const Mac &receiver, const Mac &transmitter,
           const Mac &address3, uint8_t subtype = 0, bool retry = false)
{
    Bytes bytes(24, 0);
    bytes[0] = static_cast<uint8_t>(0x08 | (subtype << 4));
    bytes[1] = static_cast<uint8_t>(ds | (retry ? 0x08 : 0));
    macAt(bytes, 4, receiver);
    macAt(bytes, 10, transmitter);
    macAt(bytes, 16, address3);
    if (ds == 3)
        bytes.insert(bytes.end(), wired.begin(), wired.end());
    if ((subtype & 8) != 0)
        appendLe16(bytes, 0); // QoS control.
    if (subtype <= 3 || (subtype >= 8 && subtype <= 11))
        bytes.insert(bytes.end(), {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00});
    return bytes;
}

Bytes control(uint8_t subtype, const Mac &receiver, bool hasAddress2)
{
    Bytes bytes(hasAddress2 ? 16 : 10, 0);
    bytes[0] = static_cast<uint8_t>(0x04 | (subtype << 4));
    macAt(bytes, 4, receiver);
    if (hasAddress2)
        macAt(bytes, 10, client);
    return bytes;
}

Bytes associationRequest(bool reassociation = false)
{
    auto bytes = management(reassociation ? 2 : 0, ap, client, ap);
    appendLe16(bytes, 1);
    appendLe16(bytes, 10);
    if (reassociation)
        bytes.insert(bytes.end(), wired.begin(), wired.end()); // Previous AP.
    return bytes;
}

Bytes associationResponse(uint16_t status, bool reassociation = false)
{
    auto bytes = management(reassociation ? 3 : 1, client, ap, ap);
    appendLe16(bytes, 1);
    appendLe16(bytes, status);
    appendLe16(bytes, 0xc001);
    return bytes;
}

Bytes disconnect(uint8_t subtype)
{
    auto bytes = management(subtype, client, ap, ap);
    appendLe16(bytes, 3);
    return bytes;
}

Frame decode(const Bytes &bytes)
{
    Frame frame;
    check(parseMacFrame(bytes.data(), bytes.size(), frame), "valid MAC fixture rejected");
    return frame;
}

Bytes radiotap(const Bytes &mac)
{
    Bytes bytes{0, 0, 8, 0, 0, 0, 0, 0};
    bytes.insert(bytes.end(), mac.begin(), mac.end());
    return bytes;
}

Bytes radiotapWithFields(const Bytes &mac, uint8_t flags)
{
    // Flags at offset 8; channel aligned to offset 10; antenna signal at 14.
    Bytes bytes{0, 0, 15, 0, 0x2a, 0, 0, 0, flags, 0,
                0x6c, 0x09, 0xa0, 0, 0xd6}; // 2412 MHz, -42 dBm.
    bytes.insert(bytes.end(), mac.begin(), mac.end());
    return bytes;
}

const NetworkInfo &network(const NetworkSnapshot &snapshot, const Mac &bssid = ap)
{
    const auto found = std::find_if(snapshot.networks.begin(), snapshot.networks.end(),
        [&](const auto &info) { return info.bssid == bssid; });
    check(found != snapshot.networks.end(), "expected BSSID absent from snapshot");
    return *found;
}

const LinkInfo &link(const NetworkSnapshot &snapshot)
{
    const auto found = std::find_if(snapshot.links.begin(), snapshot.links.end(),
        [](const auto &info) { return info.bssid == ap && info.station == client; });
    check(found != snapshot.links.end(), "expected AP/station link absent from snapshot");
    return *found;
}

void testAdvertisements()
{
    NetworkMapModule map;
    auto beacon = decode(advertisement(8, "", 1));
    map.observe(beacon, at(0));
    auto initial = map.snapshot();
    check(network(initial).role == NetworkRole::AccessPoint, "ESS beacon must identify AP");
    check(!network(initial).ssid || network(initial).ssid->empty(), "hidden SSID must stay unknown");

    auto response = decode(advertisement(5, "lab wifi", 1));
    response.frequencyMhz = 2412;
    response.signalDbm = -42;
    map.observe(response, at(1));
    const auto snapshot = map.snapshot();
    const auto &info = network(snapshot);
    check(info.ssid && *info.ssid == "lab wifi", "probe response must reveal SSID");
    check(info.frequencyMhz && *info.frequencyMhz == 2412, "frequency observation missing");
    check(info.signalDbm && *info.signalDbm == -42, "transmitter signal observation missing");
    check(info.totals.managementFrames == 2, "advertisement counter must include both frames");
    check(snapshot.stations.empty() && snapshot.links.empty(), "beacon receiver is not a client");

    map.observe(decode(advertisement(8, "", 1)), at(2));
    const auto emptyHidden = map.snapshot();
    check(network(emptyHidden).ssid && *network(emptyHidden).ssid == "lab wifi",
          "empty hidden SSID must preserve the learned SSID");
    map.observe(decode(advertisement(8, std::string(8, '\0'), 1)), at(3));
    const auto hiddenAgain = map.snapshot();
    check(network(hiddenAgain).ssid && *network(hiddenAgain).ssid == "lab wifi",
          "zero-filled hidden SSID must preserve the learned SSID");

    NetworkMapModule initiallyHidden;
    initiallyHidden.observe(decode(advertisement(8, std::string(8, '\0'), 1)), at(0));
    const auto hiddenSnapshot = initiallyHidden.snapshot();
    check(!network(hiddenSnapshot).ssid || network(hiddenSnapshot).ssid->empty(),
          "initial zero-filled hidden SSID must stay unknown");

    NetworkMapModule adhoc;
    adhoc.observe(decode(advertisement(8, "peer network", 2)), at(0));
    const auto adhocSnapshot = adhoc.snapshot();
    check(network(adhocSnapshot).role == NetworkRole::AdHoc, "IBSS beacon must not become AP");

    auto orderedBeacon = advertisement(8, "ordered", 1);
    orderedBeacon[1] |= 0x80;
    orderedBeacon.insert(orderedBeacon.begin() + 24, 4, 0);
    NetworkMapModule ordered;
    ordered.observe(decode(orderedBeacon), at(0));
    const auto orderedSnapshot = ordered.snapshot();
    check(network(orderedSnapshot).ssid && *network(orderedSnapshot).ssid == "ordered",
          "management HT-control must shift fixed fields and information elements");
}

void testInfrastructureAttribution()
{
    NetworkMapModule map;
    const auto beacon = decode(advertisement(8, "lab", 1));
    map.observe(beacon, at(0));
    const auto up = decode(data(1, ap, client, wired));
    const auto down = decode(data(2, client, ap, wired));
    const auto group = decode(data(2, broadcast, ap, wired));
    map.observe(up, at(1));
    map.observe(down, at(2));
    map.observe(group, at(3));
    map.tick(at(5));
    const auto snapshot = map.snapshot();
    const auto &info = network(snapshot);
    check(snapshot.observedFrames == 4, "observed frame count incorrect");
    check(info.totals.dataFrames == 3, "group downlink must count as BSSID data");
    check(info.totals.uplinkBytes == up.capturedBytes, "uplink attributed incorrectly");
    check(info.totals.downlinkBytes == down.capturedBytes + group.capturedBytes,
          "downlink attributed incorrectly");
    check(info.totals.capturedBytes == beacon.capturedBytes + up.capturedBytes +
          down.capturedBytes + group.capturedBytes, "captured bytes must count whole observed MAC frames");
    check(snapshot.stations.size() == 1 && snapshot.stations.front().mac == client,
          "AP, wired address3, or broadcast incorrectly became station");
    check(snapshot.links.size() == 1, "group downlink must not create a link");
    check(link(snapshot).lastDataSeen && *link(snapshot).lastDataSeen == at(2),
          "station data timestamp incorrectly updated by group traffic");
    check(info.activity.recentStations == 1, "recent station count incorrect");
}

void testUnassignedTraffic()
{
    NetworkMapModule map;
    map.observe(decode(advertisement(8, "lab", 1)), at(0));
    map.observe(decode(data(0, ap, client, ap)), at(1));
    map.observe(decode(data(3, ap, client, wired)), at(2));
    map.observe(decode(control(11, ap, true)), at(3));
    map.observe(decode(control(13, client, false)), at(4));
    const auto snapshot = map.snapshot();
    check(snapshot.unassignedDataFrames == 2, "00/11 DS data must remain unassigned");
    check(snapshot.unassignedControlFrames == 2, "ambiguous RTS/ACK must remain unassigned");
    check(network(snapshot).totals.dataFrames == 0, "ambiguous data must not inflate BSSID activity");
    check(snapshot.links.empty(), "ambiguous frames must not create AP/station links");
}

void testAssociationEvidence()
{
    NetworkMapModule rejected;
    rejected.observe(decode(associationResponse(17)), at(0));
    const auto rejectedSnapshot = rejected.snapshot();
    check(rejectedSnapshot.links.empty(), "rejected association must not create successful link");
    check(network(rejectedSnapshot).totals.managementFrames == 1,
          "rejected response is still observed management traffic");

    NetworkMapModule map;
    map.observe(decode(associationRequest()), at(0));
    auto snapshot = map.snapshot();
    check(link(snapshot).associationRequestedAt &&
          *link(snapshot).associationRequestedAt == at(0), "association request evidence missing");
    check(!link(snapshot).associationSucceededAt, "request must not imply success");
    map.observe(decode(associationResponse(0)), at(1));
    map.observe(decode(data(1, ap, client, wired)), at(2));
    snapshot = map.snapshot();
    check(link(snapshot).associationSucceededAt &&
          *link(snapshot).associationSucceededAt == at(1), "data must preserve association evidence");
    map.observe(decode(disconnect(12)), at(3));
    snapshot = map.snapshot();
    check(link(snapshot).disconnectObservedAt &&
          *link(snapshot).disconnectObservedAt == at(3), "deauthentication evidence missing");
    check(link(snapshot).associationSucceededAt.has_value(), "disconnect must preserve earlier success");
    map.observe(decode(associationRequest(true)), at(4));
    map.observe(decode(associationResponse(0, true)), at(5));
    snapshot = map.snapshot();
    check(link(snapshot).associationRequestedAt &&
          *link(snapshot).associationRequestedAt == at(4), "reassociation request evidence missing");
    check(link(snapshot).associationSucceededAt &&
          *link(snapshot).associationSucceededAt == at(5), "reassociation success evidence missing");
    map.observe(decode(disconnect(10)), at(6));
    snapshot = map.snapshot();
    check(link(snapshot).disconnectObservedAt &&
          *link(snapshot).disconnectObservedAt == at(6), "disassociation evidence missing");
}

void testMalformedInformationElements()
{
    NetworkMapModule map;
    const auto valid = decode(advertisement(8, "stable", 1));
    map.observe(valid, at(0));
    auto malformed = advertisement(8, "x", 1);
    malformed[37] = 30; // Declared SSID extends past captured frame.
    Frame parsed = valid;
    check(!parseMacFrame(malformed.data(), malformed.size(), parsed),
          "truncated SSID information element accepted by parser");
    check(parsed.bytes == valid.bytes, "failed parse must leave previous frame unchanged");
    Frame directlySupplied = valid;
    directlySupplied.bytes = malformed;
    directlySupplied.capturedBytes = malformed.size();
    map.observe(directlySupplied, at(1));
    auto truncated = advertisement(5, "", 1);
    truncated.pop_back(); // Element has its ID but no length byte.
    check(!parseMacFrame(truncated.data(), truncated.size(), parsed),
          "information element without length accepted by parser");
    directlySupplied.bytes = truncated;
    directlySupplied.capturedBytes = truncated.size();
    map.observe(directlySupplied, at(2));
    const auto snapshot = map.snapshot();
    check(network(snapshot).ssid && *network(snapshot).ssid == "stable",
          "malformed information element corrupted known SSID");
    check(snapshot.networks.size() == 1 && snapshot.links.empty(),
          "malformed information element created extra topology");
}

void testActivityAndSilence()
{
    NetworkMapModule map;
    map.observe(decode(advertisement(8, "lab", 1)), at(0));
    const auto up = decode(data(1, ap, client, wired));
    const auto retry = decode(data(2, client, ap, wired, 8, true));
    map.observe(up, at(1));
    map.observe(retry, at(2));
    map.tick(at(4));
    auto snapshot = map.snapshot();
    const auto &active = network(snapshot);
    near(active.activity.dataFramesPerSecond, 0.5, "rolling data rate");
    near(active.activity.managementFramesPerSecond, 0.25, "management rate separate from data");
    near(active.activity.uplinkBytesPerSecond, up.capturedBytes / 4.0, "rolling uplink byte rate");
    near(active.activity.downlinkBytesPerSecond, retry.capturedBytes / 4.0, "rolling downlink byte rate");
    check(active.totals.retries == 1, "observed retry counter incorrect");
    map.tick(at(8));
    snapshot = map.snapshot();
    near(network(snapshot).activity.dataFramesPerSecond, 0, "silence must clear data rate");
    near(network(snapshot).activity.managementFramesPerSecond, 0, "silence must clear management rate");
    near(network(snapshot).activity.uplinkBytesPerSecond, 0, "silence must clear uplink rate");
    near(network(snapshot).activity.downlinkBytesPerSecond, 0, "silence must clear downlink rate");
    check(network(snapshot).totals.dataFrames == 2, "rolling expiry must retain lifetime totals");
    check(network(snapshot).activity.recentStations == 1, "station still within ten second window");
    map.tick(at(12));
    snapshot = map.snapshot();
    check(network(snapshot).activity.recentStations == 0, "station must expire at age ten seconds");
    check(!network(snapshot).stale, "network must remain fresh before age thirty seconds");
    map.tick(at(32));
    snapshot = map.snapshot();
    check(network(snapshot).stale && snapshot.stations.front().stale && link(snapshot).stale,
          "network/station/link must become stale at age thirty seconds");

    NetworkMapModule instant;
    instant.observe(up, at(100));
    instant.tick(at(100));
    const auto instantSnapshot = instant.snapshot();
    near(network(instantSnapshot).activity.dataFramesPerSecond, 1, "initial rate must use finite denominator");
}

void testControlParsing()
{
    const auto rts = decode(control(11, ap, true));
    check(rts.hasTransmitter && rts.transmitter == client, "RTS transmitter missing");
    const auto psPoll = decode(control(10, ap, true));
    check(psPoll.hasTransmitter && psPoll.transmitter == client, "PS-Poll transmitter missing");
    const auto cts = decode(control(12, client, false));
    const auto ack = decode(control(13, client, false));
    check(!cts.hasTransmitter && !ack.hasTransmitter, "CTS/ACK must not invent transmitter");
    Frame frame;
    auto truncated = control(11, ap, true);
    truncated.pop_back();
    check(!parseMacFrame(truncated.data(), truncated.size(), frame), "truncated RTS accepted");
}

void testExplicitControlBssid()
{
    NetworkMapModule map;
    map.observe(decode(advertisement(8, "lab", 1)), at(0));
    map.observe(decode(control(10, ap, true)), at(1));
    auto cfEnd = control(14, broadcast, true);
    macAt(cfEnd, 10, ap); // CF-End address2 identifies the BSSID.
    map.observe(decode(cfEnd), at(2));
    map.tick(at(2));
    const auto snapshot = map.snapshot();
    check(network(snapshot).totals.controlFrames == 2,
          "PS-Poll/CF-End explicit BSSID attribution missing");
    check(snapshot.unassignedControlFrames == 0, "explicit BSSID control should be assigned");
    check(snapshot.stations.size() == 1 && snapshot.stations.front().mac == client,
          "PS-Poll must identify station without making CF-End broadcast a station");
    check(snapshot.links.empty() && !network(snapshot).lastDataSeen &&
          network(snapshot).activity.recentStations == 0,
          "control-only observations must not create data evidence or recent data stations");
}

void testHeaderLengths()
{
    Frame frame;
    auto truncatedManagement = management(8, broadcast, ap, ap);
    truncatedManagement.resize(23);
    check(!parseMacFrame(truncatedManagement.data(), truncatedManagement.size(), frame),
          "truncated management header accepted");
    auto qos = data(1, ap, client, wired, 12);
    check(parseMacFrame(qos.data(), qos.size(), frame), "complete QoS-null header rejected");
    qos.pop_back();
    check(!parseMacFrame(qos.data(), qos.size(), frame), "truncated QoS header accepted");
    auto wds = data(3, ap, client, wired, 4);
    check(parseMacFrame(wds.data(), wds.size(), frame), "complete four-address null header rejected");
    wds.pop_back();
    check(!parseMacFrame(wds.data(), wds.size(), frame), "truncated four-address header accepted");
    auto ordered = data(1, ap, client, wired, 12);
    ordered[1] |= 0x80;
    ordered.insert(ordered.end(), 4, 0);
    check(parseMacFrame(ordered.data(), ordered.size(), frame), "complete QoS HT-control header rejected");
    ordered.pop_back();
    check(!parseMacFrame(ordered.data(), ordered.size(), frame), "truncated HT-control header accepted");
}

void testRadiotapValidation()
{
    const auto mac = data(1, ap, client, wired);
    Frame frame;
    const auto minimal = radiotap(mac);
    check(parseFrame(minimal.data(), minimal.size(), frame), "minimal radiotap header rejected");
    check(frame.bytes == mac && frame.capturedBytes == mac.size(), "minimal radiotap byte accounting");
    auto invalid = minimal;
    invalid[0] = 1;
    check(!parseFrame(invalid.data(), invalid.size(), frame), "unsupported radiotap version accepted");
    invalid = minimal;
    invalid[2] = 4;
    check(!parseFrame(invalid.data(), invalid.size(), frame), "radiotap length below eight accepted");
    invalid = minimal;
    invalid[2] = 0xff;
    invalid[3] = 0xff;
    check(!parseFrame(invalid.data(), invalid.size(), frame), "radiotap length beyond capture accepted");
    invalid = minimal;
    invalid[7] = 0x80; // Extension bit set but declared header has no next bitmap.
    check(!parseFrame(invalid.data(), invalid.size(), frame), "truncated extended bitmap accepted");
    Bytes extended{0, 0, 12, 0, 0, 0, 0, 0x80, 0, 0, 0, 0};
    extended.insert(extended.end(), mac.begin(), mac.end());
    check(parseFrame(extended.data(), extended.size(), frame), "valid extended bitmap rejected");
    Bytes shortChannel{0, 0, 9, 0, 8, 0, 0, 0, 0};
    shortChannel.insert(shortChannel.end(), mac.begin(), mac.end());
    check(!parseFrame(shortChannel.data(), shortChannel.size(), frame), "truncated channel field accepted");
}

void testRadiotapMetadataAndNormalization()
{
    const auto mac = data(1, ap, client, wired, 8);
    Frame frame;
    const auto metadata = radiotapWithFields(mac, 0);
    check(parseFrame(metadata.data(), metadata.size(), frame), "radiotap metadata rejected");
    check(frame.frequencyMhz && *frame.frequencyMhz == 2412, "radiotap channel not decoded");
    check(frame.signalDbm && *frame.signalDbm == -42, "signed radiotap signal not decoded");
    auto fcs = mac;
    fcs.insert(fcs.end(), {0x11, 0x22, 0x33, 0x44});
    const auto withFcs = radiotapWithFields(fcs, 0x10);
    check(parseFrame(withFcs.data(), withFcs.size(), frame), "FCS-bearing frame rejected");
    check(frame.bytes == mac, "FCS must be excluded from normalized MAC bytes");
    check(frame.capturedBytes == mac.size() + 4, "FCS byte count not preserved");
    auto padded = mac;
    padded.insert(padded.begin() + 26, {0xde, 0xad});
    const auto withPadding = radiotapWithFields(padded, 0x20);
    check(parseFrame(withPadding.data(), withPadding.size(), frame), "padded QoS frame rejected");
    check(frame.bytes == mac, "radiotap data padding not removed at header/body boundary");
    check(frame.capturedBytes == mac.size() + 2, "data padding byte count not preserved");
    padded.insert(padded.end(), {0x11, 0x22, 0x33, 0x44});
    const auto withPaddingAndFcs = radiotapWithFields(padded, 0x30);
    check(parseFrame(withPaddingAndFcs.data(), withPaddingAndFcs.size(), frame),
          "frame with both padding and FCS rejected");
    check(frame.bytes == mac && frame.capturedBytes == mac.size() + 6,
          "combined padding/FCS normalization or byte accounting incorrect");
    const auto badFcs = radiotapWithFields(mac, 0x40);
    check(!parseFrame(badFcs.data(), badFcs.size(), frame), "bad-FCS observation must be rejected");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"advertisements and BSS roles", testAdvertisements},
        {"infrastructure address attribution", testInfrastructureAttribution},
        {"ambiguous data/control attribution", testUnassignedTraffic},
        {"association and disconnect evidence", testAssociationEvidence},
        {"malformed information elements", testMalformedInformationElements},
        {"activity windows and silence", testActivityAndSilence},
        {"control transmitter parsing", testControlParsing},
        {"explicit control BSSID attribution", testExplicitControlBssid},
        {"variable MAC header lengths", testHeaderLengths},
        {"radiotap bounds and extension bitmap", testRadiotapValidation},
        {"radiotap metadata, FCS and padding", testRadiotapMetadataAndNormalization},
    };
    size_t failures = 0;
    for (const auto &test : tests) {
        try {
            test.second();
            std::cout << "PASS " << test.first << '\n';
        } catch (const std::exception &error) {
            ++failures;
            std::cerr << "FAIL " << test.first << ": " << error.what() << '\n';
        }
    }
    std::cout << (tests.size() - failures) << '/' << tests.size() << " tests passed\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
