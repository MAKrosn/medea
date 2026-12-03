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
const Mac secondAp{0x02, 0x10, 0x20, 0x30, 0x40, 0x51};
const Mac client{0x02, 0x60, 0x70, 0x80, 0x90, 0xa0};
const Mac secondClient{0x02, 0x60, 0x70, 0x80, 0x90, 0xa1};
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

Bytes advertisement(uint8_t subtype, const std::string &ssid, uint16_t capabilities,
                    const Mac &bssid = ap)
{
    auto bytes = management(subtype, broadcast, bssid, bssid);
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

Bytes control(uint8_t subtype, const Mac &receiver, bool hasAddress2,
              const Mac &transmitter = client)
{
    Bytes bytes(hasAddress2 ? 16 : 10, 0);
    bytes[0] = static_cast<uint8_t>(0x04 | (subtype << 4));
    macAt(bytes, 4, receiver);
    if (hasAddress2)
        macAt(bytes, 10, transmitter);
    if (subtype == 8 || subtype == 9) {
        appendLe16(bytes, 0x0004); // Compressed block acknowledgment control.
        appendLe16(bytes, 0);      // Starting sequence control.
        if (subtype == 9)
            bytes.insert(bytes.end(), 8, 0); // Compressed acknowledgment bitmap.
    }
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

const StationInfo &station(const NetworkSnapshot &snapshot, const Mac &mac = client)
{
    const auto found = std::find_if(snapshot.stations.begin(), snapshot.stations.end(),
        [&](const auto &info) { return info.mac == mac; });
    check(found != snapshot.stations.end(), "expected station absent from snapshot");
    return *found;
}

const LinkInfo &link(const NetworkSnapshot &snapshot, const Mac &bssid = ap,
                     const Mac &station = client)
{
    const auto found = std::find_if(snapshot.links.begin(), snapshot.links.end(),
        [&](const auto &info) { return info.bssid == bssid && info.station == station; });
    check(found != snapshot.links.end(), "expected AP/station link absent from snapshot");
    return *found;
}

const LinkInfo &device(const NetworkSnapshot &snapshot, const Mac &bssid = ap,
                       const Mac &station = client)
{
    const auto &devices = network(snapshot, bssid).devices;
    const auto found = std::find_if(devices.begin(), devices.end(),
        [&](const auto &info) { return info.station == station; });
    check(found != devices.end(), "expected device absent from its network");
    check(found->bssid == bssid, "device grouped under another network's BSSID");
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

void testUniqueIdentityIds()
{
    NetworkMapModule map;
    check(!map.findIdentityId(ap) && !map.findIdentityId(broadcast) &&
          !map.findIdentityId(Mac{}),
          "unknown and group addresses must not receive IDs from a lookup");
    // Discover networks in reverse MAC order; IDs encode their MAC addresses,
    // independently of discovery or snapshot order.
    map.observe(decode(advertisement(8, "second", 1, secondAp)), at(0));
    map.observe(decode(advertisement(8, "first", 1)), at(1));
    const auto advertised = map.snapshot();
    check(network(advertised, secondAp).id == "AhAgMEBR" &&
          network(advertised).id == "AhAgMEBQ",
          "network-only observations must receive distinct base64 MAC IDs");
    check(map.findIdentityId(secondAp) == "AhAgMEBR" &&
          map.findIdentityId(ap) == "AhAgMEBQ" &&
          !map.findIdentityId(client) && !map.findIdentityId(broadcast),
          "identity lookup must find network-only APs without allocating unknown IDs");
    check(advertised.stations.empty(), "assigning an AP ID must not create a device row");

    map.observe(decode(data(1, secondAp, secondClient, wired)), at(2));
    map.observe(decode(data(1, ap, client, wired)), at(3));
    const auto snapshot = map.snapshot();
    check(station(snapshot, secondAp).id == network(snapshot, secondAp).id &&
          station(snapshot, ap).id == network(snapshot).id,
          "an AP and its device row must share the same MAC identity ID");
    check(station(snapshot, secondClient).id == "AmBwgJCh" &&
          station(snapshot).id == "AmBwgJCg",
          "device IDs must uniquely encode their MAC addresses");
    check(map.findIdentityId(secondClient) == "AmBwgJCh" &&
          map.findIdentityId(client) == "AmBwgJCg",
          "identity lookup must agree with device IDs");
    check(network(advertised, secondAp).id == network(snapshot, secondAp).id &&
          network(advertised).id == network(snapshot).id,
          "later device discovery must preserve network IDs in every snapshot");

    NetworkMapModule anotherSession;
    anotherSession.observe(decode(data(1, ap, client, wired)), at(0));
    anotherSession.observe(decode(data(1, secondAp, secondClient, wired)), at(1));
    const auto restarted = anotherSession.snapshot();
    check(network(restarted).id == network(snapshot).id &&
          network(restarted, secondAp).id == network(snapshot, secondAp).id &&
          station(restarted).id == station(snapshot).id &&
          station(restarted, secondClient).id == station(snapshot, secondClient).id,
          "independent sessions and discovery orders must produce identical IDs");
}

void testStableIdentityIds()
{
    NetworkMapModule map;
    map.observe(decode(control(11, secondAp, true)), at(0));
    const auto unknown = map.snapshot();
    const auto apId = station(unknown, secondAp).id;
    const auto clientId = station(unknown).id;
    check(unknown.networks.empty() && apId == "AhAgMEBR" && clientId == "AmBwgJCg",
          "unknown unicast endpoints must receive distinct device IDs");

    map.observe(decode(advertisement(8, "discovered", 1, secondAp)), at(1));
    auto snapshot = map.snapshot();
    check(network(snapshot, secondAp).id == apId &&
          station(snapshot, secondAp).id == apId && station(snapshot).id == clientId,
          "discovering an endpoint's AP role must preserve all identity IDs");

    map.tick(at(40));
    snapshot = map.snapshot();
    check(network(snapshot, secondAp).stale && station(snapshot).stale &&
          network(snapshot, secondAp).id == apId && station(snapshot).id == clientId,
          "stale state must retain network and device identity IDs");

    map.observe(decode(data(1, secondAp, client, wired)), at(41));
    map.observe(decode(data(1, ap, client, wired)), at(42));
    snapshot = map.snapshot();
    check(!network(snapshot, secondAp).stale && !station(snapshot).stale &&
          network(snapshot, secondAp).id == apId && station(snapshot).id == clientId,
          "new observations and a second network link must retain existing IDs");
    check(network(snapshot).id == "AhAgMEBQ" && station(snapshot, ap).id == "AhAgMEBQ",
          "a newly discovered MAC must receive its own ID after earlier activity expires");
    check(station(unknown, secondAp).id == apId && station(unknown).id == clientId,
          "later observations must leave IDs in previous snapshots unchanged");
}

void testIdentityEncodingBoundaries()
{
    const std::vector<std::pair<Mac, std::string>> cases{
        {{0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, "AAAAAAAB"},
        {{0x00, 0x00, 0x00, 0x00, 0x00, 0x19}, "AAAAAAAZ"},
        {{0x00, 0x00, 0x00, 0x00, 0x00, 0x1a}, "AAAAAAAa"},
        {{0x00, 0x00, 0x00, 0x00, 0x00, 0x3e}, "AAAAAAA+"},
        {{0x00, 0x00, 0x00, 0x00, 0x00, 0x3f}, "AAAAAAA/"},
        {{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}, "AgAAAAAB"},
        {{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff}, "/v//////"},
    };
    NetworkMapModule map;
    for (const auto& [mac, expected] : cases) {
        map.observe(decode(advertisement(8, "boundary", 1, mac)), at(0));
        check(map.findIdentityId(mac) == expected,
              "IDs must use standard base64 without truncating any of the 48 MAC bits");
        const auto id = map.findIdentityId(mac);
        check(id && id->size() == 8 && id->find('=') == std::string::npos,
              "six MAC bytes must produce exactly eight ID characters without padding");
    }
    const auto snapshot = map.snapshot();
    check(snapshot.networks.size() == cases.size() && snapshot.stations.empty(),
          "encoding boundaries must preserve distinct network-only identities");
    for (const auto& [mac, expected] : cases)
        check(network(snapshot, mac).id == expected,
              "network IDs must preserve the canonical encoding in snapshots");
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
    check(snapshot.stations.size() == 2 &&
          snapshot.stations.front().mac == ap && snapshot.stations.back().mac == client,
          "only the unicast AP and client radio endpoints must become devices");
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
    check(snapshot.unassignedDataFrames == 1, "four-address WDS data must remain unassigned");
    check(snapshot.unassignedControlFrames == 1, "RA-only ACK must remain unassigned");
    check(network(snapshot).totals.dataFrames == 1 &&
          network(snapshot).totals.uplinkBytes == 0 && network(snapshot).totals.downlinkBytes == 0,
          "00 DS data must use address3 BSSID without inventing an infrastructure direction");
    check(snapshot.links.size() == 1 && device(snapshot).totals.controlFrames == 1 &&
          device(snapshot).totals.dataFrames == 1,
          "00 DS and RTS must map a known AP's peer independently of WDS data and ACK");
}

void testNoDsPeerDeviceDiscovery()
{
    NetworkMapModule map;
    const auto peer = decode(data(0, client, secondClient, ap));
    auto transmitted = peer;
    transmitted.frequencyMhz = 2412;
    transmitted.signalDbm = -63;
    map.observe(transmitted, at(0));
    auto snapshot = map.snapshot();
    check(snapshot.observedFrames == 1 && snapshot.unassignedDataFrames == 0 &&
          snapshot.networks.size() == 1 && network(snapshot).role == NetworkRole::Unknown &&
          network(snapshot).devices.size() == 2 && snapshot.links.size() == 2 &&
          snapshot.stations.size() == 2,
          "00 DS address3 must identify a BSS and both individual peer endpoints");
    check(network(snapshot).totals.dataFrames == 1 &&
          network(snapshot).totals.capturedBytes == peer.capturedBytes &&
          network(snapshot).totals.uplinkBytes == 0 && network(snapshot).totals.downlinkBytes == 0,
          "peer traffic must count once at its BSSID without asserting an uplink or downlink");
    for (const auto &stationMac : {client, secondClient}) {
        const auto &observed = device(snapshot, ap, stationMac);
        check(observed.state == ConnectionState::Inferred && observed.lastDataSeen == at(0) &&
              observed.totals.dataFrames == 1 && observed.totals.capturedBytes == peer.capturedBytes &&
              observed.frequencyMhz == 2412 &&
              link(snapshot, ap, stationMac).totals.dataFrames == observed.totals.dataFrames,
              "each peer endpoint must retain its own device observation and agree with flat links");
    }
    check(!device(snapshot).signalDbm && device(snapshot, ap, secondClient).signalDbm == -63 &&
          !network(snapshot).signalDbm,
          "peer traffic signal belongs only to the transmitting station");
    map.observe(decode(advertisement(8, "later named network", 1)), at(1));
    snapshot = map.snapshot();
    check(network(snapshot).role == NetworkRole::AccessPoint &&
          network(snapshot).ssid == "later named network" &&
          network(snapshot).devices.size() == 2 && device(snapshot).firstSeen == at(0),
          "later advertisements must name the observed BSS while preserving earlier peer devices");
}

void testNoDsGroupTrafficAndEndpointFiltering()
{
    NetworkMapModule group;
    group.observe(decode(data(0, broadcast, client, ap)), at(0));
    auto snapshot = group.snapshot();
    check(snapshot.links.empty() && snapshot.stations.empty() && snapshot.communications.empty() &&
          network(snapshot).totals.dataFrames == 1 &&
          network(snapshot).groupTraffic.broadcastFrames == 1 &&
          network(snapshot).groupTraffic.broadcastBytes == snapshot.networks.front().totals.capturedBytes,
          "group-addressed peer traffic must remain network statistics without introducing devices");
    group.observe(decode(data(0, client, client, ap)), at(1));
    snapshot = group.snapshot();
    check(device(snapshot).totals.dataFrames == 1 &&
          snapshot.stations.front().totals.dataFrames == 1 && network(snapshot).totals.dataFrames == 2 &&
          network(snapshot).groupTraffic.broadcastFrames == 1,
          "unicast peer observations count once and must not absorb broadcast-only device traffic");

    NetworkMapModule apEndpoints;
    apEndpoints.observe(decode(advertisement(8, "lab", 1)), at(0));
    apEndpoints.observe(decode(advertisement(8, "another AP", 1, secondAp)), at(0));
    apEndpoints.observe(decode(data(0, secondAp, client, ap)), at(1));
    snapshot = apEndpoints.snapshot();
    check(network(snapshot).devices.size() == 1 && snapshot.links.size() == 1 &&
          snapshot.stations.size() == 2 && snapshot.stations.front().mac == secondAp &&
          snapshot.stations.back().mac == client,
          "a known AP endpoint must remain visible without becoming another network's station");

    NetworkMapModule adhoc;
    adhoc.observe(decode(advertisement(8, "peer BSS", 2)), at(0));
    adhoc.observe(decode(data(0, client, secondClient, ap)), at(1));
    snapshot = adhoc.snapshot();
    check(network(snapshot).role == NetworkRole::AdHoc && network(snapshot).devices.size() == 2 &&
          network(snapshot).totals.uplinkBytes == 0 && network(snapshot).totals.downlinkBytes == 0,
          "peer data must preserve the advertised IBSS role and unknown infrastructure direction");

    NetworkMapModule invalidBssid;
    invalidBssid.observe(decode(data(0, client, secondClient, broadcast)), at(0));
    snapshot = invalidBssid.snapshot();
    check(snapshot.networks.empty() && snapshot.links.empty() && snapshot.unassignedDataFrames == 1,
          "a group address3 cannot establish a BSS or network device mapping");
}

void testControlOnlyDeviceDiscovery()
{
    for (const uint8_t subtype : {8, 9, 11}) {
        NetworkMapModule map;
        auto beacon = decode(advertisement(8, "control only", 1));
        beacon.frequencyMhz = 2412;
        map.observe(beacon, at(0));

        auto fromDevice = decode(control(subtype, ap, true));
        fromDevice.frequencyMhz = 2412;
        fromDevice.signalDbm = -67;
        map.observe(fromDevice, at(1));
        auto fromAp = decode(control(subtype, client, true, ap));
        fromAp.frequencyMhz = 2412;
        fromAp.signalDbm = -31;
        map.observe(fromAp, at(2));
        map.tick(at(2));
        const auto snapshot = map.snapshot();
        const auto &observed = device(snapshot);
        check(snapshot.links.size() == 1 && network(snapshot).devices.size() == 1 &&
              snapshot.stations.size() == 2 && snapshot.stations.front().mac == ap &&
              snapshot.stations.back().mac == client,
              "RTS/BAR/BA must expose both radio endpoints and discover one network station");
        check(snapshot.observedFrames == 3 && snapshot.unassignedControlFrames == 0 &&
              network(snapshot).totals.controlFrames == 2 &&
              observed.totals.controlFrames == 2 &&
              observed.totals.capturedBytes == fromDevice.capturedBytes + fromAp.capturedBytes,
              "control-only device counters must count both directions once");
        check(observed.state == ConnectionState::Inferred &&
              observed.evidence == LinkEvidence::ControlObserved && !observed.lastDataSeen &&
              !observed.lastPowerSaveSeen && !observed.associationSucceededAt &&
              !network(snapshot).lastDataSeen && observed.totals.dataFrames == 0 &&
              observed.totals.uplinkBytes == 0 && observed.totals.downlinkBytes == 0 &&
              network(snapshot).activity.recentStations == 0,
              "control evidence must not invent association success or data activity");
        check(observed.frequencyMhz == 2412 && observed.signalDbm == -67 &&
              network(snapshot).signalDbm == -31,
              "control discovery must keep station and AP transmission metadata separate");
        check(observed.lastSeen == at(2) && link(snapshot).lastSeen == observed.lastSeen &&
              link(snapshot).totals.controlFrames == observed.totals.controlFrames,
              "control-only devices must agree between grouped and flat snapshots");
    }
}

void testUnknownControlEndpoints()
{
    NetworkMapModule pairs;
    const auto rts = decode(control(11, ap, true));
    pairs.observe(rts, at(0));
    const auto pairSnapshot = pairs.snapshot();
    check(pairSnapshot.networks.empty() && pairSnapshot.links.empty() &&
          pairSnapshot.stations.size() == 2 && pairSnapshot.unassignedControlFrames == 1,
          "unknown RTS endpoints must remain visible without inventing an AP relationship");
    check(std::all_of(pairSnapshot.stations.begin(), pairSnapshot.stations.end(),
              [&](const auto &station) {
                  return station.totals.controlFrames == 1 &&
                         station.totals.capturedBytes == rts.capturedBytes;
              }), "unknown control endpoints must each retain one observation");

    NetworkMapModule singleAddress;
    singleAddress.observe(decode(control(13, client, false)), at(0));
    singleAddress.observe(decode(control(12, client, false)), at(1));
    auto snapshot = singleAddress.snapshot();
    check(snapshot.networks.empty() && snapshot.links.empty() && snapshot.stations.size() == 1 &&
          snapshot.stations.front().mac == client &&
          snapshot.stations.front().totals.controlFrames == 2 &&
          snapshot.unassignedControlFrames == 2,
          "ACK/CTS receivers must remain visible as unassigned stations");
    singleAddress.observe(decode(advertisement(8, "known AP", 1)), at(2));
    singleAddress.observe(decode(control(13, ap, false)), at(3));
    snapshot = singleAddress.snapshot();
    check(snapshot.links.empty() && snapshot.stations.size() == 2 &&
          snapshot.stations.front().mac == ap && snapshot.stations.back().mac == client &&
          network(snapshot).devices.empty() && network(snapshot).totals.controlFrames == 0,
          "RA-only ACK must expose its AP receiver without inventing a network station or control link");
}

void testControlDiscoveryRejectsAmbiguousPeers()
{
    NetworkMapModule map;
    map.observe(decode(advertisement(8, "first AP", 1)), at(0));
    map.observe(decode(advertisement(8, "second AP", 1, secondAp)), at(0));
    map.observe(decode(control(11, ap, true, secondAp)), at(1));
    map.observe(decode(control(11, broadcast, true, ap)), at(2));
    map.observe(decode(control(11, Mac{}, true, ap)), at(3));
    auto snapshot = map.snapshot();
    check(snapshot.links.empty() && network(snapshot).devices.empty() &&
          network(snapshot, secondAp).devices.empty() && snapshot.stations.size() == 2 &&
          snapshot.stations.front().mac == ap && snapshot.stations.back().mac == secondAp &&
          snapshot.unassignedControlFrames == 3,
          "AP/AP endpoints must remain visible while ambiguous peers cannot establish network membership");

    NetworkMapModule differentChannel;
    auto beacon = decode(advertisement(8, "channel one", 1));
    beacon.frequencyMhz = 2412;
    differentChannel.observe(beacon, at(0));
    auto rts = decode(control(11, ap, true));
    rts.frequencyMhz = 2437;
    differentChannel.observe(rts, at(1));
    snapshot = differentChannel.snapshot();
    check(snapshot.links.empty() && network(snapshot).devices.empty() &&
          snapshot.unassignedControlFrames == 1 && network(snapshot).frequencyMhz == 2412,
          "control traffic on a conflicting frequency must not be assigned to a known AP");
    rts.frequencyMhz = 2412;
    differentChannel.observe(rts, at(2));
    snapshot = differentChannel.snapshot();
    check(device(snapshot).totals.controlFrames == 1 && snapshot.unassignedControlFrames == 1,
          "a matching-frequency exchange must discover the peer without counting a prior conflict");

    NetworkMapModule adhoc;
    adhoc.observe(decode(advertisement(8, "peer network", 2)), at(0));
    adhoc.observe(decode(control(11, ap, true)), at(1));
    snapshot = adhoc.snapshot();
    check(snapshot.links.empty() && network(snapshot).devices.empty(),
          "an IBSS identity must not be used as an infrastructure AP for control inference");
}

void testControlDiscoveryPreservesAssociationHistory()
{
    NetworkMapModule map;
    map.observe(decode(advertisement(8, "lab", 1)), at(0));
    map.observe(decode(associationResponse(0)), at(1));
    map.observe(decode(control(11, ap, true)), at(2));
    auto snapshot = map.snapshot();
    check(device(snapshot).state == ConnectionState::Associated &&
          device(snapshot).associationSucceededAt == at(1) && !device(snapshot).lastDataSeen,
          "control evidence must preserve an observed successful association without inventing data");
    map.observe(decode(disconnect(12)), at(3));
    map.observe(decode(control(9, client, true, ap)), at(4));
    snapshot = map.snapshot();
    check(device(snapshot).state == ConnectionState::Inferred &&
          device(snapshot).associationSucceededAt == at(1) &&
          device(snapshot).disconnectObservedAt == at(3) && !device(snapshot).lastDataSeen,
          "control after a disconnect must infer new activity while preserving history");
}

void testControlBeforeAdvertisement()
{
    NetworkMapModule map;
    auto rts = decode(control(11, ap, true));
    rts.frequencyMhz = 2412;
    rts.signalDbm = -65;
    map.observe(rts, at(0));
    auto snapshot = map.snapshot();
    check(snapshot.links.empty() && snapshot.unassignedControlFrames == 1,
          "control before AP discovery must initially remain unassigned");
    auto beacon = decode(advertisement(8, "later AP", 1));
    beacon.frequencyMhz = 2412;
    map.observe(beacon, at(1));
    snapshot = map.snapshot();
    check(snapshot.observedFrames == 2 && snapshot.unassignedControlFrames == 0 &&
          network(snapshot).totals.controlFrames == 1 && device(snapshot).totals.controlFrames == 1,
          "later AP discovery must attribute pending control evidence exactly once");
    check(device(snapshot).firstSeen == at(0) && device(snapshot).lastSeen == at(0) &&
          network(snapshot).lastSeen == at(1) && device(snapshot).signalDbm == -65 &&
          !device(snapshot).lastDataSeen,
          "pending evidence must retain the original observation time and transmitter signal");
    const auto station = std::find_if(snapshot.stations.begin(), snapshot.stations.end(),
        [](const auto &entry) { return entry.mac == client; });
    check(station != snapshot.stations.end() && station->totals.controlFrames == 1,
          "reattributing pending control must not count the station observation twice");
    map.observe(beacon, at(2));
    snapshot = map.snapshot();
    check(snapshot.observedFrames == 3 && network(snapshot).totals.controlFrames == 1 &&
          device(snapshot).totals.controlFrames == 1,
          "subsequent advertisements must not replay already attributed control evidence");
}

void testPendingControlExpiresAndStaysBounded()
{
    NetworkMapModule expired;
    expired.observe(decode(control(11, ap, true)), at(0));
    expired.observe(decode(advertisement(8, "late AP", 1)), at(5));
    auto snapshot = expired.snapshot();
    check(snapshot.links.empty() && snapshot.unassignedControlFrames == 1 &&
          network(snapshot).totals.controlFrames == 0,
          "control evidence aged five seconds must stay unassigned after AP discovery");

    NetworkMapModule recent;
    recent.observe(decode(control(11, ap, true)), at(0));
    recent.observe(decode(advertisement(8, "recent AP", 1)), at(4));
    snapshot = recent.snapshot();
    check(snapshot.unassignedControlFrames == 0 && device(snapshot).totals.controlFrames == 1,
          "control evidence younger than five seconds must remain available for attribution");

    NetworkMapModule bounded;
    const auto rts = decode(control(11, ap, true));
    for (size_t index = 0; index < 257; ++index)
        bounded.observe(rts, at(0));
    bounded.observe(decode(advertisement(8, "busy AP", 1)), at(1));
    snapshot = bounded.snapshot();
    check(snapshot.observedFrames == 258 && snapshot.unassignedControlFrames == 1 &&
          network(snapshot).totals.controlFrames == 256 &&
          device(snapshot).totals.controlFrames == 256,
          "pending control history must remain bounded without losing global observations");
    const auto station = std::find_if(snapshot.stations.begin(), snapshot.stations.end(),
        [](const auto &entry) { return entry.mac == client; });
    check(station != snapshot.stations.end() && station->totals.controlFrames == 257,
          "overflow and later attribution must preserve station lifetime observations");
}

void testPendingControlFrequencyAndNewerData()
{
    NetworkMapModule mismatch;
    auto rts = decode(control(11, ap, true));
    rts.frequencyMhz = 2437;
    mismatch.observe(rts, at(0));
    auto beacon = decode(advertisement(8, "different channel", 1));
    beacon.frequencyMhz = 2412;
    mismatch.observe(beacon, at(1));
    auto snapshot = mismatch.snapshot();
    check(snapshot.links.empty() && snapshot.unassignedControlFrames == 1 &&
          network(snapshot).totals.controlFrames == 0,
          "later AP discovery must reject pending evidence captured on a conflicting frequency");

    NetworkMapModule dataConfirmed;
    rts.frequencyMhz = 2412;
    rts.signalDbm = -65;
    dataConfirmed.observe(rts, at(0));
    auto uplink = decode(data(1, ap, client, wired));
    uplink.frequencyMhz = 2412;
    uplink.signalDbm = -51;
    dataConfirmed.observe(uplink, at(1));
    snapshot = dataConfirmed.snapshot();
    check(snapshot.observedFrames == 2 && snapshot.unassignedControlFrames == 0 &&
          device(snapshot).totals.controlFrames == 1 && device(snapshot).totals.dataFrames == 1 &&
          network(snapshot).totals.controlFrames == 1 &&
          network(snapshot).totals.dataFrames == 1,
          "infrastructure data must confirm pending control evidence without double counting frames");
    check(device(snapshot).firstSeen == at(0) && device(snapshot).lastSeen == at(1) &&
          device(snapshot).lastDataSeen == at(1) &&
          device(snapshot).evidence == LinkEvidence::DataObserved &&
          device(snapshot).signalDbm == -51 && network(snapshot).lastSeen == at(1),
          "older pending control must not replace newer data evidence, metadata or timestamps");
    const auto station = std::find_if(snapshot.stations.begin(), snapshot.stations.end(),
        [](const auto &entry) { return entry.mac == client; });
    check(station != snapshot.stations.end() && station->totals.controlFrames == 1 &&
          station->totals.dataFrames == 1,
          "infrastructure confirmation must not recount the pending station observation");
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
    check(device(snapshot).state == ConnectionState::AssociationRequested,
          "association request must show a pending device");
    map.observe(decode(associationResponse(0)), at(1));
    map.observe(decode(data(1, ap, client, wired)), at(2));
    snapshot = map.snapshot();
    check(link(snapshot).associationSucceededAt &&
          *link(snapshot).associationSucceededAt == at(1), "data must preserve association evidence");
    check(device(snapshot).state == ConnectionState::Associated,
          "data after a successful response must preserve associated device state");
    map.observe(decode(disconnect(12)), at(3));
    snapshot = map.snapshot();
    check(link(snapshot).disconnectObservedAt &&
          *link(snapshot).disconnectObservedAt == at(3), "deauthentication evidence missing");
    check(link(snapshot).associationSucceededAt.has_value(), "disconnect must preserve earlier success");
    check(device(snapshot).state == ConnectionState::DisconnectObserved,
          "deauthentication must show an observed disconnect");
    map.observe(decode(associationRequest(true)), at(4));
    map.observe(decode(associationResponse(0, true)), at(5));
    snapshot = map.snapshot();
    check(link(snapshot).associationRequestedAt &&
          *link(snapshot).associationRequestedAt == at(4), "reassociation request evidence missing");
    check(link(snapshot).associationSucceededAt &&
          *link(snapshot).associationSucceededAt == at(5), "reassociation success evidence missing");
    check(device(snapshot).state == ConnectionState::Associated,
          "successful reassociation must restore associated device state");
    map.observe(decode(disconnect(10)), at(6));
    snapshot = map.snapshot();
    check(link(snapshot).disconnectObservedAt &&
          *link(snapshot).disconnectObservedAt == at(6), "disassociation evidence missing");
    map.observe(decode(data(1, ap, client, wired)), at(7));
    snapshot = map.snapshot();
    check(device(snapshot).state == ConnectionState::Inferred,
          "traffic after a disconnect must be inferred without claiming a new association");
    check(device(snapshot).associationSucceededAt == at(5) &&
          device(snapshot).disconnectObservedAt == at(6),
          "renewed traffic must retain association and disconnect history");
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
    check(snapshot.stations.size() == 2 && snapshot.stations.front().mac == ap &&
          snapshot.stations.back().mac == client,
          "PS-Poll must expose AP and client without making CF-End broadcast a device");
    check(snapshot.links.size() == 1 && network(snapshot).devices.size() == 1 &&
          !network(snapshot).lastDataSeen && !device(snapshot).lastDataSeen &&
          network(snapshot).activity.recentStations == 0,
          "PS-Poll must map a device without creating data evidence or recent data stations");
    check(device(snapshot).lastPowerSaveSeen == at(1) &&
          device(snapshot).totals.controlFrames == 1,
          "PS-Poll-only device must retain its control counter and observation timestamp");
    check(device(snapshot).state == ConnectionState::Inferred &&
          device(snapshot).evidence == LinkEvidence::PowerSaveObserved,
          "PS-Poll must infer a device relationship without asserting association success");
}

void testDevicesGroupedByBssid()
{
    NetworkMapModule map;
    map.observe(decode(advertisement(8, "shared name", 1)), at(0));
    map.observe(decode(advertisement(8, "shared name", 1, secondAp)), at(0));
    map.observe(decode(associationResponse(0)), at(1));
    const auto firstUp = decode(data(1, ap, client, wired));
    const auto firstDown = decode(data(2, client, ap, wired, 8));
    const auto secondUp = decode(data(1, secondAp, client, wired, 8));
    const auto secondDown = decode(data(2, client, secondAp, wired));
    const auto otherUp = decode(data(1, secondAp, secondClient, wired));
    map.observe(firstUp, at(2));
    map.observe(firstDown, at(3));
    map.observe(secondUp, at(4));
    map.observe(secondDown, at(5));
    map.observe(otherUp, at(6));
    const auto snapshot = map.snapshot();

    check(snapshot.networks.size() == 2 && snapshot.links.size() == 3 &&
          snapshot.stations.size() == 4,
          "BSSIDs sharing an SSID must retain separate network links and one identity per radio MAC");
    check(network(snapshot).ssid == network(snapshot, secondAp).ssid &&
          network(snapshot).devices.size() == 1 &&
          network(snapshot, secondAp).devices.size() == 2,
          "SSID equality must not merge per-network device lists");
    const auto &firstDevice = device(snapshot);
    const auto &secondDevice = device(snapshot, secondAp);
    check(firstDevice.totals.dataFrames == 2 && secondDevice.totals.dataFrames == 2 &&
          device(snapshot, secondAp, secondClient).totals.dataFrames == 1,
          "per-device frame counters leaked across stations or BSSIDs");
    check(firstDevice.totals.uplinkBytes == firstUp.capturedBytes &&
          firstDevice.totals.downlinkBytes == firstDown.capturedBytes &&
          secondDevice.totals.uplinkBytes == secondUp.capturedBytes &&
          secondDevice.totals.downlinkBytes == secondDown.capturedBytes,
          "per-device directional counters leaked between BSSIDs");
    check(firstDevice.state == ConnectionState::Associated &&
          !firstDevice.disconnectObservedAt && secondDevice.state == ConnectionState::Inferred,
          "observing another BSSID must not invent a disconnect or association success");
    check(firstDevice.lastDataSeen == link(snapshot).lastDataSeen &&
          secondDevice.totals.capturedBytes == link(snapshot, secondAp).totals.capturedBytes,
          "grouped devices and flat links must describe the same observations");
}

void testNullFramesDiscoverDevices()
{
    NetworkMapModule map;
    map.observe(decode(data(1, ap, client, wired, 4)), at(0));
    map.observe(decode(data(2, secondClient, ap, wired, 12)), at(1));
    const auto snapshot = map.snapshot();
    check(network(snapshot).devices.size() == 2 && snapshot.links.size() == 2,
          "Null and QoS Null frames must each discover their network's device");
    check(device(snapshot).state == ConnectionState::Inferred &&
          device(snapshot, ap, secondClient).state == ConnectionState::Inferred,
          "Null frames must infer membership without asserting association success");
    check(device(snapshot).lastDataSeen == at(0) &&
          device(snapshot, ap, secondClient).lastDataSeen == at(1),
          "Null observations must retain their device activity timestamps");
    check(device(snapshot).totals.dataFrames == 1 &&
          device(snapshot, ap, secondClient).totals.dataFrames == 1,
          "Null observations must remain separated in device counters");
}

void testDeviceMetadataOwnership()
{
    NetworkMapModule map;
    auto request = decode(associationRequest());
    request.frequencyMhz = 2412;
    request.signalDbm = -55;
    map.observe(request, at(0));
    auto response = decode(associationResponse(0));
    response.frequencyMhz = 2412;
    response.signalDbm = -25;
    map.observe(response, at(1));
    auto snapshot = map.snapshot();
    check(device(snapshot).signalDbm == -55 && network(snapshot).signalDbm == -25,
          "association response must not overwrite station signal with AP signal");

    auto downlink = decode(data(2, client, ap, wired));
    downlink.frequencyMhz = 2437;
    downlink.signalDbm = -30;
    map.observe(downlink, at(2));
    snapshot = map.snapshot();
    check(device(snapshot).frequencyMhz == 2437 && device(snapshot).signalDbm == -55 &&
          network(snapshot).signalDbm == -30,
          "downlink must update observed device frequency while keeping station signal");
    auto uplink = decode(data(1, ap, client, wired));
    uplink.frequencyMhz = 2437;
    uplink.signalDbm = -71;
    map.observe(uplink, at(3));
    snapshot = map.snapshot();
    check(device(snapshot).signalDbm == -71 && network(snapshot).signalDbm == -30,
          "uplink must update station signal without changing AP signal");

    auto poll = decode(control(10, ap, true));
    poll.frequencyMhz = 2437;
    poll.signalDbm = -65;
    map.observe(poll, at(4));
    snapshot = map.snapshot();
    check(device(snapshot).signalDbm == -65 && device(snapshot).lastPowerSaveSeen == at(4),
          "PS-Poll must update device signal and power-save observation");
    check(device(snapshot).state == ConnectionState::Associated &&
          device(snapshot).lastDataSeen == at(3),
          "PS-Poll must preserve association state and the last data timestamp");
    check(link(snapshot).signalDbm == device(snapshot).signalDbm,
          "grouped device metadata must agree with its flat link");
}

void testPendingDevicesAndUnassociatedProbes()
{
    NetworkMapModule map;
    auto probe = management(4, broadcast, client, broadcast);
    probe.insert(probe.end(), {0, 3, 'l', 'a', 'b'});
    map.observe(decode(probe), at(0));
    auto snapshot = map.snapshot();
    check(snapshot.networks.empty() && snapshot.links.empty() && snapshot.stations.empty() &&
          snapshot.communications.empty() && snapshot.unassignedGroupTraffic.broadcastFrames == 1,
          "broadcast probes must remain unassigned network statistics without a device row");
    auto directedProbe = management(4, ap, client, ap);
    directedProbe.insert(directedProbe.end(), {0, 3, 'l', 'a', 'b'});
    map.observe(decode(directedProbe), at(1));
    snapshot = map.snapshot();
    check(network(snapshot).devices.empty() && snapshot.links.empty() && snapshot.stations.size() == 2,
          "a directed probe must reveal both endpoints without establishing network membership");
    map.observe(decode(associationRequest()), at(2));
    snapshot = map.snapshot();
    check(network(snapshot).devices.size() == 1 &&
          device(snapshot).state == ConnectionState::AssociationRequested &&
          !device(snapshot).associationSucceededAt && !device(snapshot).lastDataSeen,
          "association request must show pending membership without success or data evidence");
}

void testGroupedDevicesRetainStaleHistory()
{
    NetworkMapModule map;
    map.observe(decode(associationRequest()), at(0));
    map.observe(decode(associationResponse(0)), at(1));
    map.observe(decode(data(1, ap, client, wired)), at(2));
    map.observe(decode(disconnect(12)), at(3));
    map.observe(decode(data(1, secondAp, secondClient, wired)), at(4));
    map.tick(at(34));
    auto snapshot = map.snapshot();
    const auto oldCounters = device(snapshot).totals;
    check(network(snapshot).stale && device(snapshot).stale &&
          device(snapshot).state == ConnectionState::DisconnectObserved &&
          device(snapshot).associationSucceededAt == at(1) &&
          device(snapshot).disconnectObservedAt == at(3),
          "stale grouped devices must retain their disconnect and association history");
    check(network(snapshot).activity.recentStations == 0 &&
          network(snapshot).devices.size() == 1,
          "expired recent activity must not remove a discovered network's device");

    map.observe(decode(data(1, secondAp, secondClient, wired)), at(35));
    map.tick(at(35));
    snapshot = map.snapshot();
    check(network(snapshot).stale && device(snapshot).stale &&
          !network(snapshot, secondAp).stale && !device(snapshot, secondAp, secondClient).stale,
          "returning to one channel must preserve stale devices observed on another");
    check(device(snapshot).totals.dataFrames == oldCounters.dataFrames &&
          device(snapshot).totals.managementFrames == oldCounters.managementFrames &&
          device(snapshot).totals.capturedBytes == oldCounters.capturedBytes,
          "observing another network must preserve a stale device's lifetime counters");
}

void testAssociationRequestsLearnHiddenSsid()
{
    auto namedRequest = associationRequest();
    const std::string name = "hidden lab";
    namedRequest.push_back(0);
    namedRequest.push_back(static_cast<uint8_t>(name.size()));
    namedRequest.insert(namedRequest.end(), name.begin(), name.end());

    NetworkMapModule hidden;
    hidden.observe(decode(advertisement(8, "", 1)), at(0));
    hidden.observe(decode(namedRequest), at(1));
    const auto hiddenSnapshot = hidden.snapshot();
    check(network(hiddenSnapshot).ssid && *network(hiddenSnapshot).ssid == name,
          "valid targeted association request must reveal an unknown hidden SSID");

    NetworkMapModule advertised;
    advertised.observe(decode(advertisement(8, "advertised name", 1)), at(0));
    advertised.observe(decode(namedRequest), at(1));
    const auto advertisedSnapshot = advertised.snapshot();
    check(network(advertisedSnapshot).ssid &&
          *network(advertisedSnapshot).ssid == "advertised name",
          "station request must not overwrite a known advertised SSID");

    NetworkMapModule invalidEndpoint;
    macAt(namedRequest, 4, wired);
    invalidEndpoint.observe(decode(namedRequest), at(0));
    const auto invalidSnapshot = invalidEndpoint.snapshot();
    check((!network(invalidSnapshot).ssid || network(invalidSnapshot).ssid->empty()) &&
          network(invalidSnapshot).devices.empty(),
          "request without an explicit BSSID endpoint must not reveal a network name or device");

    NetworkMapModule zeroName;
    auto zeros = associationRequest();
    zeros.insert(zeros.end(), {0, 3, 0, 0, 0});
    zeroName.observe(decode(zeros), at(0));
    const auto zeroSnapshot = zeroName.snapshot();
    check(!network(zeroSnapshot).ssid || network(zeroSnapshot).ssid->empty(),
          "zero-filled association SSID must remain unknown");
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
        {"unique IDs across devices and network-only APs", testUniqueIdentityIds},
        {"identity IDs survive role discovery and stale observations", testStableIdentityIds},
        {"identity IDs encode all 48 MAC bits in base64", testIdentityEncodingBoundaries},
        {"infrastructure address attribution", testInfrastructureAttribution},
        {"ambiguous data/control attribution", testUnassignedTraffic},
        {"00 DS peer traffic discovers both BSS devices", testNoDsPeerDeviceDiscovery},
        {"00 DS group traffic and AP endpoint filtering", testNoDsGroupTrafficAndEndpointFiltering},
        {"RTS and block acknowledgments discover control-only devices", testControlOnlyDeviceDiscovery},
        {"unknown control endpoints remain visible and unassigned", testUnknownControlEndpoints},
        {"control discovery rejects ambiguous peers and frequency conflicts", testControlDiscoveryRejectsAmbiguousPeers},
        {"control discovery preserves association history", testControlDiscoveryPreservesAssociationHistory},
        {"control before advertisement is attributed once", testControlBeforeAdvertisement},
        {"pending control evidence expires and remains bounded", testPendingControlExpiresAndStaysBounded},
        {"pending control respects frequency and newer data", testPendingControlFrequencyAndNewerData},
        {"association and disconnect evidence", testAssociationEvidence},
        {"malformed information elements", testMalformedInformationElements},
        {"activity windows and silence", testActivityAndSilence},
        {"control transmitter parsing", testControlParsing},
        {"explicit control BSSID attribution", testExplicitControlBssid},
        {"devices grouped by BSSID with separate traffic", testDevicesGroupedByBssid},
        {"Null and QoS Null device discovery", testNullFramesDiscoverDevices},
        {"device metadata belongs to station transmitter", testDeviceMetadataOwnership},
        {"pending devices and unassociated probes", testPendingDevicesAndUnassociatedProbes},
        {"grouped devices retain stale history", testGroupedDevicesRetainStaleHistory},
        {"association requests reveal hidden SSIDs", testAssociationRequestsLearnHiddenSsid},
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
