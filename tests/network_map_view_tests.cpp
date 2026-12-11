#include <FrameParser.hpp>
#include <NetworkMapModule.hpp>
#include <NetworkMapView.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<uint8_t>;
const MacAddress ap{0x02, 0, 0, 0, 0, 1};
const MacAddress otherAp{0x02, 0, 0, 0, 0, 2};
const MacAddress firstDevice{0x02, 0, 0, 0, 1, 1};
const MacAddress secondDevice{0x02, 0, 0, 0, 1, 2};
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
    std::copy(mac.begin(), mac.end(), bytes.begin() + offset);
}

Bytes beacon(const MacAddress& bssid, const std::string& ssid)
{
    Bytes result(36);
    result[0] = 0x80;
    address(result, 4, broadcast);
    address(result, 10, bssid);
    address(result, 16, bssid);
    result[34] = 1; // ESS capability.
    result.push_back(0);
    result.push_back(static_cast<uint8_t>(ssid.size()));
    result.insert(result.end(), ssid.begin(), ssid.end());
    return result;
}

Bytes data(uint8_t ds, const MacAddress& receiver, const MacAddress& transmitter,
           const MacAddress& thirdAddress)
{
    Bytes result((ds & 3) == 3 ? 38 : 32);
    result[0] = 0x08;
    result[1] = ds;
    address(result, 4, receiver);
    address(result, 10, transmitter);
    address(result, 16, thirdAddress);
    if ((ds & 3) == 3)
        address(result, 24, ap);
    return result;
}

void capture(NetworkMapModule& map, const Bytes& mac, int seconds)
{
    Bytes captureBytes{0, 0, 8, 0, 0, 0, 0, 0};
    captureBytes.insert(captureBytes.end(), mac.begin(), mac.end());
    Frame frame;
    check(parseFrame(captureBytes.data(), captureBytes.size(), frame),
          "synthetic radiotap capture failed to parse");
    map.observe(frame, at(seconds));
}

std::string view(NetworkMapModule& map, int seconds)
{
    map.tick(at(seconds));
    return renderNetworkMap(map.snapshot(), at(seconds), "mon0", "hopping", true);
}

std::vector<std::string> deviceRows(const std::string& text, const std::string& mac)
{
    const size_t table = text.find("Devices:");
    check(table != std::string::npos, "separate Devices table missing");
    const size_t end = text.find("Communications:", table);
    std::istringstream lines(text.substr(table, end == std::string::npos ? end : end - table));
    std::vector<std::string> matches;
    std::string line;
    while (std::getline(lines, line)) {
        std::istringstream fields(line);
        std::string first;
        fields >> first;
        if (first == mac)
            matches.push_back(line);
    }
    return matches;
}

std::string row(const std::string& text, const std::string& mac)
{
    const auto matches = deviceRows(text, mac);
    check(matches.size() == 1, "expected exactly one device row for " + mac +
          ", found " + std::to_string(matches.size()));
    return matches.front();
}

// Recognize only the trusted clearing commands at the start of a refresh. Any
// escape left in the body could move the cursor or erase a visible table.
std::string screenBody(const std::string& screen)
{
    size_t offset = 0;
    bool cleared = false;
    bool homed = false;
    while (offset < screen.size() && screen[offset] == '\033') {
        if (screen.compare(offset, 4, "\033[3J") == 0) {
            offset += 4;
        } else if (screen.compare(offset, 4, "\033[2J") == 0) {
            cleared = true;
            offset += 4;
        } else if (screen.compare(offset, 3, "\033[H") == 0) {
            homed = true;
            offset += 3;
        } else {
            throw std::runtime_error("unexpected terminal command in statistics prefix");
        }
    }
    check(cleared && homed, "every statistics refresh must clear the screen and home the cursor");
    const auto body = screen.substr(offset);
    check(body.find('\033') == std::string::npos,
          "untrusted statistics text emitted a raw terminal escape");
    return body;
}

std::vector<std::string> screenLines(const std::string& body)
{
    std::vector<std::string> lines;
    std::istringstream input(body);
    std::string line;
    while (std::getline(input, line))
        lines.push_back(line);
    return lines;
}

std::string boundedScreen(const NetworkSnapshot& snapshot,
                          const StatisticsScreenOptions& options)
{
    const auto body = screenBody(renderStatisticsScreen(snapshot, at(10), "mon0",
                                                        "hopping", true, options));
    const auto lines = screenLines(body);
    check(options.rows > 1 && lines.size() <= options.rows - 1,
          "statistics exceeds terminal height and scrolls earlier tables out of view");
    for (const auto& line : lines) {
        check(options.columns > 1 && line.size() <= options.columns - 1,
              "statistics line wraps beyond terminal width: " + line);
        for (const unsigned char byte : line)
            check(byte >= 0x20 && byte != 0x7f,
                  "statistics body contains a terminal control byte");
    }
    return body;
}

std::string section(const std::string& text, const std::string& heading,
                    const std::string& nextHeading)
{
    const auto begin = text.find(heading);
    check(begin != std::string::npos, "bounded screen omitted " + heading);
    const auto end = text.find(nextHeading, begin + heading.size());
    check(end != std::string::npos && end > begin,
          "bounded screen omitted or reordered " + nextHeading);
    return text.substr(begin, end - begin);
}

std::string pairRow(const std::string& table, const std::string& first,
                    const std::string& second)
{
    for (const auto& line : screenLines(table)) {
        if (line.find(first) != std::string::npos && line.find(second) != std::string::npos)
            return line;
    }
    throw std::runtime_error("communication endpoints were truncated, split, or hidden");
}

std::string macText(const MacAddress& mac)
{
    char text[18];
    std::snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return text;
}

std::string identityText(const MacAddress& mac, const std::string& id)
{
    return macText(mac) + " [" + id + "]";
}

void checkRenderedIds(const std::string& text, const NetworkSnapshot& snapshot)
{
    const auto checkIdentity = [&text](const MacAddress& mac, const std::string& id) {
        check(!id.empty(), "identified rendering fixture has a missing ID");
        const auto address = macText(mac);
        const auto identity = identityText(mac, id);
        for (size_t offset = 0; (offset = text.find(address, offset)) != std::string::npos;
             offset += identity.size()) {
            check(text.compare(offset, identity.size(), identity) == 0,
                  "MAC has a missing, truncated, or inconsistent ID: " + address);
        }
    };
    for (const auto& network : snapshot.networks)
        checkIdentity(network.bssid, network.id);
    for (const auto& device : snapshot.stations)
        checkIdentity(device.mac, device.id);
}

MacAddress numberedMac(uint8_t category, size_t index)
{
    return {0x02, 0, 0, category, static_cast<uint8_t>(index >> 8),
            static_cast<uint8_t>(index)};
}

void separateTablesFromCapture()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "lab"), 0);
    capture(map, data(0, firstDevice, secondDevice, ap), 1);
    const auto output = view(map, 2);
    const auto networks = output.find("Networks:");
    const auto devices = output.find("Devices:");
    check(networks != std::string::npos && devices > networks && devices != std::string::npos,
          "Networks and Devices must be separate ordered tables");
    check(output.find("Networks:", networks + 1) == std::string::npos &&
          output.find("Devices:", devices + 1) == std::string::npos,
          "each table needs one heading");
    const auto networkTable = output.substr(networks, devices - networks);
    check(networkTable.find("02:00:00:00:01:01") == std::string::npos &&
          networkTable.find("02:00:00:00:01:02") == std::string::npos,
          "device rows must not be nested in network rows");
    for (const auto& mac : {"02:00:00:00:01:01", "02:00:00:00:01:02"}) {
        const auto device = row(output, mac);
        check(device.find("02:00:00:00:00:01") != std::string::npos &&
              device.find("lab") != std::string::npos,
              "device row must identify its BSSID and SSID");
    }
    check(output.find('\033') == std::string::npos, "plain renderer emitted terminal escapes");
}

void sameSsidDifferentNetworks()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "shared"), 0);
    capture(map, beacon(otherAp, "shared"), 0);
    capture(map, data(1, ap, firstDevice, secondDevice), 1);
    capture(map, data(1, otherAp, secondDevice, firstDevice), 1);
    const auto output = view(map, 2);
    const auto first = row(output, "02:00:00:00:01:01");
    const auto second = row(output, "02:00:00:00:01:02");
    check(first.find("02:00:00:00:00:01") != std::string::npos &&
          first.find("02:00:00:00:00:02") == std::string::npos,
          "first device assigned to wrong same-SSID network");
    check(second.find("02:00:00:00:00:02") != std::string::npos &&
          second.find("02:00:00:00:00:01") == std::string::npos,
          "second device assigned to wrong same-SSID network");
}

void unassignedDevicesStayVisible()
{
    NetworkMapModule map;
    Bytes ack(10);
    ack[0] = 0xd4;
    address(ack, 4, firstDevice);
    capture(map, ack, 0);
    const auto output = view(map, 1);
    const auto device = row(output, "02:00:00:00:01:01");
    check(device.find("unassigned") != std::string::npos,
          "unassigned station must remain visible without inventing a BSSID");
    check(map.snapshot().links.empty(), "receiver-only ACK invented a network link");
}

void controlOnlyDeviceAppears()
{
    NetworkMapModule map;
    Bytes rts(16);
    rts[0] = 0xb4;
    address(rts, 4, ap);
    address(rts, 10, firstDevice);
    capture(map, rts, 0);
    capture(map, beacon(ap, "control"), 1);
    const auto output = view(map, 2);
    const auto device = row(output, "02:00:00:00:01:01");
    check(device.find("02:00:00:00:00:01") != std::string::npos &&
          device.find("control") != std::string::npos &&
          device.find("inferred") != std::string::npos,
          "late AP discovery did not display control-only inferred device");
}

void escapeNamesAndKeepHistory()
{
    NetworkMapModule map;
    capture(map, beacon(ap, std::string("lab\033[2J")), 0);
    capture(map, data(1, ap, firstDevice, secondDevice), 1);
    const auto output = view(map, 40);
    const auto device = row(output, "02:00:00:00:01:01");
    check(output.find('\033') == std::string::npos && output.find("\\x1b") != std::string::npos,
          "SSID terminal controls must be escaped in both tables");
    check(device.find("stale") != std::string::npos,
          "device history must remain visible when hopping ages an observation");
}

void groupTrafficAppearsOnlyInNetworkStatistics()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "group"), 0);
    capture(map, data(2, broadcast, ap, secondDevice), 1);
    capture(map, data(2, multicast, ap, secondDevice), 2);
    const auto output = view(map, 3);
    const auto networks = output.find("Networks:");
    const auto devices = output.find("Devices:");
    const auto communications = output.find("Communications:");
    check(networks != std::string::npos && devices != std::string::npos &&
          communications != std::string::npos, "group capture lost a table heading");
    const auto networkTable = output.substr(networks, devices - networks);
    const auto otherTables = output.substr(devices);
    check(networkTable.find("Bcast frames") != std::string::npos &&
          networkTable.find("Bcast KiB") != std::string::npos &&
          networkTable.find("Mcast frames") != std::string::npos &&
          networkTable.find("Mcast KiB") != std::string::npos &&
          networkTable.find("group") != std::string::npos,
          "network table must display broadcast and multicast frame and byte statistics");
    for (const auto& mac : {"ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01",
                            "02:00:00:00:01:02"})
        check(otherTables.find(mac) == std::string::npos,
              "group-only capture generated a device or communication identity");
    check(map.snapshot().communications.empty(), "group frames created communication rows");
}

void unknownGroupTrafficHasNetworkSummary()
{
    NetworkMapModule map;
    Bytes ack(10);
    ack[0] = 0xd4;
    address(ack, 4, broadcast);
    capture(map, ack, 0);
    const auto output = view(map, 1);
    const auto networks = output.find("Networks:");
    const auto devices = output.find("Devices:");
    check(networks != std::string::npos && devices > networks,
          "unassigned group capture lost Networks or Devices table");
    const auto networkTable = output.substr(networks, devices - networks);
    check(networkTable.find("<unassigned>") != std::string::npos,
          "group captures without a BSSID need an unassigned row in Networks");
    check(output.substr(devices).find("ff:ff:ff:ff:ff:ff") == std::string::npos &&
          map.snapshot().stations.empty() && map.snapshot().communications.empty(),
          "unassigned group capture must not create a device or communication row");
}

void duplexExchangeHasOneRenderedRow()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "duplex"), 0);
    capture(map, data(2, firstDevice, ap, secondDevice), 1);
    capture(map, data(1, ap, firstDevice, secondDevice), 2);
    capture(map, data(1, ap, firstDevice, secondDevice), 3);
    const auto output = view(map, 4);
    const auto communications = output.find("Communications:");
    const auto unparsed = output.find("Unparsed captures:");
    check(communications != std::string::npos && unparsed > communications,
          "duplex capture lost Communications or Unparsed table");
    const auto table = output.substr(communications, unparsed - communications);
    check(table.find("Endpoint A") != std::string::npos &&
          table.find("Endpoint B") != std::string::npos &&
          table.find("Up frames") != std::string::npos &&
          table.find("Down frames") != std::string::npos &&
          table.find("Up KiB") != std::string::npos &&
          table.find("Down KiB") != std::string::npos,
          "communication table needs bidirectional endpoint and counter columns");
    const auto client = table.find("02:00:00:00:01:01");
    check(client != std::string::npos &&
          table.find("02:00:00:00:01:01", client + 1) == std::string::npos &&
          map.snapshot().communications.size() == 1,
          "opposite directions must render exactly one row for the peer pair");
    check(table.find("Type/Sub") == std::string::npos,
          "per-subtype rows must not split a duplex exchange");
    row(output, "02:00:00:00:01:01");
    row(output, "02:00:00:00:00:01");
}

void unknownWdsPeersAndApEndpointsStayVisible()
{
    NetworkMapModule map;
    capture(map, data(3, firstDevice, secondDevice, ap), 0);
    auto output = view(map, 1);
    for (const auto& mac : {"02:00:00:00:01:01", "02:00:00:00:01:02"})
        check(row(output, mac).find("unassigned") != std::string::npos,
              "unknown-network WDS radio endpoints must remain visible as unassigned devices");
    check(map.snapshot().links.empty() && map.snapshot().stations.size() == 2,
          "WDS endpoints must be devices without an invented network link");

    capture(map, beacon(firstDevice, "bridge"), 2);
    output = view(map, 3);
    row(output, "02:00:00:00:01:01");
    row(output, "02:00:00:00:01:02");
    check(deviceRows(output, "02:00:00:00:00:01").empty(),
          "non-radio WDS address must not become an observed radio device");
}

void deviceHasOneRowAcrossNetworkLinks()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "first-network"), 0);
    capture(map, beacon(otherAp, "second-network"), 0);
    capture(map, data(1, ap, firstDevice, secondDevice), 1);
    capture(map, data(1, otherAp, firstDevice, secondDevice), 2);
    capture(map, data(2, firstDevice, ap, secondDevice), 3);
    const auto output = view(map, 4);
    const auto device = row(output, "02:00:00:00:01:01");
    check(device.find("02:00:00:00:00:01") != std::string::npos &&
          device.find("02:00:00:00:00:02") != std::string::npos &&
          device.find("first-network") != std::string::npos &&
          device.find("second-network") != std::string::npos,
          "one device row must retain every observed network context");
    row(output, "02:00:00:00:00:01");
    row(output, "02:00:00:00:00:02");
    check(deviceRows(output, "02:00:00:00:01:02").empty(),
          "payload-side addresses must not become captured radio devices");
}

void receiverOnlyApAndOtherUnicastFramesShowDevices()
{
    NetworkMapModule receiverOnly;
    capture(receiverOnly, beacon(ap, "ack"), 0);
    Bytes ack(10);
    ack[0] = 0xd4;
    address(ack, 4, ap);
    capture(receiverOnly, ack, 1);
    row(view(receiverOnly, 2), "02:00:00:00:00:01");
    check(receiverOnly.snapshot().stations.size() == 1,
          "a receiver-only ACK addressed to an AP must keep the observed AP device");

    NetworkMapModule controlOnly;
    Bytes cfEnd(16);
    cfEnd[0] = 0xe4;
    address(cfEnd, 4, firstDevice);
    address(cfEnd, 10, ap);
    capture(controlOnly, cfEnd, 0);
    const auto controlOutput = view(controlOnly, 1);
    row(controlOutput, "02:00:00:00:01:01");
    check(controlOnly.snapshot().stations.size() == 1 &&
          controlOnly.snapshot().networks.size() == 1 &&
          controlOnly.snapshot().communications.front().bssid == ap,
          "CF-End must display its receiver and network without inventing a transmitter");

    NetworkMapModule directedProbe;
    Bytes request(24);
    request[0] = 0x40;
    address(request, 4, ap);
    address(request, 10, firstDevice);
    address(request, 16, broadcast);
    capture(directedProbe, request, 0);
    const auto probeOutput = view(directedProbe, 1);
    row(probeOutput, "02:00:00:00:01:01");
    row(probeOutput, "02:00:00:00:00:01");
    check(directedProbe.snapshot().stations.size() == 2 &&
          directedProbe.snapshot().communications.size() == 1,
          "directed probe endpoints must be visible even without BSSID membership");
}

void metadataChangesKeepOneCommunicationRow()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "first-network"), 0);
    capture(map, beacon(otherAp, "second-network"), 0);
    capture(map, data(0, firstDevice, secondDevice, ap), 1);
    capture(map, data(0, secondDevice, firstDevice, otherAp), 2);
    const auto output = view(map, 3);
    const auto begin = output.find("Communications:");
    const auto end = output.find("Unparsed captures:", begin);
    check(begin != std::string::npos && end != std::string::npos && end > begin,
          "multi-context capture lost its communications table");
    const auto table = output.substr(begin, end - begin);
    const auto first = table.find("02:00:00:00:01:01");
    check(first != std::string::npos &&
          table.find("02:00:00:00:01:01", first + 1) == std::string::npos &&
          table.find("<multiple>") != std::string::npos &&
          map.snapshot().communications.size() == 1,
          "network metadata changes must render one pair row with an ambiguous network label");
    row(output, "02:00:00:00:01:01");
    row(output, "02:00:00:00:01:02");
}

void everyStatisticsScreenClearsTerminal()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "screen"), 0);
    capture(map, data(1, ap, firstDevice, secondDevice), 1);
    const auto snapshot = map.snapshot();
    const std::string clear = "\033[2J";
    std::ostringstream redirected;
    for (int refresh = 0; refresh < 3; ++refresh) {
        const auto screen = renderStatisticsScreen(snapshot, at(2 + refresh),
                                                   "mon0", "hopping", true);
        check(screenBody(screen) ==
              renderNetworkMap(snapshot, at(2 + refresh), "mon0", "hopping", true),
              "screen refresh must preserve the full statistics after clearing");
        redirected << screen;
    }
    const auto text = redirected.str();
    size_t resets = 0;
    for (size_t offset = 0; (offset = text.find(clear, offset)) != std::string::npos;
         offset += clear.size())
        ++resets;
    check(resets == 3, "redirected statistics must also clear on every refresh");
    const auto fixed = renderStatisticsScreen(snapshot, at(5), "mon0", "channel 6", false);
    screenBody(fixed);
}

void idsFollowMacAcrossRolesAndViews()
{
    NetworkMapModule map;
    Bytes rts(16);
    rts[0] = 0xb4;
    address(rts, 4, ap);
    address(rts, 10, firstDevice);
    capture(map, rts, 0);
    const auto initial = map.snapshot();
    check(initial.networks.empty() && initial.stations.size() == 2,
          "ID promotion fixture must start with two devices and no known AP");
    const auto apDevice = std::find_if(initial.stations.begin(), initial.stations.end(),
                                     [](const StationInfo& device) { return device.mac == ap; });
    check(apDevice != initial.stations.end() && !apDevice->id.empty(),
          "unclassified AP device needs an ID before network discovery");
    const auto apId = apDevice->id;
    const auto initialOutput = renderNetworkMap(initial, at(1), "mon0", "hopping", true);
    checkRenderedIds(initialOutput, initial);
    check(row(initialOutput, macText(ap)).find(identityText(ap, apId)) != std::string::npos,
          "unclassified device row omitted its ID");

    capture(map, beacon(ap, "first"), 1);
    capture(map, beacon(otherAp, "second"), 2);
    capture(map, data(1, ap, firstDevice, secondDevice), 3);
    capture(map, data(1, otherAp, firstDevice, secondDevice), 4);
    const auto snapshot = map.snapshot();
    const auto network = std::find_if(snapshot.networks.begin(), snapshot.networks.end(),
                                     [](const NetworkInfo& value) { return value.bssid == ap; });
    check(network != snapshot.networks.end() && network->id == apId,
          "AP discovery changed the ID for its existing device MAC");
    for (const auto& previous : initial.stations) {
        const auto current = std::find_if(snapshot.stations.begin(), snapshot.stations.end(),
            [&previous](const StationInfo& device) { return device.mac == previous.mac; });
        check(current != snapshot.stations.end() && current->id == previous.id,
              "later observations changed an existing device ID");
    }

    const auto full = renderNetworkMap(snapshot, at(5), "mon0", "hopping", true);
    checkRenderedIds(full, snapshot);
    const auto apRow = row(full, macText(ap));
    check(apRow.find(identityText(ap, apId)) != std::string::npos &&
          apRow.find("AP") != std::string::npos,
          "AP role must keep the same bracketed ID in the device table");
    const auto clientRow = row(full, macText(firstDevice));
    for (const auto& observedNetwork : snapshot.networks)
        check(clientRow.find(identityText(observedNetwork.bssid, observedNetwork.id)) !=
                  std::string::npos,
              "device network history omitted the observed BSSID ID");

    StatisticsScreenOptions options;
    options.columns = 80;
    options.rows = 24;
    const auto compact = boundedScreen(snapshot, options);
    checkRenderedIds(compact, snapshot);
    const auto compactDevices = section(compact, "Devices:", "Communications:");
    const auto compactAp = pairRow(compactDevices, identityText(ap, apId), "AP");
    check(!compactAp.empty(), "compact AP device row omitted its stable ID or role");
    const auto latestNetwork = std::find_if(snapshot.networks.begin(), snapshot.networks.end(),
        [](const NetworkInfo& value) { return value.bssid == otherAp; });
    check(latestNetwork != snapshot.networks.end(), "latest network fixture missing");
    options.columns = 120;
    const auto wide = boundedScreen(snapshot, options);
    checkRenderedIds(wide, snapshot);
    pairRow(section(wide, "Devices:", "Communications:"), macText(firstDevice),
            identityText(otherAp, latestNetwork->id));
}

std::vector<std::string> filteredViews(const NetworkSnapshot& snapshot,
                                     const std::string& query)
{
    std::vector<std::string> outputs{
        renderNetworkMap(snapshot, at(10), "mon0", "hopping", true, query)};
    for (const size_t columns : {80, 120}) {
        StatisticsScreenOptions options;
        options.columns = columns;
        options.rows = 24;
        options.idFilter = query;
        outputs.push_back(boundedScreen(snapshot, options));
    }
    return outputs;
}

void idFilterMatchesOwnIdentityAndRetainsCommunicationContext()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "lab"), 0);
    capture(map, beacon(otherAp, "guest"), 0);
    capture(map, data(1, ap, firstDevice, secondDevice), 1);
    capture(map, data(1, otherAp, secondDevice, firstDevice), 2);
    capture(map, data(0, firstDevice, secondDevice, ap), 3);
    capture(map, data(0, secondDevice, firstDevice, otherAp), 4);
    Bytes groupAck(10);
    groupAck[0] = 0xd4;
    address(groupAck, 4, broadcast);
    capture(map, groupAck, 5);
    const auto snapshot = map.snapshot();
    const auto apId = *map.findIdentityId(ap);
    const auto clientId = *map.findIdentityId(firstDevice);
    check(renderNetworkMap(snapshot, at(10), "mon0", "hopping", true)
              .find("<unassigned>") != std::string::npos,
          "filter fixture must include an unassigned group summary");

    for (const auto& query : {clientId, clientId.substr(clientId.size() - 2)}) {
        for (const auto& output : filteredViews(snapshot, query)) {
            const auto networks = section(output, "Networks:", "Devices:");
            const auto devices = section(output, "Devices:", "Communications:");
            const auto communications = section(output, "Communications:", "Unparsed captures:");
            check(networks.find(macText(ap)) == std::string::npos &&
                  networks.find(macText(otherAp)) == std::string::npos &&
                  networks.find("<unassigned>") == std::string::npos,
                  "client filtering must exclude AP and unassigned network rows");
            row(output, macText(firstDevice));
            for (const auto& hidden : {ap, otherAp, secondDevice})
                check(deviceRows(output, macText(hidden)).empty(),
                      "device filtering must match its own ID rather than BSSID context");
            pairRow(communications, macText(firstDevice), macText(ap));
            pairRow(communications, macText(firstDevice), macText(secondDevice));
            check(communications.find(macText(otherAp)) == std::string::npos,
                  "client filtering retained an unrelated communication");
            checkRenderedIds(output, snapshot);
        }
    }

    for (const auto& output : filteredViews(snapshot, apId)) {
        const auto networks = section(output, "Networks:", "Devices:");
        const auto communications = section(output, "Communications:", "Unparsed captures:");
        check(networks.find(identityText(ap, apId)) != std::string::npos &&
              networks.find(macText(otherAp)) == std::string::npos &&
              networks.find("<unassigned>") == std::string::npos,
              "AP filtering must keep only its network row");
        const auto apRow = row(output, macText(ap));
        check(apRow.find("AP") != std::string::npos,
              "filtering metadata must preserve the observed AP role");
        check(deviceRows(output, macText(firstDevice)).empty() &&
              deviceRows(output, macText(secondDevice)).empty(),
              "AP ID filter must not include every linked client device");
        pairRow(communications, macText(firstDevice), macText(ap));
        pairRow(communications, macText(firstDevice), macText(secondDevice));
        check(communications.find(macText(otherAp)) == std::string::npos,
              "BSSID context filtering retained an unrelated AP exchange");
    }

    const auto full = renderNetworkMap(snapshot, at(10), "mon0", "hopping", true, clientId);
    check(row(full, macText(firstDevice)).find("lab") != std::string::npos &&
          pairRow(section(full, "Communications:", "Unparsed captures:"),
                  macText(firstDevice), macText(ap)).find("lab") != std::string::npos,
          "hidden network rows must still supply SSID metadata to matching rows");
    for (const auto& output : filteredViews(snapshot, "ag")) {
        check(output.find("No networks match ID filter.") != std::string::npos &&
              output.find("No devices match ID filter.") != std::string::npos &&
              output.find("No communications match ID filter.") != std::string::npos,
              "ID filtering must be case-sensitive and explain empty tables");
        check(section(output, "Networks:", "Devices:").find("<unassigned>") ==
                  std::string::npos,
              "unassigned group traffic must not bypass an unmatched filter");
    }
}

void base64FilterAcceptsPlusSlashAndFiltersBracketedDiagnostics()
{
    const MacAddress specialAp{0x02, 0x0f, 0xbe, 0xfb, 0xff, 0xff};
    NetworkMapModule map;
    capture(map, beacon(specialAp, "special"), 0);
    capture(map, beacon(otherAp, "other"), 0);
    capture(map, data(1, specialAp, firstDevice, secondDevice), 1);
    capture(map, data(1, otherAp, secondDevice, firstDevice), 2);
    const auto snapshot = map.snapshot();
    const auto specialId = *map.findIdentityId(specialAp);
    const auto clientId = *map.findIdentityId(firstDevice);
    check(specialId == "Ag+++///", "special-character fixture must use canonical base64");
    for (const auto& query : {"+", "/", "+/"}) {
        for (const auto& output : filteredViews(snapshot, query)) {
            const auto networks = section(output, "Networks:", "Devices:");
            const auto communications = section(output, "Communications:", "Unparsed captures:");
            check(networks.find(identityText(specialAp, specialId)) != std::string::npos &&
                  networks.find(macText(otherAp)) == std::string::npos,
                  "standard base64 + and / must be literal ID substring filters");
            row(output, macText(specialAp));
            pairRow(communications, macText(firstDevice), macText(specialAp));
            check(communications.find(macText(secondDevice)) == std::string::npos,
                  "special-character filter retained an unrelated communication");
        }
    }

    for (const size_t columns : {0, 80, 120}) {
        StatisticsScreenOptions options;
        options.columns = columns;
        options.rows = columns ? 24 : 0;
        options.idFilter = clientId.substr(clientId.size() - 2);
        options.editingIdFilter = true;
        options.recentFrames = {
            "keep-client ra=" + identityText(firstDevice, clientId),
            "drop-ap ra=" + identityText(specialAp, specialId),
            "drop-unbracketed " + clientId,
        };
        const auto output = columns ? boundedScreen(snapshot, options) :
            screenBody(renderStatisticsScreen(snapshot, at(10), "mon0", "hopping", true, options));
        check(output.find("ID filter: " + options.idFilter + " (editing)") != std::string::npos &&
              output.find("keep-client") != std::string::npos &&
              output.find("drop-ap") == std::string::npos &&
              output.find("drop-unbracketed") == std::string::npos,
              "live filter must show its query and retain only matching bracketed diagnostics");
        options.idFilter.clear();
        const auto cleared = columns ? boundedScreen(snapshot, options) :
            screenBody(renderStatisticsScreen(snapshot, at(10), "mon0", "hopping", true, options));
        check(cleared.find("ID filter: <all> (editing)") != std::string::npos,
              "empty live filter must expose its editing state");
        options.editingIdFilter = false;
        options.recentFrames.clear();
        const auto idle = columns ? boundedScreen(snapshot, options) :
            screenBody(renderStatisticsScreen(snapshot, at(10), "mon0", "hopping", true, options));
        check(idle.find("ID filter:") == std::string::npos,
              "clearing the filter must restore the idle display");
    }
}

void terminalSizedScreenKeepsEveryTableVisible()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "terminal"), 0);
    for (int i = 0; i < 3; ++i)
        capture(map, data(1, ap, firstDevice, secondDevice), 1 + i);
    for (int i = 0; i < 2; ++i)
        capture(map, data(2, firstDevice, ap, secondDevice), 4 + i);
    capture(map, data(2, broadcast, ap, secondDevice), 6);
    capture(map, data(2, multicast, ap, secondDevice), 7);
    const auto snapshot = map.snapshot();
    check(snapshot.communications.size() == 1 && snapshot.stations.size() == 2 &&
          snapshot.networks.front().groupTraffic.broadcastFrames == 2 &&
          snapshot.networks.front().groupTraffic.multicastFrames == 1,
          "terminal fixture must contain one bidirectional unicast pair and group statistics");

    for (const auto& dimensions : {std::pair<size_t, size_t>{80, 24}, {120, 30}}) {
        StatisticsScreenOptions options;
        options.columns = dimensions.first;
        options.rows = dimensions.second;
        const auto output = boundedScreen(snapshot, options);
        const auto networks = section(output, "Networks:", "Devices:");
        const auto devices = section(output, "Devices:", "Communications:");
        const auto communications = output.substr(output.find("Communications:"));
        check(networks.find("02:00:00:00:00:01") != std::string::npos &&
              networks.find("terminal") != std::string::npos &&
              networks.find("Bcast") != std::string::npos &&
              networks.find("Mcast") != std::string::npos,
              "bounded screen hid network identity or broadcast/multicast statistics");
        const auto network = pairRow(networks, "02:00:00:00:00:01", "terminal");
        std::istringstream networkFields(network);
        std::string bssid, bssidId, ssid;
        double dataRate = 0, upRate = 0, downRate = 0;
        uint64_t broadcasts = 0, multicasts = 0;
        check(static_cast<bool>(networkFields >> bssid >> bssidId >> ssid >> dataRate >> upRate >>
                                downRate >> broadcasts >> multicasts) &&
              broadcasts == 2 && multicasts == 1,
              "bounded network statistics lost broadcast or multicast frame counts");
        check(devices.find("02:00:00:00:01:01") != std::string::npos &&
              devices.find("02:00:00:00:00:01") != std::string::npos,
              "bounded screen hid observed client or AP device");
        check(communications.find("Up") != std::string::npos &&
              communications.find("Down") != std::string::npos,
              "bounded communication table omitted directional counter headings");
        const auto communication = pairRow(communications, "02:00:00:00:01:01",
                                            "02:00:00:00:00:01");
        std::istringstream fields(communication);
        std::string endpointA, endpointAId, endpointB, endpointBId;
        uint64_t up = 0, down = 0;
        check(static_cast<bool>(fields >> endpointA >> endpointAId >> endpointB >> endpointBId >>
                                up >> down) &&
              endpointA == "02:00:00:00:01:01" &&
              endpointB == "02:00:00:00:00:01" && up == 3 && down == 2,
              "visible communication row lost its full MACs or bidirectional counts");
        checkRenderedIds(output, snapshot);
        for (const auto& group : {"ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"})
            check(devices.find(group) == std::string::npos &&
                  communications.find(group) == std::string::npos,
                  "bounded screen displayed group traffic as a device or communication");
    }
}

NetworkSnapshot crowdedSnapshot()
{
    NetworkSnapshot snapshot;
    for (size_t i = 0; i < 30; ++i) {
        NetworkInfo network;
        network.bssid = numberedMac(1, i);
        network.id = "AP000000" + std::to_string(i + 10);
        network.ssid = "network-" + std::to_string(i);
        network.role = NetworkRole::AccessPoint;
        network.frequencyMhz = 2412;
        network.firstSeen = network.lastSeen = at(1);
        network.groupTraffic.broadcastFrames = i + 1;
        snapshot.networks.push_back(network);
    }
    for (size_t i = 0; i < 60; ++i) {
        StationInfo station;
        station.mac = numberedMac(2, i);
        station.id = "DV000000" + std::to_string(i + 10);
        station.firstSeen = station.lastSeen = at(1);
        station.totals.dataFrames = i + 1;
        snapshot.stations.push_back(station);
        LinkInfo link;
        link.bssid = snapshot.networks[i % snapshot.networks.size()].bssid;
        link.station = station.mac;
        link.firstSeen = link.lastSeen = at(1);
        snapshot.links.push_back(link);
    }
    for (size_t i = 0; i < 50; ++i) {
        CommunicationInfo communication;
        communication.endpointA = snapshot.stations[i].mac;
        communication.endpointB = snapshot.networks[i % snapshot.networks.size()].bssid;
        communication.bssid = communication.endpointB;
        communication.frames = i + 5;
        communication.uplinkFrames = i + 3;
        communication.downlinkFrames = 2;
        communication.uplinkBytes = 32 * communication.uplinkFrames;
        communication.downlinkBytes = 64;
        communication.capturedBytes = communication.uplinkBytes + communication.downlinkBytes;
        communication.firstSeen = communication.lastSeen = at(1);
        snapshot.observedFrames += communication.frames;
        snapshot.communications.push_back(communication);
    }
    snapshot.receivedCaptures = snapshot.observedFrames;
    return snapshot;
}

void paginationExposesAllRowsWithoutLosingOtherTables()
{
    const auto snapshot = crowdedSnapshot();
    StatisticsScreenOptions options;
    options.columns = 80;
    options.rows = 24;
    std::vector<bool> seenNetworks(snapshot.networks.size());
    std::vector<bool> seenDevices(snapshot.stations.size());
    std::vector<bool> seenCommunications(snapshot.communications.size());
    std::vector<size_t> firstNetworkRows, secondNetworkRows;
    std::vector<size_t> firstDeviceRows, secondDeviceRows;
    std::vector<size_t> firstCommunicationRows, secondCommunicationRows;

    for (size_t page = 0; page < 60; ++page) {
        options.page = page;
        const auto output = boundedScreen(snapshot, options);
        checkRenderedIds(output, snapshot);
        const auto networks = section(output, "Networks:", "Devices:");
        const auto devices = section(output, "Devices:", "Communications:");
        const auto communications = output.substr(output.find("Communications:"));
        check(networks.find("/30") != std::string::npos &&
              devices.find("/60") != std::string::npos &&
              communications.find("/50") != std::string::npos,
              "pagination omitted full table totals");
        std::vector<size_t> visibleNetworks, visibleDevices, visibleCommunications;
        for (size_t i = 0; i < snapshot.networks.size(); ++i) {
            if (networks.find(macText(snapshot.networks[i].bssid)) != std::string::npos) {
                seenNetworks[i] = true;
                visibleNetworks.push_back(i);
            }
        }
        for (size_t i = 0; i < snapshot.stations.size(); ++i) {
            if (devices.find(macText(snapshot.stations[i].mac)) != std::string::npos) {
                seenDevices[i] = true;
                visibleDevices.push_back(i);
            }
        }
        for (size_t i = 0; i < snapshot.communications.size(); ++i) {
            for (const auto& line : screenLines(communications)) {
                if (line.find(macText(*snapshot.communications[i].endpointA)) != std::string::npos &&
                    line.find(macText(*snapshot.communications[i].endpointB)) != std::string::npos) {
                    std::istringstream fields(line);
                    std::string first, firstId, second, secondId;
                    uint64_t up = 0, down = 0;
                    check(static_cast<bool>(fields >> first >> firstId >> second >> secondId >>
                                            up >> down) &&
                          up == snapshot.communications[i].uplinkFrames &&
                          down == snapshot.communications[i].downlinkFrames,
                          "ten-character IDs displaced compact communication frame counters");
                    seenCommunications[i] = true;
                    visibleCommunications.push_back(i);
                    break;
                }
            }
        }
        check(!visibleNetworks.empty() && !visibleDevices.empty() &&
              !visibleCommunications.empty(),
              "crowded statistics screen hid all data from one table");
        if (page == 0) {
            firstNetworkRows = visibleNetworks;
            firstDeviceRows = visibleDevices;
            firstCommunicationRows = visibleCommunications;
        } else if (page == 1) {
            secondNetworkRows = visibleNetworks;
            secondDeviceRows = visibleDevices;
            secondCommunicationRows = visibleCommunications;
        }
    }
    check(firstNetworkRows != secondNetworkRows && firstDeviceRows != secondDeviceRows &&
          firstCommunicationRows != secondCommunicationRows,
          "changing page did not expose other rows in every table");
    check(std::all_of(seenNetworks.begin(), seenNetworks.end(), [](bool seen) { return seen; }) &&
          std::all_of(seenDevices.begin(), seenDevices.end(), [](bool seen) { return seen; }) &&
          std::all_of(seenCommunications.begin(), seenCommunications.end(), [](bool seen) { return seen; }),
          "some captured identities became inaccessible after terminal pagination");
    check(snapshot.networks.size() == 30 && snapshot.stations.size() == 60 &&
          snapshot.communications.size() == 50 && snapshot.links.size() == 60,
          "screen pagination changed the retained network snapshot");

    checkRenderedIds(renderNetworkMap(snapshot, at(10), "mon0", "hopping", true), snapshot);
    auto resorted = snapshot;
    std::reverse(resorted.networks.begin(), resorted.networks.end());
    std::reverse(resorted.stations.begin(), resorted.stations.end());
    std::reverse(resorted.communications.begin(), resorted.communications.end());
    for (size_t i = 0; i < resorted.networks.size(); ++i)
        resorted.networks[i].lastSeen = at(2 + static_cast<int>((i * 7) % 30));
    for (size_t i = 0; i < resorted.stations.size(); ++i)
        resorted.stations[i].lastSeen = at(2 + static_cast<int>((i * 7) % 60));
    for (size_t i = 0; i < resorted.communications.size(); ++i)
        resorted.communications[i].lastSeen = at(2 + static_cast<int>((i * 7) % 50));
    options.page = 0;
    check(boundedScreen(snapshot, options) != boundedScreen(resorted, options),
          "ID sorting fixture did not change the first page");
    for (size_t page = 0; page < 60; ++page) {
        options.page = page;
        checkRenderedIds(boundedScreen(resorted, options), snapshot);
    }

    options.columns = 120;
    std::vector<bool> verifiedCommunicationBytes(snapshot.communications.size());
    for (size_t page = 0; page < 60; ++page) {
        options.page = page;
        const auto output = boundedScreen(snapshot, options);
        checkRenderedIds(output, snapshot);
        const auto communications = section(output, "Communications:", "Unparsed captures:");
        for (size_t i = 0; i < snapshot.communications.size(); ++i) {
            const auto& communication = snapshot.communications[i];
            for (const auto& line : screenLines(communications)) {
                if (line.find(macText(*communication.endpointA)) == std::string::npos ||
                    line.find(macText(*communication.endpointB)) == std::string::npos)
                    continue;
                std::istringstream fields(line);
                std::string first, firstId, second, secondId;
                uint64_t up = 0, down = 0;
                double upKiB = 0, downKiB = 0;
                check(static_cast<bool>(fields >> first >> firstId >> second >> secondId >>
                                        up >> down >> upKiB >> downKiB) &&
                      up == communication.uplinkFrames && down == communication.downlinkFrames &&
                      std::abs(upKiB - communication.uplinkBytes / 1024.0) < 0.01 &&
                      std::abs(downKiB - communication.downlinkBytes / 1024.0) < 0.01,
                      "wide compact screen lost frame or byte counters beside full IDs");
                verifiedCommunicationBytes[i] = true;
                break;
            }
        }
    }
    check(std::all_of(verifiedCommunicationBytes.begin(), verifiedCommunicationBytes.end(),
                      [](bool verified) { return verified; }),
          "wide compact pagination omitted communication counters");
}

void diagnosticFramesCannotScrollOrControlStatistics()
{
    const auto snapshot = crowdedSnapshot();
    StatisticsScreenOptions options;
    options.columns = 80;
    options.rows = 24;
    options.recentFrames = {
        "diag first\033[2J\nforged heading\r\t\x7f" + std::string(500, 'x'),
        "diag second\033[H\033[3J\n" + std::string(500, 'y'),
        "diag third\033[2J\n" + std::string(500, 'z'),
    };
    for (size_t refresh = 0; refresh < 3; ++refresh) {
        options.page = refresh;
        const auto output = boundedScreen(snapshot, options);
        const auto networks = section(output, "Networks:", "Devices:");
        const auto devices = section(output, "Devices:", "Communications:");
        const auto communications = output.substr(output.find("Communications:"));
        check(networks.find("02:00:00:01:") != std::string::npos &&
              devices.find("02:00:00:02:") != std::string::npos &&
              communications.find("02:00:00:02:") != std::string::npos &&
              communications.find("02:00:00:01:") != std::string::npos,
              "frame diagnostics displaced a statistics table");
        check(output.find("diag ") != std::string::npos,
              "bounded frame diagnostics disappeared entirely");
    }
}

void groupOnlyCapturesExplainEmptyDeviceAndCommunicationTables()
{
    NetworkMapModule map;
    const std::array<Bytes, 3> frames{
        beacon(ap, "group-only"),
        data(2, broadcast, ap, firstDevice),
        data(2, multicast, ap, secondDevice),
    };
    for (size_t index = 0; index < frames.size(); ++index) {
        Bytes raw{0, 0, 8, 0, 0, 0, 0, 0};
        raw.insert(raw.end(), frames[index].begin(), frames[index].end());
        check(map.observeCapture(raw.data(), raw.size(), at(static_cast<int>(index))),
              "ordinary group frame must be counted as a decoded capture");
    }
    const auto snapshot = map.snapshot();
    check(snapshot.stations.empty() && snapshot.communications.empty(),
          "group-only fixture must leave device and communication tables empty");
    StatisticsScreenOptions options;
    options.columns = 80;
    options.rows = 24;
    const auto compact = boundedScreen(snapshot, options);
    const auto full = renderNetworkMap(snapshot, at(3), "mon0", "hopping", true);
    const std::string explanation =
        "Only broadcast/multicast decoded; devices require unicast.";
    for (const auto& output : {compact, full}) {
        const auto devices = section(output, "Devices:", "Communications:");
        const auto communications = section(output, "Communications:", "Unparsed captures:");
        check(devices.find(explanation) != std::string::npos &&
              communications.find(explanation) != std::string::npos,
              "empty unicast tables must explain that only group frames were decoded");
        check(output.find("Frame types: Mgmt 1 Ctrl 0 Data 2 Ext 0 ? 0") != std::string::npos &&
              output.find("Mapped frames: 0 unicast, 2 broadcast, 1 multicast, 0 header-only") !=
                  std::string::npos,
              "group-only display must distinguish captured frame types from unicast mapping");
    }
}

void rejectionReasonStaysVisibleBesideEmptyTables()
{
    NetworkMapModule map;
    const Bytes invalid{0xff};
    check(!map.observeCapture(invalid.data(), invalid.size(), at(1)),
          "invalid radiotap fixture unexpectedly decoded");
    const auto snapshot = map.snapshot();
    StatisticsScreenOptions options;
    options.columns = 80;
    options.rows = 24;
    options.recentFrames = {"first diagnostic", "second diagnostic"};
    const auto compact = boundedScreen(snapshot, options);
    const auto full = renderNetworkMap(snapshot, at(3), "mon0", "hopping", true);
    const std::string explanation = "No usable unicast headers; see rejection reason.";
    for (const auto& output : {compact, full}) {
        const auto devices = section(output, "Devices:", "Communications:");
        const auto communications = section(output, "Communications:", "Unparsed captures:");
        check(devices.find(explanation) != std::string::npos &&
              communications.find(explanation) != std::string::npos,
              "empty tables must direct the user to the unusable-header reason");
        check(output.find("invalid radiotap") != std::string::npos,
              "the actual capture rejection reason must remain visible");
    }
    check(compact.find("Unparsed captures: 1 | reason: invalid radiotap") != std::string::npos &&
          compact.find("Frame types: Mgmt 0 Ctrl 0 Data 0 Ext 0 ? 1") != std::string::npos &&
          compact.find("second diagnostic") != std::string::npos,
          "bounded diagnostics must retain unknown capture counts and the rejection reason");

    auto competingReasons = snapshot;
    UnparsedCaptureInfo frequent;
    frequent.reason = "bad FCS";
    frequent.frames = 4;
    frequent.lastSeen = at(0);
    competingReasons.unparsedCaptures.push_back(frequent);
    competingReasons.rejectedCaptures = 5;
    const auto common = boundedScreen(competingReasons, options);
    check(common.find("Unparsed captures: 5 | reason: bad FCS") != std::string::npos,
          "compact rejection summary must show the most frequent failure category");
}

void allCaptureTypesAndHeaderRecoveryRemainVisible()
{
    NetworkSnapshot snapshot;
    snapshot.captureTypes.bySubtype[0][0] = 2;
    snapshot.captureTypes.bySubtype[0][8] = 3;
    snapshot.captureTypes.bySubtype[1][3] = 7;
    snapshot.captureTypes.bySubtype[2][0] = 4;
    snapshot.captureTypes.bySubtype[2][8] = 7;
    snapshot.captureTypes.bySubtype[3][0] = 13;
    snapshot.captureTypes.unknown = 17;
    snapshot.receivedCaptures = 53;
    snapshot.observedFrames = 33;
    snapshot.rejectedCaptures = 20;
    snapshot.headerOnlyFrames = 2;
    NetworkInfo network;
    network.bssid = ap;
    network.groupTraffic.broadcastFrames = 2;
    network.groupTraffic.multicastFrames = 3;
    snapshot.networks.push_back(network);
    snapshot.unassignedGroupTraffic.broadcastFrames = 4;
    snapshot.unassignedGroupTraffic.multicastFrames = 5;
    CommunicationInfo communication;
    communication.endpointA = firstDevice;
    communication.endpointB = ap;
    communication.frames = 19;
    snapshot.communications.push_back(communication);
    UnparsedCaptureInfo recovery;
    recovery.reason = "malformed information elements";
    recovery.frames = 2;
    recovery.capturedBytes = 128;
    snapshot.headerOnlyReasons.push_back(recovery);
    StatisticsScreenOptions options;
    options.columns = 80;
    options.rows = 24;
    const auto compact = boundedScreen(snapshot, options);
    const auto full = renderNetworkMap(snapshot, at(3), "mon0", "channel 6", false);
    for (const auto& output : {compact, full}) {
        check(output.find("Frame types: Mgmt 5 Ctrl 7 Data 11 Ext 13 ? 17") != std::string::npos,
              "capture coverage must sum all subtypes, including unsupported and unknown captures");
        check(output.find("Mapped frames: 19 unicast, 6 broadcast, 8 multicast, 2 header-only") !=
                  std::string::npos,
              "mapping coverage must include assigned/unassigned groups and recovered headers");
        check(output.find(" []") == std::string::npos,
              "synthetic snapshots without IDs must not display an empty ID");
    }
    check(full.find("Header-only recovery:") != std::string::npos &&
          full.find("malformed information elements") != std::string::npos,
          "full report must retain the reasons for recovering only frame headers");
}
void graphShowsDirectionalLinksAndPages()
{
    NetworkMapModule map;
    capture(map, beacon(ap, "lab"), 0);
    capture(map, data(1, ap, firstDevice, otherAp), 1);
    capture(map, data(1, ap, firstDevice, otherAp), 2);
    capture(map, data(2, firstDevice, ap, otherAp), 3);
    capture(map, data(2, secondDevice, ap, otherAp), 4);
    Bytes ack(10);
    ack[0] = 0xd4;
    address(ack, 4, ap);
    capture(map, ack, 5);
    const auto snapshot = map.snapshot();
    StatisticsScreenOptions options;
    options.showGraph = true;
    options.columns = 80;
    options.rows = 8;
    const auto firstPage = boundedScreen(snapshot, options);
    check(firstPage.find("Page 1/3") != std::string::npos &&
          firstPage.find(" AP lab") != std::string::npos &&
          firstPage.find("<-- Unknown peer  | 0 / 1") != std::string::npos,
          "receiver-only exchange must have an unknown sender");
    options.page = 1;
    const auto secondPage = boundedScreen(snapshot, options);
    check(secondPage.find("--> 02:00:00:00:01:02") != std::string::npos &&
          secondPage.find(" | 1 / 0") != std::string::npos,
          "graph pagination must retain a one-way AP transmission");
    options.page = 2;
    const auto thirdPage = boundedScreen(snapshot, options);
    check(thirdPage.find("<-> 02:00:00:00:01:01") != std::string::npos &&
          thirdPage.find(" | 1 / 2") != std::string::npos,
          "graph must show both counts relative to the AP hub");
    options.idFilter = *map.findIdentityId(firstDevice);
    const auto filtered = boundedScreen(snapshot, options);
    check(filtered.find("1 link") != std::string::npos &&
          filtered.find("<-> 02:00:00:00:00:01") != std::string::npos &&
          filtered.find(" | 2 / 1") != std::string::npos,
          "filtering by client must focus the client and reverse the displayed direction");
}
} // namespace

int main()
{
    try {
        separateTablesFromCapture();
        sameSsidDifferentNetworks();
        unassignedDevicesStayVisible();
        controlOnlyDeviceAppears();
        escapeNamesAndKeepHistory();
        groupTrafficAppearsOnlyInNetworkStatistics();
        unknownGroupTrafficHasNetworkSummary();
        duplexExchangeHasOneRenderedRow();
        unknownWdsPeersAndApEndpointsStayVisible();
        deviceHasOneRowAcrossNetworkLinks();
        receiverOnlyApAndOtherUnicastFramesShowDevices();
        metadataChangesKeepOneCommunicationRow();
        everyStatisticsScreenClearsTerminal();
        idsFollowMacAcrossRolesAndViews();
        idFilterMatchesOwnIdentityAndRetainsCommunicationContext();
        base64FilterAcceptsPlusSlashAndFiltersBracketedDiagnostics();
        terminalSizedScreenKeepsEveryTableVisible();
        paginationExposesAllRowsWithoutLosingOtherTables();
        diagnosticFramesCannotScrollOrControlStatistics();
        groupOnlyCapturesExplainEmptyDeviceAndCommunicationTables();
        rejectionReasonStaysVisibleBesideEmptyTables();
        allCaptureTypesAndHeaderRecoveryRemainVisible();
        graphShowsDirectionalLinksAndPages();
        std::cout << "23/23 network view scenarios passed\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& error) {
        std::cerr << "FAIL network view: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
