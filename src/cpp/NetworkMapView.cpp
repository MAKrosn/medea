#include <NetworkMapView.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>

namespace {

std::string macText(const MacAddress& mac)
{
    char text[18];
    std::snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return text;
}

std::string printableText(const std::string& text, bool preserveNewlines = false)
{
    std::string result;
    result.reserve(text.size());
    for (const unsigned char byte : text) {
        if ((byte >= 0x20 && byte <= 0x7e) || (preserveNewlines && byte == '\n'))
            result.push_back(static_cast<char>(byte));
        else
            result.push_back(' ');
    }
    return result;
}

bool idMatches(const std::string& id, const std::string& filter)
{
    return filter.empty() || id.find(filter) != std::string::npos;
}

std::string filterStatus(const std::string& filter, bool editing)
{
    return "ID filter: " + (filter.empty() ? "<all>" : printableText(filter)) +
        (editing ? " (editing)" : "");
}

// SSIDs are arbitrary bytes. Escape them before writing to a terminal, and
// bound the display width so a malformed name cannot overwhelm the table.
std::string ssidText(const std::optional<std::string>& ssid)
{
    if (!ssid)
        return "<unknown>";
    if (ssid->empty())
        return "<hidden>";
    std::string result;
    const size_t inputLength = std::min<size_t>(ssid->size(), 32);
    for (size_t i = 0; i < inputLength; ++i) {
        const unsigned char byte = static_cast<unsigned char>((*ssid)[i]);
        std::string next;
        if (byte >= 0x20 && byte <= 0x7e && byte != '\\') {
            next.push_back(static_cast<char>(byte));
        } else {
            char escaped[5];
            std::snprintf(escaped, sizeof(escaped), "\\x%02x", byte);
            next = escaped;
        }
        if (result.size() + next.size() > 21) {
            result += "...";
            return result;
        }
        result += next;
    }
    if (ssid->size() > inputLength)
        result += "...";
    return result;
}

const char* roleName(NetworkRole role)
{
    switch (role) {
    case NetworkRole::AccessPoint: return "AP";
    case NetworkRole::AdHoc: return "ad hoc";
    default: return "unknown";
    }
}

struct AddressLabels {
    std::map<MacAddress, std::string> ids;
    int width = 21;

    explicit AddressLabels(const NetworkSnapshot& snapshot)
    {
        for (const auto& network : snapshot.networks)
            if (!network.id.empty())
                ids.emplace(network.bssid, network.id);
        for (const auto& station : snapshot.stations)
            if (!station.id.empty())
                ids.emplace(station.mac, station.id);
        for (const auto& [mac, id] : ids)
            width = std::max(width, static_cast<int>(20 + id.size()));
    }

    std::string text(const MacAddress& mac) const
    {
        const auto found = ids.find(mac);
        return macText(mac) + (found == ids.end() ? "" : " [" + found->second + "]");
    }

    std::string text(const std::optional<MacAddress>& mac) const
    {
        return mac ? text(*mac) : "-";
    }

    bool matches(const std::optional<MacAddress>& mac, const std::string& filter) const
    {
        if (filter.empty())
            return true;
        if (!mac)
            return false;
        const auto found = ids.find(*mac);
        return found != ids.end() && idMatches(found->second, filter);
    }
};

bool communicationMatches(const CommunicationInfo& communication,
                          const AddressLabels& addresses, const std::string& filter)
{
    return addresses.matches(communication.endpointA, filter) ||
        addresses.matches(communication.endpointB, filter) ||
        addresses.matches(communication.bssid, filter) ||
        std::any_of(communication.observedBssids.begin(), communication.observedBssids.end(),
                    [&addresses, &filter](const MacAddress& bssid) {
                        return addresses.matches(bssid, filter);
                    });
}

std::vector<std::string> matchingRecentFrames(const std::vector<std::string>& frames,
                                             const AddressLabels& addresses,
                                             const std::string& filter)
{
    if (filter.empty())
        return frames;
    std::vector<std::string> result;
    for (const auto& frame : frames) {
        const bool matches = std::any_of(addresses.ids.begin(), addresses.ids.end(),
            [&frame, &filter](const auto& entry) {
                return idMatches(entry.second, filter) &&
                    frame.find("[" + entry.second + "]") != std::string::npos;
            });
        if (matches)
            result.push_back(frame);
    }
    return result;
}

const char* evidenceName(LinkEvidence evidence)
{
    switch (evidence) {
    case LinkEvidence::AssociationRequested: return "assoc requested";
    case LinkEvidence::AssociationSucceeded: return "assoc succeeded";
    case LinkEvidence::DisconnectObserved: return "disconnect seen";
    case LinkEvidence::PowerSaveObserved: return "power-save poll";
    case LinkEvidence::ControlObserved: return "control observed";
    default: return "data observed";
    }
}

const char* connectionStateName(ConnectionState state)
{
    switch (state) {
    case ConnectionState::AssociationRequested: return "pending";
    case ConnectionState::Associated: return "assoc observed";
    case ConnectionState::DisconnectObserved: return "disconnect seen";
    default: return "inferred";
    }
}

double secondsSince(NetworkTimePoint now, NetworkTimePoint previous)
{
    return std::max(0.0, std::chrono::duration<double>(now - previous).count());
}

std::string signalText(std::optional<int8_t> signal)
{
    return signal ? std::to_string(static_cast<int>(*signal)) : "-";
}

void groupTrafficColumns(std::ostream& out, const BroadcastStats& stats)
{
    out << std::right << std::setw(12) << stats.broadcastFrames << ' '
        << std::fixed << std::setprecision(2)
        << std::setw(10) << stats.broadcastBytes / 1024.0 << ' '
        << std::setw(12) << stats.multicastFrames << ' '
        << std::setw(10) << stats.multicastBytes / 1024.0;
}

void deviceRow(std::ostream& out, const std::string& address, int addressWidth, const char* role,
               const std::string& networks, const char* state, const char* evidence,
               std::optional<int8_t> signal, const TrafficCounters& totals,
               NetworkTimePoint lastSeen, bool stale, NetworkTimePoint now)
{
    out << std::left << std::setw(addressWidth) << address << "  "
        << std::setw(7) << role << ' ' << std::setw(44) << networks << ' '
        << std::setw(15) << state << ' ' << std::setw(16) << evidence << ' '
        << std::right << std::setw(4) << signalText(signal) << ' '
        << std::setw(10) << totals.managementFrames << ' '
        << std::setw(10) << totals.dataFrames << ' '
        << std::setw(10) << totals.controlFrames << ' '
        << std::fixed << std::setprecision(2)
        << std::setw(12) << totals.uplinkBytes / 1024.0 << ' '
        << std::setw(14) << totals.downlinkBytes / 1024.0 << ' '
        << std::setw(7) << totals.retries << ' '
        << std::setprecision(0) << std::setw(8) << secondsSince(now, lastSeen)
        << "s  " << (stale ? "stale" : "recent") << '\n';
}

struct MappedFrameCounts {
    uint64_t unicast = 0;
    uint64_t broadcast = 0;
    uint64_t multicast = 0;
};

MappedFrameCounts mappedFrameCounts(const NetworkSnapshot& snapshot)
{
    MappedFrameCounts result;
    for (const auto& communication : snapshot.communications)
        result.unicast += communication.frames;
    result.broadcast = snapshot.unassignedGroupTraffic.broadcastFrames;
    result.multicast = snapshot.unassignedGroupTraffic.multicastFrames;
    for (const auto& network : snapshot.networks) {
        result.broadcast += network.groupTraffic.broadcastFrames;
        result.multicast += network.groupTraffic.multicastFrames;
    }
    return result;
}

std::string captureTypeLine(const NetworkSnapshot& snapshot)
{
    std::array<uint64_t, 4> totals{};
    for (size_t type = 0; type < totals.size(); ++type)
        for (const auto count : snapshot.captureTypes.bySubtype[type])
            totals[type] += count;
    return "Frame types: Mgmt " + std::to_string(totals[0]) +
        " Ctrl " + std::to_string(totals[1]) + " Data " + std::to_string(totals[2]) +
        " Ext " + std::to_string(totals[3]) + " ? " +
        std::to_string(snapshot.captureTypes.unknown);
}

std::string mappedFrameLine(const NetworkSnapshot& snapshot)
{
    const auto counts = mappedFrameCounts(snapshot);
    return "Mapped frames: " + std::to_string(counts.unicast) + " unicast, " +
        std::to_string(counts.broadcast) + " broadcast, " +
        std::to_string(counts.multicast) + " multicast, " +
        std::to_string(snapshot.headerOnlyFrames) + " header-only";
}

std::string noUnicastExplanation(const NetworkSnapshot& snapshot,
                                  const std::string& waiting)
{
    const auto counts = mappedFrameCounts(snapshot);
    if (counts.unicast == 0 && (counts.broadcast || counts.multicast))
        return "Only broadcast/multicast decoded; devices require unicast.";
    if (snapshot.rejectedCaptures && counts.unicast == 0)
        return "No usable unicast headers; see rejection reason.";
    return waiting;
}

const UnparsedCaptureInfo* mainRejection(const NetworkSnapshot& snapshot)
{
    if (snapshot.unparsedCaptures.empty())
        return nullptr;
    return &*std::max_element(snapshot.unparsedCaptures.begin(), snapshot.unparsedCaptures.end(),
        [](const UnparsedCaptureInfo& first, const UnparsedCaptureInfo& second) {
            return first.frames < second.frames ||
                (first.frames == second.frames && first.lastSeen < second.lastSeen);
        });
}

std::string networkMapText(const NetworkSnapshot& snapshot, NetworkTimePoint now,
                           const std::string& ifname,
                           const std::string& captureStatus, bool hopping,
                           const std::string& idFilter, bool editingIdFilter)
{
    const AddressLabels addresses(snapshot);
    std::ostringstream out;
    out << "Network map on " << ifname << " (monitor mode, " << captureStatus << ") | "
        << snapshot.networks.size() << " networks, " << snapshot.stations.size()
        << " devices";
    if (!idFilter.empty() || editingIdFilter)
        out << " | " << filterStatus(idFilter, editingIdFilter);
    out << "\nCaptures: " << snapshot.receivedCaptures << " received, "
        << snapshot.observedFrames << " decoded, " << snapshot.rejectedCaptures << " rejected\n"
        << captureTypeLine(snapshot) << '\n'
        << mappedFrameLine(snapshot) << '\n'
        << "Captured activity: rolling 5 seconds; Recent: stations with data in the last 10 seconds.\n"
        << "Mapped: devices inferred from traffic or observed association; Devices includes all observed unicast endpoints.\n";
    if (hopping)
        out << "Channel visits sample traffic; zero rates or stale sightings can reflect time off-channel.\n";

    std::map<MacAddress, const NetworkInfo*> networks;
    std::set<MacAddress> knownAccessPoints;
    for (const auto& network : snapshot.networks) {
        networks.emplace(network.bssid, &network);
        if (network.role == NetworkRole::AccessPoint)
            knownAccessPoints.insert(network.bssid);
    }

    std::map<MacAddress, size_t> mappedDevices;
    for (const auto& link : snapshot.links) {
        if (link.state == ConnectionState::Inferred ||
            link.state == ConnectionState::Associated)
            ++mappedDevices[link.bssid];
    }

    out << "\nNetworks:\n"
        << std::left << std::setw(addresses.width) << "BSSID [ID]" << "  " << std::setw(24) << "SSID"
        << ' ' << std::setw(7) << "Role" << ' ' << std::right << std::setw(5) << "MHz"
        << ' ' << std::setw(4) << "dBm" << ' ' << std::setw(8) << "Data/s"
        << ' ' << std::setw(8) << "Mgmt/s" << ' ' << std::setw(9) << "Up KiB/s"
        << ' ' << std::setw(11) << "Down KiB/s" << ' ' << std::setw(6) << "Mapped"
        << ' ' << std::setw(6) << "Recent" << ' '
        << std::setw(12) << "Bcast frames" << ' ' << std::setw(10) << "Bcast KiB" << ' '
        << std::setw(12) << "Mcast frames" << ' ' << std::setw(10) << "Mcast KiB"
        << "  Activity\n";
    size_t shownNetworks = 0;
    for (const auto& network : snapshot.networks) {
        if (!idMatches(network.id, idFilter))
            continue;
        ++shownNetworks;
        const auto frequency = network.frequencyMhz
            ? std::to_string(*network.frequencyMhz) : "-";
        std::string activity;
        if (network.stale) {
            activity = "stale";
        } else if (!network.lastDataSeen || secondsSince(now, *network.lastDataSeen) >= 10.0) {
            activity = "no recent data";
        } else {
            activity = "data " + std::to_string(static_cast<unsigned>(
                secondsSince(now, *network.lastDataSeen))) + "s ago";
        }
        out << std::left << std::setw(addresses.width) << addresses.text(network.bssid) << "  "
            << std::setw(24) << ssidText(network.ssid) << ' '
            << std::setw(7) << roleName(network.role) << ' '
            << std::right << std::setw(5) << frequency << ' '
            << std::setw(4) << signalText(network.signalDbm) << ' '
            << std::fixed << std::setprecision(1)
            << std::setw(8) << network.activity.dataFramesPerSecond << ' '
            << std::setw(8) << network.activity.managementFramesPerSecond << ' '
            << std::setprecision(2)
            << std::setw(9) << network.activity.uplinkBytesPerSecond / 1024.0 << ' '
            << std::setw(11) << network.activity.downlinkBytesPerSecond / 1024.0 << ' '
            << std::setw(6) << mappedDevices[network.bssid] << ' '
            << std::setw(6) << network.activity.recentStations << ' ';
        groupTrafficColumns(out, network.groupTraffic);
        out << "  " << activity << '\n';
    }
    const auto& unassignedGroup = snapshot.unassignedGroupTraffic;
    const bool hasUnassignedGroup = idFilter.empty() &&
        (unassignedGroup.broadcastFrames != 0 || unassignedGroup.multicastFrames != 0);
    if (hasUnassignedGroup) {
        out << std::left << std::setw(addresses.width) << "<unassigned>" << "  "
            << std::setw(24) << "<unknown>" << ' ' << std::setw(7) << "-" << ' '
            << std::right << std::setw(5) << "-" << ' ' << std::setw(4) << "-" << ' '
            << std::setw(8) << "-" << ' ' << std::setw(8) << "-" << ' '
            << std::setw(9) << "-" << ' ' << std::setw(11) << "-" << ' '
            << std::setw(6) << "-" << ' ' << std::setw(6) << "-" << ' ';
        groupTrafficColumns(out, unassignedGroup);
        out << "  network unknown\n";
    }
    if (shownNetworks == 0 && !hasUnassignedGroup)
        out << (idFilter.empty() ? "Waiting for network frames..." :
                                  "No networks match ID filter.") << '\n';

    out << "\nDevices:\n"
        << "One row per MAC across all networks, including APs and unassigned endpoints; current association is unverified.\n"
        << std::left << std::setw(addresses.width) << "Device MAC [ID]" << "  "
        << std::setw(7) << "Role" << ' ' << std::setw(44) << "Observed BSSID (SSID)" << ' '
        << std::setw(15) << "Connection" << ' ' << std::setw(16) << "Latest evidence" << ' '
        << std::right << std::setw(4) << "dBm" << ' '
        << std::setw(10) << "Mgmt frames" << ' '
        << std::setw(10) << "Data frames" << ' ' << std::setw(10) << "Ctrl frames" << ' '
        << std::setw(12) << "Tx KiB total" << ' ' << std::setw(14) << "Rx KiB total" << ' '
        << std::setw(7) << "Retries" << ' ' << std::setw(9) << "Last seen" << "  Sighting\n";
    std::map<MacAddress, std::vector<const LinkInfo*>> deviceLinks;
    for (const auto& link : snapshot.links) {
        deviceLinks[link.station].push_back(&link);
    }
    size_t shownDevices = 0;
    for (const auto& station : snapshot.stations) {
        if (!idMatches(station.id, idFilter))
            continue;
        ++shownDevices;
        std::set<MacAddress> observedNetworks;
        const LinkInfo* latestLink = nullptr;
        const auto links = deviceLinks.find(station.mac);
        if (links != deviceLinks.end()) {
            for (const auto* link : links->second) {
                observedNetworks.insert(link->bssid);
                if (!latestLink || link->lastSeen > latestLink->lastSeen)
                    latestLink = link;
            }
        }
        if (networks.count(station.mac))
            observedNetworks.insert(station.mac);
        std::string networkSummary;
        for (const auto& bssid : observedNetworks) {
            if (!networkSummary.empty())
                networkSummary += ", ";
            const auto network = networks.find(bssid);
            networkSummary += addresses.text(bssid) + " (" +
                (network == networks.end() ? "<unknown>" : ssidText(network->second->ssid)) + ")";
        }
        if (networkSummary.empty())
            networkSummary = "-";
        deviceRow(out, addresses.text(station.mac), addresses.width,
                  knownAccessPoints.count(station.mac) ? "AP" : "device",
                  networkSummary,
                  latestLink ? connectionStateName(latestLink->state) : "unassigned",
                  latestLink ? evidenceName(latestLink->evidence) : "-",
                  station.signalDbm,
                  station.totals, station.lastSeen, station.stale, now);
    }
    if (shownDevices == 0)
        out << (idFilter.empty()
            ? noUnicastExplanation(snapshot, "No device addresses observed yet.")
            : "No devices match ID filter.") << '\n';

    out << "\nCommunications:\n"
        << "One row per unordered MAC pair across all networks and frame types. Up: A -> B; Down: B -> A.\n"
        << "Broadcast/multicast frames appear only in Networks statistics; unavailable fields are '-'.\n"
        << std::left << std::setw(addresses.width) << "Endpoint A [ID]" << "  "
        << std::setw(addresses.width) << "Endpoint B [ID]" << "  "
        << std::setw(addresses.width) << "BSSID [ID]" << "  " << std::setw(24) << "Network" << ' '
        << std::right << std::setw(5) << "MHz" << ' '
        << std::setw(12) << "Up frames" << ' ' << std::setw(12) << "Down frames" << ' '
        << std::setw(12) << "Up KiB" << ' ' << std::setw(12) << "Down KiB" << ' '
        << std::setw(9) << "Last seen" << '\n';
    size_t shownCommunications = 0;
    for (const auto& communication : snapshot.communications) {
        if (!communicationMatches(communication, addresses, idFilter))
            continue;
        ++shownCommunications;
        auto networkName = std::string("<unknown>");
        auto bssid = addresses.text(communication.bssid);
        if (communication.observedBssids.size() > 1) {
            networkName = "<multiple>";
            bssid = "<multiple>";
        }
        if (communication.bssid) {
            const auto network = networks.find(*communication.bssid);
            if (network != networks.end())
                networkName = ssidText(network->second->ssid);
        }
        out << std::left << std::setw(addresses.width) << addresses.text(communication.endpointA) << "  "
            << std::setw(addresses.width) << addresses.text(communication.endpointB) << "  "
            << std::setw(addresses.width) << bssid << "  "
            << std::setw(24) << networkName << ' '
            << std::right << std::setw(5)
            << (communication.frequencyMhz ? std::to_string(*communication.frequencyMhz) : "-") << ' '
            << std::setw(12) << communication.uplinkFrames << ' '
            << std::setw(12) << communication.downlinkFrames << ' '
            << std::fixed << std::setprecision(2)
            << std::setw(12) << communication.uplinkBytes / 1024.0 << ' '
            << std::setw(12) << communication.downlinkBytes / 1024.0 << ' '
            << std::fixed << std::setprecision(0) << std::setw(8)
            << secondsSince(now, communication.lastSeen) << "s\n";
    }
    if (shownCommunications == 0)
        out << (idFilter.empty()
            ? noUnicastExplanation(snapshot, "No unicast communications yet.")
            : "No communications match ID filter.") << '\n';

    out << "\nUnparsed captures:\n"
        << std::left << std::setw(40) << "Category" << ' '
        << std::right << std::setw(12) << "Captures" << ' '
        << std::setw(15) << "Capture bytes" << ' ' << std::setw(9) << "Last seen" << '\n';
    for (const auto& unparsed : snapshot.unparsedCaptures) {
        out << std::left << std::setw(40) << unparsed.reason << ' '
            << std::right << std::setw(12) << unparsed.frames << ' '
            << std::setw(15) << unparsed.capturedBytes << ' '
            << std::fixed << std::setprecision(0) << std::setw(8)
            << secondsSince(now, unparsed.lastSeen) << "s\n";
    }
    if (snapshot.unparsedCaptures.empty())
        out << "No rejected captures.\n";
    if (!snapshot.headerOnlyReasons.empty()) {
        out << "\nHeader-only recovery:\n"
            << "Usable MAC headers counted without interpreting rejected frame bodies.\n"
            << std::left << std::setw(40) << "Body/layout issue" << ' '
            << std::right << std::setw(12) << "Captures" << ' '
            << std::setw(15) << "Capture bytes" << ' ' << std::setw(9) << "Last seen" << '\n';
        for (const auto& recovered : snapshot.headerOnlyReasons) {
            out << std::left << std::setw(40) << recovered.reason << ' '
                << std::right << std::setw(12) << recovered.frames << ' '
                << std::setw(15) << recovered.capturedBytes << ' '
                << std::fixed << std::setprecision(0) << std::setw(8)
                << secondsSince(now, recovered.lastSeen) << "s\n";
        }
    }
    out << "\nUnassigned: " << snapshot.unassignedControlFrames << " control frames, "
        << snapshot.unassignedDataFrames << " data frames. "
        << "Rates include captured 802.11 headers and reflect sampled channel visits.\n"
        << "Connection states describe captured evidence; silence alone does not indicate a disconnect.\n"
        << (editingIdFilter
            ? "Type ID to filter | Backspace: erase | Enter: keep | Esc: clear | Ctrl+C: stop.\n\n"
            : "/: filter by ID | Esc: clear filter | Ctrl+C to stop.\n\n");
    return out.str();
}

} // namespace

std::string renderNetworkMap(const NetworkSnapshot& snapshot, NetworkTimePoint now,
                             const std::string& ifname,
                             const std::string& captureStatus, bool hopping,
                             const std::string& idFilter)
{
    return networkMapText(snapshot, now, ifname, captureStatus, hopping, idFilter, false);
}

namespace {

std::string boundedText(const std::string& text, size_t width)
{
    auto result = printableText(text);
    if (result.size() > width) {
        result.resize(width);
        if (width >= 3)
            result.replace(width - 3, 3, "...");
    }
    return result;
}

template <typename Row>
std::vector<const Row*> latestFirst(const std::vector<Row>& rows)
{
    std::vector<const Row*> result;
    result.reserve(rows.size());
    for (const auto& row : rows)
        result.push_back(&row);
    std::stable_sort(result.begin(), result.end(), [](const Row* first, const Row* second) {
        return first->lastSeen > second->lastSeen;
    });
    return result;
}

struct CompactTable {
    std::string name;
    std::string header;
    std::vector<std::string> rows;
    std::string empty;
    size_t capacity = 1;
};

std::vector<std::string> communicationGraph(const NetworkSnapshot& snapshot,
                                            NetworkTimePoint now,
                                            const std::string& ifname,
                                            const std::string& captureStatus,
                                            const StatisticsScreenOptions& options)
{
    const AddressLabels addresses(snapshot);
    std::map<MacAddress, const NetworkInfo*> accessPoints;
    for (const auto& network : snapshot.networks) {
        if (network.role == NetworkRole::AccessPoint)
            accessPoints.emplace(network.bssid, &network);
    }

    struct Edge {
        std::optional<MacAddress> peer;
        uint64_t sent;
        uint64_t received;
        bool stale;
    };
    struct Group {
        MacAddress focus;
        std::vector<Edge> edges;
    };
    std::map<MacAddress, size_t> groupIndexes;
    std::vector<Group> groups;
    size_t linkCount = 0;
    for (const auto* link : latestFirst(snapshot.communications)) {
        if ((!link->endpointA && !link->endpointB) ||
            !communicationMatches(*link, addresses, options.idFilter))
            continue;
        const bool focusA = link->endpointA && (!link->endpointB ||
            (!options.idFilter.empty() && addresses.matches(link->endpointA, options.idFilter) &&
             !addresses.matches(link->endpointB, options.idFilter)));
        const auto& focus = focusA ? *link->endpointA : *link->endpointB;
        auto [group, inserted] = groupIndexes.try_emplace(focus, groups.size());
        if (inserted)
            groups.push_back({focus, {}});
        groups[group->second].edges.push_back({focusA ? link->endpointB : link->endpointA,
            focusA ? link->uplinkFrames : link->downlinkFrames,
            focusA ? link->downlinkFrames : link->uplinkFrames,
            now - link->lastSeen >= NetworkMapModule::StaleAfter});
        ++linkCount;
    }

    std::vector<std::string> lines;
    lines.push_back("Device graph | " + ifname + " | " + std::to_string(linkCount) +
                    (linkCount == 1 ? " link" : " links"));
    lines.push_back(filterStatus(options.idFilter, options.editingIdFilter) + " | " + captureStatus);
    lines.push_back("Captured frames from each hub: out / in");

    const auto recentFrames = matchingRecentFrames(options.recentFrames, addresses, options.idFilter);
    const size_t diagnosticCount = options.rows && options.rows < 11
        ? 0 : std::min<size_t>(2, recentFrames.size());
    if (groups.empty()) {
        lines.push_back(options.idFilter.empty() ? "Waiting for unicast exchanges."
                                                : "No links match ID filter.");
    } else {
        const bool compact = options.rows && options.columns;
        const size_t reserved = lines.size() + 4 + (diagnosticCount ? diagnosticCount + 1 : 0);
        const size_t capacity = compact ? (options.rows > reserved ? options.rows - reserved : 1)
                                        : linkCount;
        size_t pageCount = 0;
        for (const auto& group : groups)
            pageCount += (group.edges.size() - 1) / capacity + 1;
        const size_t page = options.page % pageCount;
        size_t groupPage = page;
        if (compact)
            lines.push_back("Page " + std::to_string(page + 1) + "/" + std::to_string(pageCount));

        for (const auto& [focus, edges] : groups) {
            const size_t groupPages = (edges.size() - 1) / capacity + 1;
            if (compact && groupPage >= groupPages) {
                groupPage -= groupPages;
                continue;
            }
            const auto ap = accessPoints.find(focus);
            lines.push_back("[" + addresses.text(focus) + "]" +
                (ap == accessPoints.end() ? "" : " AP " + ssidText(ap->second->ssid)));
            const size_t begin = compact ? groupPage * capacity : 0;
            const size_t end = std::min(edges.size(), begin + capacity);
            for (size_t i = begin; i < end; ++i) {
                const auto& edge = edges[i];
                const std::string arrow = edge.sent ? (edge.received ? "<-> " : "--> ")
                                                    : "<-- ";
                std::string peer = edge.peer ? addresses.text(*edge.peer) : "Unknown peer";
                if (edge.peer && compact && options.columns < 55) {
                    const auto id = addresses.ids.find(*edge.peer);
                    if (id != addresses.ids.end())
                        peer = "[" + id->second + "]";
                }
                lines.push_back(std::string(i + 1 == end ? "  `" : "  +") + arrow +
                    peer + "  | " + std::to_string(edge.sent) + " / " + std::to_string(edge.received) +
                    (edge.stale ? "  stale" : ""));
            }
            if (compact)
                break;
            lines.emplace_back();
        }
    }
    if (diagnosticCount) {
        lines.push_back("Recent frames:");
        lines.insert(lines.end(), recentFrames.end() - diagnosticCount, recentFrames.end());
    }
    lines.push_back(options.editingIdFilter
        ? "Type ID | Backspace erase | Enter keep | Esc clear"
        : "g tables | n/p pages | r latest | / filter | q quit");
    return lines;
}

void appendTable(std::vector<std::string>& lines, const CompactTable& table, size_t page)
{
    if (table.rows.empty()) {
        lines.push_back(table.name + ": 0/0");
        lines.push_back(table.header);
        lines.push_back(table.empty);
        return;
    }
    const size_t pageCount = (table.rows.size() - 1) / table.capacity + 1;
    const size_t begin = (page % pageCount) * table.capacity;
    const size_t end = std::min(table.rows.size(), begin + table.capacity);
    lines.push_back(table.name + ": " + std::to_string(begin + 1) + "-" +
                    std::to_string(end) + "/" + std::to_string(table.rows.size()));
    lines.push_back(table.header);
    lines.insert(lines.end(), table.rows.begin() + begin, table.rows.begin() + end);
}

std::string compactNetworkRow(const std::string& bssid, int addressWidth,
                              const std::string& ssid, int ssidWidth,
                              const ActivityStats& activity, const BroadcastStats& group)
{
    std::ostringstream out;
    out << std::left << std::setw(addressWidth) << bssid << ' '
        << std::setw(ssidWidth) << boundedText(ssid, ssidWidth) << ' '
        << std::right << std::fixed << std::setprecision(1)
        << std::setw(6) << activity.dataFramesPerSecond << ' '
        << std::setw(7) << activity.uplinkBytesPerSecond / 1024.0 << ' '
        << std::setw(9) << activity.downlinkBytesPerSecond / 1024.0 << ' '
        << std::setw(6) << group.broadcastFrames << ' '
        << std::setw(6) << group.multicastFrames;
    return out.str();
}

std::vector<std::string> compactStatistics(const NetworkSnapshot& snapshot,
                                          NetworkTimePoint now,
                                          const std::string& ifname,
                                          const std::string& captureStatus, bool hopping,
                                          const StatisticsScreenOptions& options)
{
    const AddressLabels addresses(snapshot);
    const int availableWidth = static_cast<int>(options.columns - 1);
    const int ssidWidth = std::clamp(availableWidth - addresses.width - 40, 4, 12);
    const bool showLatestBssid = 2 * addresses.width + 29 <= availableWidth;
    const int deviceTrafficWidth = showLatestBssid
        ? std::clamp((availableWidth - 2 * addresses.width - 17) / 2, 6, 9) : 9;
    const bool showCommunicationBytes = 2 * addresses.width + 31 <= availableWidth;
    const int communicationFrameWidth = std::clamp(
        (availableWidth - 2 * addresses.width - (showCommunicationBytes ? 17 : 3)) / 2,
        7, 12);
    CompactTable networkTable{"Networks", {}, {}, options.idFilter.empty()
        ? "Waiting for network frames." : "No networks match ID filter.", 1};
    CompactTable deviceTable{"Devices", {}, {},
        options.idFilter.empty()
            ? noUnicastExplanation(snapshot, "No unicast device addresses observed.")
            : "No devices match ID filter.", 1};
    CompactTable communicationTable{"Communications", {}, {},
        options.idFilter.empty()
            ? noUnicastExplanation(snapshot, "No unicast communications yet.")
            : "No communications match ID filter.", 1};
    {
        std::ostringstream header;
        header << std::left << std::setw(addresses.width) << "BSSID [ID]" << ' '
               << std::setw(ssidWidth) << "SSID" << ' ' << std::right
               << std::setw(6) << "Data/s" << ' ' << std::setw(7) << "UpKiB/s" << ' '
               << std::setw(9) << "DownKiB/s" << ' ' << std::setw(6) << "Bcast" << ' '
               << std::setw(6) << "Mcast";
        networkTable.header = header.str();
    }
    std::set<MacAddress> accessPoints;
    std::set<MacAddress> knownNetworks;
    for (const auto* network : latestFirst(snapshot.networks)) {
        knownNetworks.insert(network->bssid);
        if (network->role == NetworkRole::AccessPoint)
            accessPoints.insert(network->bssid);
        if (!idMatches(network->id, options.idFilter))
            continue;
        networkTable.rows.push_back(compactNetworkRow(addresses.text(network->bssid),
            addresses.width, ssidText(network->ssid), ssidWidth,
            network->activity, network->groupTraffic));
    }
    if (options.idFilter.empty() && (snapshot.unassignedGroupTraffic.broadcastFrames ||
        snapshot.unassignedGroupTraffic.multicastFrames))
        networkTable.rows.push_back(compactNetworkRow("<unassigned>", addresses.width,
            "<unknown>", ssidWidth, {}, snapshot.unassignedGroupTraffic));
    {
        std::ostringstream header;
        header << std::left << std::setw(addresses.width) << "Device MAC [ID]" << ' '
               << std::setw(6) << "Role" << ' ';
        if (showLatestBssid)
            header << std::setw(addresses.width) << "Latest BSSID [ID]" << ' ';
        header << std::right << std::setw(deviceTrafficWidth) << "Tx KiB" << ' '
               << std::setw(deviceTrafficWidth) << "Rx KiB"
               << ' ' << std::setw(6) << "Last s";
        deviceTable.header = header.str();
    }
    std::map<MacAddress, const LinkInfo*> latestLinks;
    for (const auto& link : snapshot.links) {
        const auto previous = latestLinks.find(link.station);
        if (previous == latestLinks.end() || link.lastSeen > previous->second->lastSeen)
            latestLinks[link.station] = &link;
    }
    for (const auto* device : latestFirst(snapshot.stations)) {
        if (!idMatches(device->id, options.idFilter))
            continue;
        std::string bssid = "-";
        const auto link = latestLinks.find(device->mac);
        if (link != latestLinks.end())
            bssid = addresses.text(link->second->bssid);
        else if (knownNetworks.count(device->mac))
            bssid = addresses.text(device->mac);
        std::ostringstream row;
        row << std::left << std::setw(addresses.width) << addresses.text(device->mac) << ' '
            << std::setw(6) << (accessPoints.count(device->mac) ? "AP" : "device") << ' ';
        if (showLatestBssid)
            row << std::setw(addresses.width) << bssid << ' ';
        row << std::right << std::fixed << std::setprecision(2)
            << std::setw(deviceTrafficWidth) << device->totals.uplinkBytes / 1024.0 << ' '
            << std::setw(deviceTrafficWidth) << device->totals.downlinkBytes / 1024.0 << ' '
            << std::setprecision(0) << std::setw(6) << secondsSince(now, device->lastSeen);
        deviceTable.rows.push_back(row.str());
    }
    {
        std::ostringstream header;
        header << std::left << std::setw(addresses.width) << "Endpoint A [ID]" << ' '
               << std::setw(addresses.width) << "Endpoint B [ID]" << ' ' << std::right
               << std::setw(communicationFrameWidth)
               << (communicationFrameWidth >= 9 ? "Up frames" : "Up fr") << ' '
               << std::setw(communicationFrameWidth)
               << (communicationFrameWidth >= 11 ? "Down frames" : "Down fr");
        if (showCommunicationBytes)
            header << ' ' << std::setw(6) << "Up KiB" << ' ' << std::setw(6) << "Dn KiB";
        communicationTable.header = header.str();
    }
    for (const auto* communication : latestFirst(snapshot.communications)) {
        if (!communicationMatches(*communication, addresses, options.idFilter))
            continue;
        std::ostringstream row;
        row << std::left << std::setw(addresses.width) << addresses.text(communication->endpointA) << ' '
            << std::setw(addresses.width) << addresses.text(communication->endpointB) << ' ' << std::right
            << std::setw(communicationFrameWidth) << communication->uplinkFrames << ' '
            << std::setw(communicationFrameWidth) << communication->downlinkFrames;
        if (showCommunicationBytes)
            row << ' ' << std::fixed << std::setprecision(2)
                << std::setw(6) << communication->uplinkBytes / 1024.0 << ' '
                << std::setw(6) << communication->downlinkBytes / 1024.0;
        communicationTable.rows.push_back(row.str());
    }

    const auto recentFrames = matchingRecentFrames(options.recentFrames, addresses,
                                                   options.idFilter);
    const size_t diagnosticCount = std::min<size_t>(2, recentFrames.size());
    const size_t fixedLines = 13 + (diagnosticCount ? diagnosticCount + 1 : 0);
    const size_t maximumLines = options.rows - 1;
    const size_t rowBudget = maximumLines > fixedLines ? maximumLines - fixedLines : 3;
    std::array<CompactTable*, 3> tables{&networkTable, &deviceTable, &communicationTable};
    size_t assignedRows = 3;
    while (assignedRows < rowBudget) {
        bool extended = false;
        for (auto* table : tables) {
            if (assignedRows >= rowBudget)
                break;
            if (table->capacity < table->rows.size()) {
                ++table->capacity;
                ++assignedRows;
                extended = true;
            }
        }
        if (!extended)
            break;
    }

    std::vector<std::string> lines;
    lines.push_back("Network map on " + ifname + " | " +
        std::to_string(snapshot.networks.size()) + " networks, " +
        std::to_string(snapshot.stations.size()) + " devices, " +
        std::to_string(snapshot.communications.size()) + " communications");
    lines.push_back("Captures: " + std::to_string(snapshot.receivedCaptures) + " received, " +
        std::to_string(snapshot.observedFrames) + " decoded, " +
        std::to_string(snapshot.rejectedCaptures) + " rejected");
    lines.push_back(captureTypeLine(snapshot));
    lines.push_back(mappedFrameLine(snapshot));
    const auto activityStatus = captureStatus + (hopping ? " | sampled channel activity" : "");
    lines.push_back(options.idFilter.empty() && !options.editingIdFilter ? activityStatus :
        filterStatus(options.idFilter, options.editingIdFilter) + " | " + activityStatus);
    appendTable(lines, networkTable, options.page);
    appendTable(lines, deviceTable, options.page);
    appendTable(lines, communicationTable, options.page);
    std::string rejected = "Unparsed captures: " + std::to_string(snapshot.rejectedCaptures);
    if (snapshot.rejectedCaptures) {
        const auto* reason = mainRejection(snapshot);
        rejected += " | reason: " + (reason ? reason->reason : "unavailable");
    }
    lines.push_back(rejected);
    if (diagnosticCount) {
        lines.push_back("Recent frames:");
        lines.insert(lines.end(), recentFrames.end() - diagnosticCount, recentFrames.end());
    }
    lines.push_back("Page " + std::to_string(options.page + 1) + (options.editingIdFilter
        ? " | type ID | Backspace: erase | Enter: keep | Esc: clear"
        : " | g:graph n/p:pages r:latest /:ID Esc:clear | Up:A->B Down:B->A q:stop"));
    if (lines.size() > maximumLines)
        lines.resize(maximumLines);
    return lines;
}

} // namespace

std::string renderStatisticsScreen(const NetworkSnapshot& snapshot, NetworkTimePoint now,
                                   const std::string& ifname,
                                   const std::string& captureStatus, bool hopping,
                                   const StatisticsScreenOptions& options)
{
    std::string result = "\033[3J\033[2J\033[H";
    const bool compact = options.columns && options.rows;
    if (options.showGraph || compact) {
        const auto lines = options.showGraph
            ? communicationGraph(snapshot, now, ifname,
                                 captureStatus + (hopping ? " | sampled channel activity" : ""), options)
            : compactStatistics(snapshot, now, ifname, captureStatus, hopping, options);
        const size_t count = compact ? std::min(lines.size(), options.rows - 1) : lines.size();
        for (size_t i = 0; i < count; ++i) {
            if (i)
                result.push_back('\n');
            result += compact ? boundedText(lines[i], options.columns - 1) : printableText(lines[i]);
        }
    } else {
        result += printableText(networkMapText(snapshot, now, ifname, captureStatus, hopping,
                                               options.idFilter, options.editingIdFilter), true);
        const auto recentFrames = matchingRecentFrames(options.recentFrames,
                                                       AddressLabels(snapshot), options.idFilter);
        const size_t diagnosticCount = std::min<size_t>(2, recentFrames.size());
        if (diagnosticCount) {
            result += "Recent frames:\n";
            for (size_t i = recentFrames.size() - diagnosticCount; i < recentFrames.size(); ++i)
                result += printableText(recentFrames[i]) + '\n';
        }
    }
    return result;
}

std::string renderGraphSample(const NetworkSnapshot& snapshot, NetworkTimePoint now)
{
    const AddressLabels addresses(snapshot);
    std::ostringstream out;
    out << "{\"ms\":" << std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()).count()
        << ",\"received\":" << snapshot.receivedCaptures
        << ",\"decoded\":" << snapshot.observedFrames
        << ",\"rejected\":" << snapshot.rejectedCaptures
        << ",\"accessPoints\":[";
    const char* separator = "";
    for (const auto& network : snapshot.networks) {
        if (network.role != NetworkRole::AccessPoint)
            continue;
        out << separator << '"' << addresses.text(network.bssid) << '"';
        separator = ",";
    }
    out << "],\"ssidHex\":{";
    separator = "";
    constexpr char hex[] = "0123456789abcdef";
    for (const auto& network : snapshot.networks) {
        if (network.role != NetworkRole::AccessPoint || !network.ssid || network.ssid->empty())
            continue;
        out << separator << '"' << addresses.text(network.bssid) << "\":\"";
        for (const unsigned char byte : *network.ssid)
            out << hex[byte >> 4] << hex[byte & 15];
        out << '"';
        separator = ",";
    }
    out << "},\"devices\":[";
    separator = "";
    std::set<MacAddress> devices;
    for (const auto* station : latestFirst(snapshot.stations)) {
        devices.insert(station->mac);
        out << separator << '"' << addresses.text(station->mac) << '"';
        separator = ",";
    }
    for (const auto& [mac, id] : snapshot.groupTransmitters) {
        if (devices.insert(mac).second) {
            out << separator << '"' << macText(mac) << " [" << id << "]\"";
            separator = ",";
        }
    }
    out << "],\"links\":[";
    separator = "";
    for (const auto& link : snapshot.communications) {
        if (!link.endpointA || !link.endpointB || link.endpointA == link.endpointB)
            continue;
        out << separator << "[\"" << addresses.text(*link.endpointA) << "\",\""
            << addresses.text(*link.endpointB) << "\"," << link.frames << ','
            << link.capturedDataBytes << ']';
        separator = ",";
    }
    out << "]}\n";
    return out.str();
}
