// Puts a WLAN interface into monitor mode and passively maps observed networks.
// Requires root (CAP_NET_ADMIN + CAP_NET_RAW) and the `ip` and `iw` tools.
// Usage: medea <interface> [channel] [--frames]
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <FrameParser.hpp>
#include <NetworkMapModule.hpp>


static volatile sig_atomic_t isRunning = 1;

static void onSignal(int) { isRunning = 0; }


static bool runCommand(const std::vector<std::string> &args)
{
    pid_t pid = fork();
    if (pid < 0)
        return false;
    if (pid == 0) {
        std::vector<char *> argv;
        for (auto &a : args)
            argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return false;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool setMonitor(const std::string &ifname, int channel)
{
    if (!runCommand({"ip", "link", "set", ifname, "down"}) ||
        !runCommand({"iw", "dev", ifname, "set", "type", "monitor"}) ||
        !runCommand({"ip", "link", "set", ifname, "up"}))
        return false;
    return channel <= 0 ||
           runCommand({"iw", "dev", ifname, "set", "channel", std::to_string(channel)});
}

static bool restoreManaged(const std::string &ifname)
{
    bool restored = runCommand({"ip", "link", "set", ifname, "down"});
    restored = runCommand({"iw", "dev", ifname, "set", "type", "managed"}) && restored;
    restored = runCommand({"ip", "link", "set", ifname, "up"}) && restored;
    return restored;
}

static const char *typeName(unsigned type)
{
    switch (type) {
    case 0: return "mgmt";
    case 1: return "ctrl";
    case 2: return "data";
    default: return "ext";
    }
}

static void printMac(const std::array<uint8_t, 6> &mac)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void printFrame(const Frame &frame)
{
    printf("%-4s sub=%-2u len=%-5zu ra=", typeName(frame.type), frame.subtype,
           frame.bytes.size());
    printMac(frame.receiver);
    if (frame.hasTransmitter) {
        printf(" ta=");
        printMac(frame.transmitter);
    }
    printf("\n");
}

static std::string macText(const MacAddress &mac)
{
    char text[18];
    std::snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return text;
}

// SSIDs are arbitrary bytes. Escape them before writing to a terminal, and
// bound the display width so a malformed name cannot overwhelm the table.
static std::string ssidText(const std::optional<std::string> &ssid)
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

static const char *roleName(NetworkRole role)
{
    switch (role) {
    case NetworkRole::AccessPoint: return "AP";
    case NetworkRole::AdHoc: return "ad hoc";
    default: return "unknown";
    }
}

static const char *evidenceName(LinkEvidence evidence)
{
    switch (evidence) {
    case LinkEvidence::AssociationRequested: return "assoc requested";
    case LinkEvidence::AssociationSucceeded: return "assoc succeeded";
    case LinkEvidence::DisconnectObserved: return "disconnect seen";
    default: return "data observed";
    }
}

static double secondsSince(NetworkMapModule::TimePoint now,
                           NetworkMapModule::TimePoint previous)
{
    return std::max(0.0, std::chrono::duration<double>(now - previous).count());
}

static void printNetworkMap(const NetworkSnapshot &snapshot,
                            NetworkMapModule::TimePoint now,
                            const std::string &ifname, int channel, bool terminal)
{
    if (terminal)
        printf("\033[2J\033[H");
    printf("Network map on %s (monitor mode", ifname.c_str());
    if (channel > 0)
        printf(", channel %d", channel);
    printf(") | %zu networks, %zu stations, %llu captured frames\n",
           snapshot.networks.size(), snapshot.stations.size(),
           static_cast<unsigned long long>(snapshot.observedFrames));
    printf("Captured activity: rolling 5 seconds; recent stations: last 10 seconds.\n");
    printf("%-17s  %-24s %-7s %5s %4s %8s %8s %9s %11s %6s  %s\n",
           "BSSID", "SSID", "Role", "MHz", "dBm", "Data/s", "Mgmt/s",
           "Up KiB/s", "Down KiB/s", "Recent", "Activity");
    if (snapshot.networks.empty())
        printf("Waiting for network frames...\n");
    for (const auto &network : snapshot.networks) {
        const auto frequency = network.frequencyMhz
            ? std::to_string(*network.frequencyMhz) : "-";
        const auto signal = network.signalDbm
            ? std::to_string(static_cast<int>(*network.signalDbm)) : "-";
        std::string activity;
        if (network.stale) {
            activity = "stale";
        } else if (!network.lastDataSeen ||
                   secondsSince(now, *network.lastDataSeen) >= 10.0) {
            activity = "no recent data";
        } else {
            activity = "data " + std::to_string(static_cast<unsigned>(
                secondsSince(now, *network.lastDataSeen))) + "s ago";
        }
        printf("%-17s  %-24s %-7s %5s %4s %8.1f %8.1f %9.2f %11.2f %6zu  %s\n",
               macText(network.bssid).c_str(), ssidText(network.ssid).c_str(),
               roleName(network.role), frequency.c_str(), signal.c_str(),
               network.activity.dataFramesPerSecond,
               network.activity.managementFramesPerSecond,
               network.activity.uplinkBytesPerSecond / 1024.0,
               network.activity.downlinkBytesPerSecond / 1024.0,
               network.activity.recentStations, activity.c_str());
    }

    printf("\nObserved station links (evidence does not establish current association):\n");
    printf("%-17s  %-17s  %-16s %10s %12s %12s %7s %9s  %s\n",
           "Station", "BSSID", "Evidence", "Data frames", "Up KiB total",
           "Down KiB total", "Retries", "Last seen", "State");
    if (snapshot.links.empty())
        printf("No station links observed.\n");
    std::set<MacAddress> linkedStations;
    for (const auto &link : snapshot.links) {
        linkedStations.insert(link.station);
        printf("%-17s  %-17s  %-16s %10llu %12.2f %12.2f %7llu %8.0fs  %s\n",
               macText(link.station).c_str(), macText(link.bssid).c_str(),
               evidenceName(link.evidence),
               static_cast<unsigned long long>(link.totals.dataFrames),
               link.totals.uplinkBytes / 1024.0,
               link.totals.downlinkBytes / 1024.0,
               static_cast<unsigned long long>(link.totals.retries),
               secondsSince(now, link.lastSeen), link.stale ? "stale" : "recent");
    }
    bool printedUnlinkedHeader = false;
    for (const auto &station : snapshot.stations) {
        if (linkedStations.count(station.mac))
            continue;
        if (!printedUnlinkedHeader) {
            printf("\nStations without an observed network link:\n");
            printedUnlinkedHeader = true;
        }
        printf("  %s  %llu data frames, %llu management frames, last seen %.0fs ago%s\n",
               macText(station.mac).c_str(),
               static_cast<unsigned long long>(station.totals.dataFrames),
               static_cast<unsigned long long>(station.totals.managementFrames),
               secondsSince(now, station.lastSeen), station.stale ? " (stale)" : "");
    }
    printf("\nUnassigned: %llu control frames, %llu data frames. "
           "Rates include captured 802.11 headers and reflect the monitored channel.\n",
           static_cast<unsigned long long>(snapshot.unassignedControlFrames),
           static_cast<unsigned long long>(snapshot.unassignedDataFrames));
    printf("Ctrl+C to stop.\n\n");
    std::fflush(stdout);
}

static void usage(const char *program)
{
    fprintf(stderr, "usage: %s <interface> [channel] [--frames]\n"
                    "  Live network map refreshes every second.\n"
                    "  --frames prints individual captured frames instead.\n", program);
}

int main(int argc, char **argv)
{
    if (argc == 2 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) {
        usage(argv[0]);
        return 0;
    }
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }
    const std::string ifname = argv[1];
    int channel = 0;
    bool printFrames = false;
    bool hasChannel = false;
    for (int i = 2; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--frames" && !printFrames) {
            printFrames = true;
            continue;
        }
        int parsedChannel = 0;
        const auto parsed = std::from_chars(argument.data(),
                                            argument.data() + argument.size(), parsedChannel);
        if (hasChannel || parsed.ec != std::errc{} ||
            parsed.ptr != argument.data() + argument.size() ||
            parsedChannel <= 0 || parsedChannel > 233) {
            fprintf(stderr, "invalid argument: %s\n", argument.c_str());
            usage(argv[0]);
            return 1;
        }
        channel = parsedChannel;
        hasChannel = true;
    }

    if (geteuid() != 0) {
        fprintf(stderr, "must run as root\n");
        return 1;
    }

    unsigned ifindex = if_nametoindex(ifname.c_str());
    if (!ifindex) {
        perror("if_nametoindex");
        return 1;
    }

    // Interruptions during monitor-mode setup must also reach restoration.
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    if (!setMonitor(ifname, channel)) {
        fprintf(stderr, "failed to enable monitor mode on %s\n", ifname.c_str());
        restoreManaged(ifname);
        return 1;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket");
        restoreManaged(ifname);
        return 1;
    }

    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = static_cast<int>(ifindex);
    if (bind(sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        perror("bind");
        close(sock);
        restoreManaged(ifname);
        return 1;
    }


    const bool terminal = isatty(STDOUT_FILENO) != 0;
    if (printFrames)
        printf("listening on %s (monitor mode), Ctrl+C to stop\n", ifname.c_str());

    NetworkMapModule networkMap;
    auto nextRefresh = NetworkMapModule::Clock::now();
    std::vector<uint8_t> buf(65536);
    int result = 0;
    while (isRunning) {
        const auto now = NetworkMapModule::Clock::now();
        if (now >= nextRefresh) {
            networkMap.tick(now);
            if (!printFrames)
                printNetworkMap(networkMap.snapshot(), now, ifname, channel, terminal);
            nextRefresh = now + std::chrono::seconds(1);
        }

        pollfd descriptor{sock, POLLIN, 0};
        const int ready = poll(&descriptor, 1, 250);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            result = 1;
            break;
        }
        if (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            fprintf(stderr, "capture socket closed or reported an error\n");
            result = 1;
            break;
        }
        if (!(descriptor.revents & POLLIN))
            continue;
        const ssize_t n = recv(sock, buf.data(), buf.size(), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            perror("recv");
            result = 1;
            break;
        }
        Frame frame;
        if (parseFrame(buf.data(), static_cast<size_t>(n), frame)) {
            networkMap.observe(frame, NetworkMapModule::Clock::now());
            if (printFrames)
                printFrame(frame);
        }
    }

    close(sock);
    if (restoreManaged(ifname)) {
        printf("\nrestored %s to managed mode\n", ifname.c_str());
    } else {
        fprintf(stderr, "failed to restore %s to managed mode\n", ifname.c_str());
        result = 1;
    }
    return result;
}
