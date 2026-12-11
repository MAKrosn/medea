// Puts a WLAN interface into monitor mode and passively maps observed networks.
// Requires root (CAP_NET_ADMIN + CAP_NET_RAW) and the `ip` and `iw` tools.
// Usage: medea <interface> [channel] [--frames] [--graph | --graph-stream] [--dwell-ms <milliseconds>]
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <ChannelHopper.hpp>
#include <NetworkMapModule.hpp>
#include <NetworkMapView.hpp>


static volatile sig_atomic_t isRunning = 1;

static void onSignal(int) { isRunning = 0; }

class TerminalInput {
public:
    explicit TerminalInput(bool enabled)
    {
        if (!enabled || !isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO) ||
            tcgetattr(STDIN_FILENO, &original_) != 0)
            return;
        auto input = original_;
        input.c_lflag &= ~(ICANON | ECHO);
        input.c_cc[VMIN] = 0;
        input.c_cc[VTIME] = 0;
        active_ = tcsetattr(STDIN_FILENO, TCSANOW, &input) == 0;
    }

    ~TerminalInput()
    {
        if (active_)
            tcsetattr(STDIN_FILENO, TCSANOW, &original_);
    }

    bool active() const { return active_; }

private:
    termios original_{};
    bool active_ = false;
};

static StatisticsScreenOptions screenOptions(size_t page,
                                             const std::deque<std::string>& frames,
                                             const std::string& idFilter,
                                             bool editingIdFilter, bool showGraph)
{
    StatisticsScreenOptions options;
    options.page = page;
    options.recentFrames.assign(frames.begin(), frames.end());
    options.idFilter = idFilter;
    options.editingIdFilter = editingIdFilter;
    options.showGraph = showGraph;
    if (isatty(STDOUT_FILENO)) {
        winsize dimensions{};
        const bool known = ioctl(STDOUT_FILENO, TIOCGWINSZ, &dimensions) == 0;
        options.columns = known && dimensions.ws_col ? dimensions.ws_col : 80;
        options.rows = known && dimensions.ws_row ? dimensions.ws_row : 24;
    }
    return options;
}

static bool isIdCharacter(char key)
{
    return (key >= 'A' && key <= 'Z') || (key >= 'a' && key <= 'z') ||
           (key >= '0' && key <= '9') || key == '+' || key == '/';
}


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

// Read iw's output directly, keeping arguments out of a shell and bounding
// captured output. Discovery completes before changing the interface mode.
static std::optional<std::string> commandOutput(const std::vector<std::string> &args)
{
    int descriptors[2];
    if (pipe(descriptors) < 0)
        return std::nullopt;
    const pid_t pid = fork();
    if (pid < 0) {
        close(descriptors[0]);
        close(descriptors[1]);
        return std::nullopt;
    }
    if (pid == 0) {
        close(descriptors[0]);
        if (descriptors[1] != STDOUT_FILENO) {
            if (dup2(descriptors[1], STDOUT_FILENO) < 0)
                _exit(127);
            close(descriptors[1]);
        }
        std::vector<char *> argv;
        for (const auto &argument : args)
            argv.push_back(const_cast<char *>(argument.c_str()));
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    close(descriptors[1]);
    std::string output;
    constexpr size_t maximumOutput = 2 * 1024 * 1024;
    bool complete = true;
    char buffer[4096];
    for (;;) {
        const ssize_t length = read(descriptors[0], buffer, sizeof(buffer));
        if (length == 0)
            break;
        if (length < 0) {
            if (errno == EINTR)
                continue;
            complete = false;
            break;
        }
        const size_t count = static_cast<size_t>(length);
        if (count <= maximumOutput - output.size())
            output.append(buffer, count);
        else
            complete = false;
        // Continue draining even on overflow so the child cannot fill the pipe.
    }
    close(descriptors[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return std::nullopt;
    }
    if (!complete || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return std::nullopt;
    return output;
}

static std::optional<std::vector<WirelessChannel>> discoverChannels(const std::string &ifname)
{
    const auto interfaceInfo = commandOutput({"iw", "dev", ifname, "info"});
    const auto wiphy = interfaceInfo ? parseWiphyIndex(*interfaceInfo) : std::nullopt;
    if (!wiphy) {
        fprintf(stderr, "could not discover the wireless PHY for %s\n", ifname.c_str());
        return std::nullopt;
    }
    // Address the PHY by index, including when it has been renamed.
    const auto phyInfo = commandOutput({"iw", "phy#" + std::to_string(*wiphy), "info"});
    if (!phyInfo) {
        fprintf(stderr, "could not read supported channels for %s\n", ifname.c_str());
        return std::nullopt;
    }
    auto channels = parseSupportedChannels(*phyInfo);
    if (channels.empty()) {
        fprintf(stderr, "no enabled channels found for %s\n", ifname.c_str());
        return std::nullopt;
    }
    return channels;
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

static std::string macText(const std::array<uint8_t, 6> &mac,
                           const NetworkMapModule& networkMap)
{
    char text[18];
    std::snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    const auto id = networkMap.findIdentityId(mac);
    return std::string(text) + (id ? " [" + *id + "]" : "");
}

static std::string frameText(const Frame &frame, const NetworkMapModule& networkMap)
{
    std::ostringstream out;
    out << typeName(frame.type) << " sub=" << static_cast<unsigned>(frame.subtype)
        << " len=" << frame.bytes.size() << " ra=" << macText(frame.receiver, networkMap);
    if (frame.hasTransmitter) {
        out << " ta=" << macText(frame.transmitter, networkMap);
    }
    if (frame.bytes.size() >= 2) {
        const uint8_t flags = frame.bytes[1];
        const bool toDs = (flags & 1) != 0;
        const bool fromDs = (flags & 2) != 0;
        out << " tods=" << toDs << " fromds=" << fromDs
            << " protected=" << ((flags & 0x40) != 0)
            << " retry=" << ((flags & 0x08) != 0) << " bssid=";
        std::optional<MacAddress> bssid;
        if ((frame.type == 0 || frame.type == 2) && !toDs && !fromDs &&
            frame.bytes.size() >= 24) {
            MacAddress address{};
            std::copy_n(frame.bytes.begin() + 16, address.size(), address.begin());
            bssid = address;
        } else if (frame.type == 2 && toDs != fromDs) {
            bssid = toDs ? frame.receiver : frame.transmitter;
        } else if (frame.type == 1 &&
                   frame.subtype == static_cast<uint8_t>(ControlSubtype::PowerSavePoll)) {
            bssid = frame.receiver;
        }
        if (bssid)
            out << macText(*bssid, networkMap);
        else
            out << '-';
    }
    if (frame.frequencyMhz)
        out << " freq=" << *frame.frequencyMhz << "MHz";
    if (frame.headerOnly)
        out << " header-only";
    return out.str();
}

static void printNetworkMap(const NetworkSnapshot &snapshot,
                            NetworkMapModule::TimePoint now,
                            const std::string &ifname, const std::string &captureStatus,
                            bool hopping, const StatisticsScreenOptions& options)
{
    const auto text = renderStatisticsScreen(snapshot, now, ifname, captureStatus, hopping, options);
    std::fwrite(text.data(), 1, text.size(), stdout);
    std::fflush(stdout);
}

static void usage(const char *program)
{
    fprintf(stderr, "usage: %s <interface> [channel] [--frames] [--graph | --graph-stream] [--dwell-ms <milliseconds>]\n"
                    "  Live network map redraws on capture/input and refreshes each idle second.\n"
                    "  Without a channel, hop across all enabled frequencies supported by the adapter.\n"
                    "  A channel argument selects fixed-channel capture.\n"
                    "  --dwell-ms sets each channel visit (50-60000 ms, default 250); hopping only.\n"
                    "  --frames adds recent captured frame details below the statistics.\n"
                    "  --graph starts in the live device graph.\n"
                    "  --graph-stream sends live link samples to the graphical viewer.\n"
                    "  Terminal keys: g toggles graph, n/p pages, r latest, q quit.\n"
                    "  / edits a live, case-sensitive ID filter; Backspace edits, Enter keeps, Esc clears.\n", program);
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
    bool showGraph = false;
    bool graphStream = false;
    bool hasChannel = false;
    int dwellMilliseconds = 250;
    bool hasDwell = false;
    for (int i = 2; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--frames" && !printFrames) {
            printFrames = true;
            continue;
        }
        if (argument == "--graph" && !showGraph) {
            showGraph = true;
            continue;
        }
        if (argument == "--graph-stream" && !graphStream) {
            graphStream = true;
            continue;
        }
        if (argument == "--dwell-ms" && !hasDwell && i + 1 < argc) {
            const std::string value = argv[++i];
            const auto parsed = std::from_chars(value.data(), value.data() + value.size(),
                                                 dwellMilliseconds);
            if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() ||
                dwellMilliseconds < 50 || dwellMilliseconds > 60000) {
                fprintf(stderr, "invalid channel dwell: %s\n", value.c_str());
                usage(argv[0]);
                return 1;
            }
            hasDwell = true;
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
    if (hasChannel && hasDwell) {
        fprintf(stderr, "--dwell-ms applies only to automatic channel hopping\n");
        return 1;
    }
    if (graphStream && (showGraph || printFrames)) {
        fprintf(stderr, "--graph-stream cannot be combined with --graph or --frames\n");
        return 1;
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
    if (graphStream)
        std::signal(SIGPIPE, onSignal);

    std::optional<ChannelHopper> hopper;
    if (!hasChannel) {
        auto channels = discoverChannels(ifname);
        if (!channels)
            return 1;
        hopper.emplace(std::move(*channels), std::chrono::milliseconds(dwellMilliseconds));
    }
    if (!isRunning)
        return 0;

    if (!setMonitor(ifname, channel)) {
        fprintf(stderr, "failed to enable monitor mode on %s\n", ifname.c_str());
        restoreManaged(ifname);
        return 1;
    }

    int sock = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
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


    std::string captureNotice;
    const auto captureStatus = [&]() {
        if (!hopper)
            return std::string("fixed channel ") + std::to_string(channel);
        std::string status = "hopping " + std::to_string(hopper->channelCount()) +
            " frequencies, " + std::to_string(dwellMilliseconds) + " ms/visit";
        if (const auto current = hopper->current())
            status += ", current channel " + std::to_string(current->number) +
                " / " + std::to_string(current->frequencyMhz) + " MHz";
        if (!hopper->rejectedFrequencies().empty())
            status += ", " + std::to_string(hopper->rejectedFrequencies().size()) + " rejected";
        if (!captureNotice.empty())
            status += " | " + captureNotice;
        return status;
    };
    bool tuned = false;
    const auto tune = [&](uint16_t frequency) {
        if (!isRunning)
            return false;
        if (runCommand({"iw", "dev", ifname, "set", "freq", std::to_string(frequency)})) {
            tuned = true;
            return true;
        }
        captureNotice = "skipping " + std::to_string(frequency) + " MHz: adapter rejected tuning";
        return false;
    };

    NetworkMapModule networkMap;
    TerminalInput terminalInput(!graphStream);
    bool inputOpen = terminalInput.active();
    size_t page = 0;
    std::string idFilter;
    bool editingIdFilter = false;
    std::deque<std::string> recentFrames;
    auto nextRefresh = NetworkMapModule::Clock::now();
    enum class EscapeInput { None, Pending, Sequence };
    EscapeInput escapeInput = EscapeInput::None;
    auto escapeDeadline = nextRefresh;
    const auto clearIdFilter = [&]() {
        idFilter.clear();
        editingIdFilter = false;
        page = 0;
        nextRefresh = NetworkMapModule::Clock::now();
    };
    std::vector<uint8_t> buf(65536);
    int result = 0;
    if (hopper) {
        if (!hopper->start(NetworkMapModule::Clock::now(), tune)) {
            fprintf(stderr, "no supported frequency could be selected\n");
            result = isRunning ? 1 : 0;
        } else {
            hopper->restartDwell(NetworkMapModule::Clock::now());
        }
    }
    while (isRunning && result == 0) {
        if (hopper) {
            tuned = false;
            if (!hopper->tick(NetworkMapModule::Clock::now(), tune)) {
                if (isRunning) {
                    fprintf(stderr, "no usable frequencies remain\n");
                    result = 1;
                }
                break;
            }
            if (tuned)
                hopper->restartDwell(NetworkMapModule::Clock::now());
        }
        const auto now = NetworkMapModule::Clock::now();
        if (escapeInput == EscapeInput::Pending && now >= escapeDeadline) {
            escapeInput = EscapeInput::None;
            clearIdFilter();
        }
        if (now >= nextRefresh) {
            networkMap.tick(now);
            const auto snapshot = networkMap.snapshot();
            if (graphStream) {
                const auto sample = renderGraphSample(snapshot, now);
                if (std::fwrite(sample.data(), 1, sample.size(), stdout) != sample.size() ||
                    std::fflush(stdout) != 0) {
                    if (errno != EPIPE) {
                        perror("graph stream");
                        result = 1;
                    }
                    break;
                }
            } else {
                printNetworkMap(snapshot, now, ifname, captureStatus(), hopper.has_value(),
                                screenOptions(page, recentFrames, idFilter, editingIdFilter, showGraph));
            }
            nextRefresh = now + std::chrono::seconds(1);
        }

        pollfd descriptors[2]{{sock, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
        const auto beforePoll = NetworkMapModule::Clock::now();
        auto timeout = std::min(std::chrono::milliseconds(250),
            std::max(std::chrono::milliseconds::zero(),
                     std::chrono::ceil<std::chrono::milliseconds>(nextRefresh - beforePoll)));
        if (hopper)
            timeout = std::min(timeout, hopper->timeUntilHop(beforePoll));
        if (escapeInput == EscapeInput::Pending)
            timeout = std::min(timeout,
                std::max(std::chrono::milliseconds::zero(),
                    std::chrono::ceil<std::chrono::milliseconds>(escapeDeadline - beforePoll)));
        const int ready = poll(descriptors, inputOpen ? 2 : 1,
                               static_cast<int>(timeout.count()));
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            result = 1;
            break;
        }
        if (inputOpen && (descriptors[1].revents & POLLIN)) {
            char keys[32];
            const ssize_t count = read(STDIN_FILENO, keys, sizeof(keys));
            for (ssize_t index = 0; index < count; ++index) {
                const char key = keys[index];
                if (escapeInput == EscapeInput::Pending) {
                    if (key == '[' || key == 'O') {
                        escapeInput = EscapeInput::Sequence;
                        continue;
                    }
                    escapeInput = EscapeInput::None;
                    clearIdFilter();
                } else if (escapeInput == EscapeInput::Sequence) {
                    if (key >= 0x40 && key <= 0x7e)
                        escapeInput = EscapeInput::None;
                    continue;
                }
                if (key == '\033') {
                    // Allow arrow/function sequences to arrive over split reads;
                    // a standalone Escape clears the filter after this brief wait.
                    escapeInput = EscapeInput::Pending;
                    escapeDeadline = NetworkMapModule::Clock::now() + std::chrono::milliseconds(25);
                    continue;
                }
                if (editingIdFilter) {
                    if (key == '\n' || key == '\r') {
                        editingIdFilter = false;
                    } else if (key == '\177' || key == '\b') {
                        if (!idFilter.empty())
                            idFilter.pop_back();
                    } else if (isIdCharacter(key)) {
                        if (idFilter.size() < 8)
                            idFilter.push_back(key);
                    } else {
                        continue;
                    }
                    page = 0;
                    nextRefresh = NetworkMapModule::Clock::now();
                    continue;
                }
                switch (keys[index]) {
                case 'n':
                    page = page == std::numeric_limits<size_t>::max() ? 0 : page + 1;
                    break;
                case 'p':
                    page = page ? page - 1 : 0;
                    break;
                case 'r': page = 0; break;
                case 'g':
                    showGraph = !showGraph;
                    page = 0;
                    break;
                case 'q': isRunning = 0; break;
                case '/': editingIdFilter = true; break;
                default:
                    if (!isIdCharacter(keys[index]))
                        continue;
                    idFilter.assign(1, keys[index]);
                    editingIdFilter = true;
                    page = 0;
                    break;
                }
                nextRefresh = NetworkMapModule::Clock::now();
            }
        }
        if (descriptors[1].revents & (POLLERR | POLLHUP | POLLNVAL))
            inputOpen = false;
        if (!isRunning)
            break;
        if (descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            fprintf(stderr, "capture socket closed or reported an error\n");
            result = 1;
            break;
        }
        if (!(descriptors[0].revents & POLLIN))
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
        if (networkMap.observeCapture(buf.data(), static_cast<size_t>(n),
                                      NetworkMapModule::Clock::now(), &frame)) {
            if (printFrames) {
                recentFrames.push_back(frameText(frame, networkMap));
                while (recentFrames.size() > 2)
                    recentFrames.pop_front();
            }
        }
        // Coalesce capture bursts while keeping keyboard redraws immediate.
        if (!graphStream)
            nextRefresh = std::min(nextRefresh,
                NetworkMapModule::Clock::now() + std::chrono::milliseconds(100));
    }

    close(sock);
    if (restoreManaged(ifname)) {
        fprintf(graphStream ? stderr : stdout, "\nrestored %s to managed mode\n", ifname.c_str());
    } else {
        fprintf(stderr, "failed to restore %s to managed mode\n", ifname.c_str());
        result = 1;
    }
    return result;
}
