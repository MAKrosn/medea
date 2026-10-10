// Puts a WLAN interface into monitor mode and passively prints 802.11 frames.
// Requires root (CAP_NET_ADMIN + CAP_NET_RAW) and the `ip` and `iw` tools.
// Usage: atension_cpp <interface> [channel]
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <array>
#include <string>
#include <vector>

static volatile sig_atomic_t isRunning = 1;

static void onSignal(int) { isRunning = 0; }

struct Frame {
    uint8_t type = 0;
    uint8_t subtype = 0;
    std::array<uint8_t, 6> receiver{};
    bool hasTransmitter = false;
    std::array<uint8_t, 6> transmitter{};
    std::vector<uint8_t> bytes;
};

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
    waitpid(pid, &status, 0);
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

static void restoreManaged(const std::string &ifname)
{
    runCommand({"ip", "link", "set", ifname, "down"});
    runCommand({"iw", "dev", ifname, "set", "type", "managed"});
    runCommand({"ip", "link", "set", ifname, "up"});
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

static bool parseFrame(const uint8_t *buf, size_t len, Frame &frame)
{
    // Radiotap header: version(1) pad(1) length(2, little endian)
    if (len < 4 || buf[0] != 0)
        return false;
    size_t rt_len = buf[2] | (buf[3] << 8);
    if (rt_len > len || len - rt_len < 10)
        return false;

    const uint8_t *f = buf + rt_len;
    const size_t frameLen = len - rt_len;
    frame.type = (f[0] >> 2) & 0x3;
    frame.subtype = (f[0] >> 4) & 0xf;
    std::copy_n(f + 4, frame.receiver.size(), frame.receiver.begin());

    frame.hasTransmitter = frame.type != 1 && frameLen >= 16;
    if (frame.hasTransmitter)
        std::copy_n(f + 10, frame.transmitter.size(), frame.transmitter.begin());
    frame.bytes.assign(f, f + frameLen);
    return true;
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

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <interface> [channel]\n", argv[0]);
        return 1;
    }
    const std::string ifname = argv[1];
    const int channel = argc > 2 ? atoi(argv[2]) : 0;

    if (geteuid() != 0) {
        fprintf(stderr, "must run as root\n");
        return 1;
    }

    unsigned ifindex = if_nametoindex(ifname.c_str());
    if (!ifindex) {
        perror("if_nametoindex");
        return 1;
    }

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

    // No SA_RESTART so recv() is interrupted by Ctrl+C
    struct sigaction sa{};
    sa.sa_handler = onSignal;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    printf("listening on %s (monitor mode), Ctrl+C to stop\n", ifname.c_str());

    std::vector<uint8_t> buf(65536);
    while (isRunning) {
        ssize_t n = recv(sock, buf.data(), buf.size(), 0);
        if (n < 0)
            continue;
        Frame frame;
        if (parseFrame(buf.data(), static_cast<size_t>(n), frame))
            printFrame(frame);
    }

    close(sock);
    restoreManaged(ifname);
    printf("\nrestored %s to managed mode\n", ifname.c_str());
    return 0;
}
