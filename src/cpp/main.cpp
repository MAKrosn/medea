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

#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

static volatile sig_atomic_t g_running = 1;

static void on_signal(int) { g_running = 0; }

static bool run(const std::vector<std::string> &args)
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

static bool set_monitor(const std::string &ifname, int channel)
{
    if (!run({"ip", "link", "set", ifname, "down"}) ||
        !run({"iw", "dev", ifname, "set", "type", "monitor"}) ||
        !run({"ip", "link", "set", ifname, "up"}))
        return false;
    return channel <= 0 ||
           run({"iw", "dev", ifname, "set", "channel", std::to_string(channel)});
}

static void restore_managed(const std::string &ifname)
{
    run({"ip", "link", "set", ifname, "down"});
    run({"iw", "dev", ifname, "set", "type", "managed"});
    run({"ip", "link", "set", ifname, "up"});
}

static const char *type_name(unsigned type)
{
    switch (type) {
    case 0: return "mgmt";
    case 1: return "ctrl";
    case 2: return "data";
    default: return "ext";
    }
}

static void print_mac(const uint8_t *m)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void handle_frame(const uint8_t *buf, ssize_t len)
{
    // Radiotap header: version(1) pad(1) length(2, little endian)
    if (len < 4 || buf[0] != 0)
        return;
    size_t rt_len = buf[2] | (buf[3] << 8);
    if (rt_len + 10 > static_cast<size_t>(len))
        return;

    const uint8_t *f = buf + rt_len;
    unsigned type = (f[0] >> 2) & 0x3;
    unsigned subtype = (f[0] >> 4) & 0xf;

    printf("%-4s sub=%-2u len=%-5zd ra=", type_name(type), subtype,
           len - static_cast<ssize_t>(rt_len));
    print_mac(f + 4);
    if (static_cast<size_t>(len) >= rt_len + 16) {
        printf(" ta=");
        print_mac(f + 10);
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

    if (!set_monitor(ifname, channel)) {
        fprintf(stderr, "failed to enable monitor mode on %s\n", ifname.c_str());
        restore_managed(ifname);
        return 1;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket");
        restore_managed(ifname);
        return 1;
    }

    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = static_cast<int>(ifindex);
    if (bind(sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        perror("bind");
        close(sock);
        restore_managed(ifname);
        return 1;
    }

    // No SA_RESTART so recv() is interrupted by Ctrl+C
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    printf("listening on %s (monitor mode), Ctrl+C to stop\n", ifname.c_str());

    std::vector<uint8_t> buf(65536);
    while (g_running) {
        ssize_t n = recv(sock, buf.data(), buf.size(), 0);
        if (n < 0)
            continue;
        handle_frame(buf.data(), n);
    }

    close(sock);
    restore_managed(ifname);
    printf("\nrestored %s to managed mode\n", ifname.c_str());
    return 0;
}
