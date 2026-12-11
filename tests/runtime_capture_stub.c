#define _DEFAULT_SOURCE
#include <errno.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Test-only capture transport. Never opens a packet socket or changes an interface. */
static int capture_fd = -1;
static const uint8_t ap[6] = {2, 0, 0, 0, 0, 1};
static const uint8_t client[6] = {2, 0, 0, 0, 1, 1};
static const uint8_t probe_client[6] = {2, 0, 0, 0, 1, 2};

uid_t geteuid(void) { return 0; }

unsigned int if_nametoindex(const char *name)
{
    if (strcmp(name, "medea-test0") == 0)
        return 1;
    errno = ENODEV;
    return 0;
}

static void send_frame(int fd, int kind)
{
    uint8_t bytes[64] = {0, 0, 8, 0, 0, 0, 0, 0};
    uint8_t *mac = bytes + 8;
    size_t length = 32;
    const int established = getenv("MEDEA_TEST_ESTABLISHED") != NULL;
    if (kind == 0 && established) {
        mac[0] = 0x40; /* Broadcast probe request from an unrelated client. */
        memset(mac + 4, 0xff, 6);
        memcpy(mac + 10, probe_client, 6);
        memset(mac + 16, 0xff, 6);
        length = 26;
    } else if (kind == 0) {
        mac[0] = 0x80;
        memset(mac + 4, 0xff, 6);
        memcpy(mac + 10, ap, 6);
        memcpy(mac + 16, ap, 6);
        mac[34] = 1;
        mac[36] = 0;
        mac[37] = 3;
        memcpy(mac + 38, "lab", 3);
        length = 41;
    } else {
        mac[0] = established ? 0x88 : 8;
        mac[1] = (kind == 1 ? 1 : 2) | (established ? 0x40 : 0);
        if (established)
            length = 54; /* QoS header, opaque encrypted body and authentication tag. */
        memcpy(mac + 4, kind == 1 ? ap : client, 6);
        memcpy(mac + 10, kind == 1 ? client : ap, 6);
        memcpy(mac + 16, ap, 6);
        if (getenv("MEDEA_TEST_HEADER_ONLY"))
            length = 24;
    }
    if (write(fd, bytes, length + 8) != (ssize_t)(length + 8))
        _exit(125);
}

int socket(int domain, int type, int protocol)
{
    (void)type;
    (void)protocol;
    if (domain != AF_PACKET || capture_fd >= 0) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    int pair[2];
    if (syscall(SYS_socketpair, AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) < 0)
        return -1;
    capture_fd = pair[0];
    const int frame_count = getenv("MEDEA_TEST_BEACON_ONLY") ? 1 : 3;
    for (int kind = 0; kind < frame_count; ++kind)
        send_frame(pair[1], kind);
    close(pair[1]);
    return capture_fd;
}

int bind(int fd, const struct sockaddr *address, socklen_t length)
{
    (void)address;
    (void)length;
    if (fd == capture_fd && capture_fd >= 0)
        return 0;
    errno = EPERM;
    return -1;
}
