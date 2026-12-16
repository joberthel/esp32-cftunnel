/*
 * Pins the mbedTLS behaviour cftunnel relies on: on a blocking socket an SO_SNDTIMEO expiry comes back from
 * mbedtls_net_send() as MBEDTLS_ERR_NET_SEND_FAILED with errno EAGAIN/EWOULDBLOCK (not WANT_WRITE), so send_cb has to look
 * at errno. If a future mbedTLS maps it differently this test fails and the mapping in send_cb needs a second look.
 */
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>

#include "check.h"

int main(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct timeval tv = {0, 200000};
    CHECK(setsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0);
    mbedtls_net_context c = {.fd = sv[0]};
    static unsigned char b[65536];
    int r = 0;
    for (int i = 0; i < 10000; i++) { /* the peer never reads: the socket buffer fills up and the send times out */
        r = mbedtls_net_send(&c, b, sizeof b);
        if (r < 0) break;
    }
    int e = errno;
    printf("rc=-0x%04x errno=%d\n", -r, e);
    CHECK(r == MBEDTLS_ERR_NET_SEND_FAILED);
    CHECK(e == EAGAIN || e == EWOULDBLOCK);
    return 0;
}
