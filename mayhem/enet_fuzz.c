/*
 * mayhem/enet_fuzz.c — libFuzzer harness for ENet's datagram parser.
 *
 * ENet reads untrusted data in exactly one place: UDP datagrams that
 * enet_host_service() receives (enet_protocol_receive_incoming_commands ->
 * enet_protocol_handle_incoming_commands -> the per-command handlers).
 *
 * The input is a sequence of records  [u16 little-endian length][datagram bytes].
 * Each record is delivered as one datagram from a fixed peer address
 * (127.0.0.1:40000), and the host is serviced until it reports no more events.
 * Delivery mocks the socket at the libc boundary: the build links with
 * -Wl,--wrap=recvmsg,--wrap=sendmsg, so enet_socket_receive()/enet_socket_send()
 * (unmodified upstream code) read datagrams from the fuzz input and their
 * replies are discarded. The host's real socket is still created and bound.
 *
 * Compile-time modes (one binary per mode, see mayhem/build.sh):
 *   (default)            server host, 8 peers, 4 channels
 *   ENET_FUZZ_CHECKSUM   + host->checksum set (public ENetChecksumCallback API);
 *                        the callback returns 0, so a zero checksum field verifies
 *   ENET_FUZZ_COMPRESS   + enet_host_compress() with a small run-length codec
 *                        (ENet ships no compressor; the application supplies one)
 *   ENET_FUZZ_CLIENT     client host that enet_host_connect()s to the fake peer;
 *                        the datagrams are the (malicious) server's replies.
 *                        host->randomSeed is fixed so the connectID is reproducible.
 *   ENET_USE_MORE_PEERS  upstream's compile-time option (different header layout)
 *
 * State: enet_initialize() runs once; every input creates and destroys its own
 * host, so each input's result depends only on that input (apart from ENet's
 * wall-clock timer, which only matters for retransmit/timeout scheduling).
 */
#define ENET_IMPLEMENTATION
#include "enet.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define FUZZ_PEER_PORT 40000

/* ---- socket mock (libc boundary) ------------------------------------------ */

static const uint8_t *pending_data;
static size_t pending_len;
static int pending_ready;

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags) {
    size_t cap, n;
    (void) fd; (void) flags;

    if (!pending_ready || msg->msg_iovlen < 1) {
        errno = EWOULDBLOCK;
        return -1;
    }
    pending_ready = 0;

    cap = msg->msg_iov[0].iov_len;
    n = pending_len < cap ? pending_len : cap;
    if (n > 0) {
        memcpy(msg->msg_iov[0].iov_base, pending_data, n);
    }
    msg->msg_flags = pending_len > cap ? MSG_TRUNC : 0;

    if (msg->msg_name != NULL) {
#ifdef ENET_IPV4_ONLY
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(FUZZ_PEER_PORT);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#else
        struct sockaddr_in6 sin;
        memset(&sin, 0, sizeof sin);
        sin.sin6_family = AF_INET6;
        sin.sin6_port = htons(FUZZ_PEER_PORT);
        sin.sin6_addr.s6_addr[10] = 0xFF;
        sin.sin6_addr.s6_addr[11] = 0xFF;
        sin.sin6_addr.s6_addr[12] = 127;
        sin.sin6_addr.s6_addr[15] = 1;
#endif
        if (msg->msg_namelen > sizeof sin) {
            msg->msg_namelen = sizeof sin;
        }
        memcpy(msg->msg_name, &sin, msg->msg_namelen);
    }
    return (ssize_t) n;
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags) {
    size_t i, total = 0;
    (void) fd; (void) flags;
    for (i = 0; i < msg->msg_iovlen; ++i) {
        total += msg->msg_iov[i].iov_len;
    }
    return (ssize_t) total;
}

/* ---- optional application callbacks --------------------------------------- */

#ifdef ENET_FUZZ_CHECKSUM
static enet_uint32 ENET_CALLBACK fuzz_checksum(const ENetBuffer *buffers, size_t bufferCount) {
    (void) buffers; (void) bufferCount;
    return 0;
}
#endif

#ifdef ENET_FUZZ_COMPRESS
/* Run-length codec: a stream of (count, byte) pairs, count 1..255. */
static size_t ENET_CALLBACK rle_compress(void *context, const ENetBuffer *inBuffers, size_t inBufferCount,
                                         size_t inLimit, enet_uint8 *outData, size_t outLimit) {
    size_t out = 0, b, i;
    int have = 0;
    enet_uint8 cur = 0, run = 0;
    (void) context; (void) inLimit;

    for (b = 0; b < inBufferCount; ++b) {
        const enet_uint8 *p = (const enet_uint8 *) inBuffers[b].data;
        for (i = 0; i < inBuffers[b].dataLength; ++i) {
            if (have && p[i] == cur && run < 255) {
                ++run;
                continue;
            }
            if (have) {
                if (out + 2 > outLimit) return 0;
                outData[out++] = run;
                outData[out++] = cur;
            }
            cur = p[i];
            run = 1;
            have = 1;
        }
    }
    if (have) {
        if (out + 2 > outLimit) return 0;
        outData[out++] = run;
        outData[out++] = cur;
    }
    return out;
}

static size_t ENET_CALLBACK rle_decompress(void *context, const enet_uint8 *inData, size_t inLimit,
                                           enet_uint8 *outData, size_t outLimit) {
    size_t in = 0, out = 0;
    (void) context;

    while (in + 2 <= inLimit) {
        size_t run = inData[in];
        enet_uint8 v = inData[in + 1];
        in += 2;
        if (run == 0 || run > outLimit - out) return 0;
        memset(outData + out, v, run);
        out += run;
    }
    return in == inLimit ? out : 0;
}

static int rle_context;
#endif

/* ---- driver --------------------------------------------------------------- */

static void drain(ENetHost *host) {
    ENetEvent event;

    while (enet_host_service(host, &event, 0) > 0) {
        switch (event.type) {
            case ENET_EVENT_TYPE_CONNECT: {
                /* Exercise the outgoing reliable path and its acknowledgements. */
                ENetPacket *p = enet_packet_create("hello", 5, ENET_PACKET_FLAG_RELIABLE);
                if (p != NULL && enet_peer_send(event.peer, 0, p) < 0) {
                    enet_packet_destroy(p);
                }
                break;
            }
            case ENET_EVENT_TYPE_RECEIVE: {
                /* Echo the payload back on the same channel, as a typical server does. */
                ENetPacket *p = enet_packet_create(event.packet->data, event.packet->dataLength,
                                                   event.packet->flags & ENET_PACKET_FLAG_RELIABLE);
                if (p != NULL && enet_peer_send(event.peer, event.channelID, p) < 0) {
                    enet_packet_destroy(p);
                }
                enet_packet_destroy(event.packet);
                break;
            }
            default:
                break;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int initialized;
    ENetHost *host;
    ENetAddress peerAddress;
    size_t i = 0;

    if (!initialized) {
        if (enet_initialize() != 0) {
            return 0;
        }
        initialized = 1;
    }

    /* The address __wrap_recvmsg reports, in the v4-mapped form ENet stores
     * (enet_address_set_host_ip parses IPv6 text only). */
    memset(&peerAddress, 0, sizeof peerAddress);
#ifdef ENET_IPV4_ONLY
    enet_address_set_host_ip(&peerAddress, "127.0.0.1");
#else
    enet_address_set_host_ip(&peerAddress, "::ffff:127.0.0.1");
#endif
    peerAddress.port = FUZZ_PEER_PORT;

#ifdef ENET_FUZZ_CLIENT
    host = enet_host_create(NULL, 1, 2, 0, 0);
    if (host == NULL) {
        return 0;
    }
    host->randomSeed = 0x454E4554u; /* fixed, so connectID is the same every run */
#else
    {
        ENetAddress bindAddress;
        memset(&bindAddress, 0, sizeof bindAddress); /* ENET_HOST_ANY, ephemeral port */
        host = enet_host_create(&bindAddress, 8, 4, 0, 0);
        if (host == NULL) {
            return 0;
        }
    }
#endif

#ifdef ENET_FUZZ_CHECKSUM
    host->checksum = fuzz_checksum;
#endif
#ifdef ENET_FUZZ_COMPRESS
    {
        ENetCompressor compressor;
        compressor.context = &rle_context;
        compressor.compress = rle_compress;
        compressor.decompress = rle_decompress;
        compressor.destroy = NULL;
        enet_host_compress(host, &compressor);
    }
#endif

#ifdef ENET_FUZZ_CLIENT
    if (enet_host_connect(host, &peerAddress, 2, 0) == NULL) {
        enet_host_destroy(host);
        return 0;
    }
    drain(host); /* sends the CONNECT */
#endif

    while (i + 2 <= size) {
        size_t len = (size_t) data[i] | ((size_t) data[i + 1] << 8);
        i += 2;
        if (len > size - i) {
            len = size - i;
        }
        pending_data = data + i;
        pending_len = len;
        pending_ready = 1;
        i += len;
        drain(host);
        pending_ready = 0;
    }

    enet_host_flush(host);
    enet_host_destroy(host);
    return 0;
}
