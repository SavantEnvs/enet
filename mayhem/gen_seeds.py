#!/usr/bin/env python3
"""Regenerate the committed seed corpora under mayhem/<target>/testsuite/.

Each seed is a sequence of records [u16 LE length][datagram], the input format of
mayhem/enet_fuzz.c. Datagrams are ENet protocol messages (big-endian fields).
Run from the repo root: python3 mayhem/gen_seeds.py
"""
import os
import struct

ACK, CONNECT, VERIFY, DISCONNECT, PING, RELIABLE, UNRELIABLE, FRAGMENT, UNSEQ, BWLIMIT, THROTTLE, UNREL_FRAG = range(1, 13)
F_ACK, F_UNSEQ = 0x80, 0x40


def cmd(num, chan, seq, body=b"", flags=F_ACK):
    return struct.pack(">BBH", num | flags, chan, seq) + body


def connect_body(connect_id=0x1234, channels=4):
    # connectID is compared as raw bytes by ENet (no byte swap); keep it little-endian like the x86 host
    return struct.pack(">HBBIIIIIIII", 0, 0xFF, 0xFF, 1400, 32768, channels, 0, 0, 5000, 2, 2) + \
        struct.pack("<I", connect_id) + struct.pack(">I", 0)


def records(*datagrams):
    return b"".join(struct.pack("<H", len(d)) + d for d in datagrams)


def mulberry(seed):
    seed = (seed + 0x6D2B79F5) & 0xFFFFFFFF
    n = seed
    n = ((n ^ (n >> 15)) * (n | 1)) & 0xFFFFFFFF
    n ^= (n + ((n ^ (n >> 7)) * (n | 61))) & 0xFFFFFFFF
    return (n ^ (n >> 14)) & 0xFFFFFFFF


def payload_cmds():
    """Commands a connected peer may send, one datagram body each."""
    return [
        cmd(RELIABLE, 0, 1, struct.pack(">H", 5) + b"hello"),
        cmd(UNRELIABLE, 1, 0, struct.pack(">HH", 1, 4) + b"unrl", flags=0),
        cmd(UNSEQ, 2, 0, struct.pack(">HH", 1, 3) + b"uns", flags=F_UNSEQ),
        cmd(FRAGMENT, 0, 2, struct.pack(">HHIIII", 2, 4, 2, 0, 8, 0) + b"frag") +
        cmd(FRAGMENT, 0, 3, struct.pack(">HHIIII", 2, 4, 2, 1, 8, 4) + b"ment"),
        cmd(UNREL_FRAG, 1, 0, struct.pack(">HHIIII", 2, 3, 2, 0, 6, 0) + b"abc", flags=0) +
        cmd(UNREL_FRAG, 1, 0, struct.pack(">HHIIII", 2, 3, 2, 1, 6, 3) + b"def", flags=0),
        cmd(PING, 0xFF, 2),
        cmd(BWLIMIT, 0xFF, 2, struct.pack(">II", 100000, 100000)),
        cmd(THROTTLE, 0xFF, 2, struct.pack(">III", 5000, 2, 2)),
        cmd(DISCONNECT, 0xFF, 2, struct.pack(">I", 0)),
    ]


def server_seeds(more_peers=False, checksum=False, compress=False):
    sent_time = 0x8000
    cks = b"\0\0\0\0" if checksum else b""
    if more_peers:
        # PEER_EXTRA (1<<13) + 11 low peer-id bits; extra byte supplies bits 11..15 -> 0xFFFF
        hello = struct.pack(">HH", sent_time | 0x2000 | 0x07FF, 0) + b"\x1f" + cks
    else:
        hello = struct.pack(">HH", sent_time | 0x0FFF, 0) + cks
    peer0 = struct.pack(">HH", sent_time, 0) + cks

    def body(c):
        if not compress:
            return peer0 + c
        out = b""
        i = 0
        while i < len(c):
            j = i
            while j < len(c) and c[j] == c[i] and j - i < 255:
                j += 1
            out += bytes([j - i, c[i]])
            i = j
        hdr = struct.unpack(">H", peer0[:2])[0] | 0x4000
        return struct.pack(">H", hdr) + peer0[2:] + out

    connect = hello + cmd(CONNECT, 0xFF, 1, connect_body())
    ack_verify = body(cmd(ACK, 0xFF, 1, struct.pack(">HH", 1, 0), flags=0))
    seeds = {"connect": records(connect), "connect_ack": records(connect, ack_verify)}
    for n, c in enumerate(payload_cmds()):
        seeds["session_%d" % n] = records(connect, ack_verify, body(c))
    seeds["all"] = records(connect, ack_verify, *[body(c) for c in payload_cmds()])
    return seeds


def client_seeds():
    connect_id = mulberry(0x454E4554)
    hdr = struct.pack(">HH", 0x8000, 0)
    verify = hdr + cmd(VERIFY, 0xFF, 1, struct.pack(">HBBIIIIIIII", 0, 0, 0, 1400, 32768, 2, 0, 0, 5000, 2, 2) +
                       struct.pack("<I", connect_id))
    ack_hello = hdr + cmd(ACK, 0, 2, struct.pack(">HH", 1, 0), flags=0)
    seeds = {"verify": records(verify), "verify_ack": records(verify, ack_hello)}
    for n, c in enumerate(payload_cmds()):
        seeds["session_%d" % n] = records(verify, ack_hello, hdr + c)
    seeds["all"] = records(verify, ack_hello, *[hdr + c for c in payload_cmds()])
    return seeds


TARGETS = {
    "enet_server": server_seeds(),
    "enet_server_checksum": server_seeds(checksum=True),
    "enet_server_compress": server_seeds(compress=True),
    "enet_server_more_peers": server_seeds(more_peers=True, checksum=True),
    "enet_client": client_seeds(),
}

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    for target, seeds in TARGETS.items():
        d = os.path.join(here, target, "testsuite")
        os.makedirs(d, exist_ok=True)
        for name, blob in seeds.items():
            with open(os.path.join(d, name + ".bin"), "wb") as f:
                f.write(blob)
