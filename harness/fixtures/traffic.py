#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Andrew Newton
"""The lab's paced transfers (SPEC §7.5): something for the router to count, and to hold.

`serve <port>` listens on every address of both families; the ready line is `serving on
<port>`. Each connection sends one line. `send <bits_per_sec> <secs>`: the server writes zeros
at that pace until the client has counted its seconds and gone. `take <secs>`: the server
counts what arrives for that many seconds and answers one line, what it counted.

`pull <host> <port> <bits_per_sec> <secs>` asks the server to send and counts what arrives;
`push <host> <port> <bits_per_sec> <secs>` sends at the pace and prints what the server says
it took. Either prints one line of JSON, counted by whichever end received:
`{"per_sec": [<bytes in each whole second>], "total": <their sum>}`.

Nothing here runs flat out. A sender offers its pace and no more: what it could not send
while the line held it back is not made up afterwards, so a transfer the router holds is seen
at the router's rate and one it does not hold is seen at the offered one. The receiver counts
by its own clock for exactly the seconds asked, and the sender keeps offering until the
receiver has finished, so every second counted is a whole one."""

import json
import select
import socket
import sys
import threading
import time

ZEROS = bytes(256 * 1024)
# A sender writes a slice at a time: this much of its pace, and never less than about a
# packet's worth. Whole slices, so that the wire carries full packets: a sender that wrote
# whatever it was owed whenever it looked would put a few bytes in each, and the router, which
# counts what is on the wire, would count five times what the receiver was given.
SLICE_SECS = 0.02
SLICE_LEAST = 1200
# How long anything waits for the other end beyond the seconds asked.
GRACE_SECS = 10.0


def count(sock: socket.socket, secs: int) -> dict:
    """What arrives on `sock` in each of the next `secs` seconds."""
    per_sec = [0] * secs
    start = time.monotonic()
    while True:
        left = start + secs - time.monotonic()
        if left <= 0:
            break
        sock.settimeout(left)
        try:
            data = sock.recv(256 * 1024)
        except TimeoutError:
            break
        if not data:
            break
        second = int(time.monotonic() - start)
        if second < secs:
            per_sec[second] += len(data)
    return {"per_sec": per_sec, "total": sum(per_sec)}


def offer(sock: socket.socket, bits_per_sec: int, secs: float, until_readable: bool) -> None:
    """Write zeros at the pace for at most `secs`; a peer that has gone ends it, and so does
    anything to read when `until_readable`."""
    rate = bits_per_sec / 8.0
    slice_len = min(max(int(rate * SLICE_SECS), SLICE_LEAST), len(ZEROS))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(GRACE_SECS)
    start = last = time.monotonic()
    owed = 0.0
    while True:
        now = time.monotonic()
        if now - start >= secs:
            return
        if until_readable and select.select([sock], [], [], 0)[0]:
            return
        # A bucket two slices deep: time spent blocked is not owed afterwards.
        owed = min(owed + rate * (now - last), 2.0 * slice_len)
        last = now
        if owed < slice_len:
            time.sleep((slice_len - owed) / rate)
            continue
        try:
            sock.sendall(memoryview(ZEROS)[:slice_len])
        except OSError:
            return
        owed -= slice_len


def line_from(sock: socket.socket) -> str:
    """One line, read a byte at a time so nothing after it is taken."""
    sock.settimeout(GRACE_SECS)
    line = bytearray()
    while not line.endswith(b"\n"):
        byte = sock.recv(1)
        if not byte:
            break
        line += byte
    return line.decode("ascii", "replace").strip()


def answer(sock: socket.socket) -> None:
    """One connection to the server."""
    with sock:
        try:
            words = line_from(sock).split()
            if len(words) == 3 and words[0] == "send":
                # A second more than asked: the client counts its own seconds and goes.
                offer(sock, int(words[1]), int(words[2]) + 1.0, False)
            elif len(words) == 2 and words[0] == "take":
                counted = count(sock, int(words[1]))
                sock.settimeout(GRACE_SECS)
                sock.sendall((json.dumps(counted) + "\n").encode("ascii"))
        except (OSError, ValueError):
            pass


def serve(port: int) -> int:
    with socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True) as server:
        print(f"serving on {port}", flush=True)
        while True:
            sock, _ = server.accept()
            threading.Thread(target=answer, args=(sock,), daemon=True).start()


def pull(host: str, port: int, bits_per_sec: int, secs: int) -> int:
    with socket.create_connection((host, port), timeout=GRACE_SECS) as sock:
        sock.sendall(f"send {bits_per_sec} {secs}\n".encode("ascii"))
        print(json.dumps(count(sock, secs)), flush=True)
    return 0


def push(host: str, port: int, bits_per_sec: int, secs: int) -> int:
    with socket.create_connection((host, port), timeout=GRACE_SECS) as sock:
        sock.sendall(f"take {secs}\n".encode("ascii"))
        offer(sock, bits_per_sec, secs + GRACE_SECS, True)
        counted = line_from(sock)
    if not counted.startswith("{"):
        print(f"the server did not say what it took: {counted!r}", file=sys.stderr)
        return 1
    print(counted, flush=True)
    return 0


def main() -> int:
    words = sys.argv[1:]
    if len(words) == 2 and words[0] == "serve":
        return serve(int(words[1]))
    if len(words) == 5 and words[0] in ("pull", "push"):
        mode = pull if words[0] == "pull" else push
        return mode(words[1], int(words[2]), int(words[3]), int(words[4]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
