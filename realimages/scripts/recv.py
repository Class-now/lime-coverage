#!/usr/bin/env python3
"""Receive a LiME tcp stream from 127.0.0.1:PORT into OUT, optionally stopping after LIMIT bytes.
usage: recv.py OUT [LIMIT]   (retries until the guest-side LiME listener accepts)"""
import socket, sys, time
out = sys.argv[1]; limit = int(sys.argv[2]) if len(sys.argv) > 2 else None
port = 4444
deadline = time.time() + 300
while True:
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    first = s.recv(1 << 16)
    if first:
        break
    s.close()
    if time.time() > deadline:
        sys.exit("no data from LiME listener")
    time.sleep(1)
got = 0
with open(out, "wb") as f:
    buf = first
    while buf:
        if limit is not None and got + len(buf) >= limit:
            f.write(buf[: limit - got]); got = limit
            break
        f.write(buf); got += len(buf)
        buf = s.recv(1 << 20)
s.close()
print(f"{out}: {got} bytes", flush=True)
