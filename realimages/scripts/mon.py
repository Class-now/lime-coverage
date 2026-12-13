#!/usr/bin/env python3
"""Send one command to the QEMU human monitor socket and wait for the next prompt."""
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/root/limevm/mon.sock")
def until_prompt():
    data = b""
    while not data.endswith(b"(qemu) "):
        chunk = s.recv(65536)
        if not chunk: break
        data += chunk
    return data
until_prompt()
s.sendall((sys.argv[1] + "\n").encode())
print(until_prompt().decode(errors="replace"))
