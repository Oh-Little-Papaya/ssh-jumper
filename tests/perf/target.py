"""Forced command for the throwaway loopback sshd. No shell or user-supplied paths."""
import hashlib
from pathlib import Path
import shutil
import sys

source, sink = sys.stdin.buffer, sys.stdout.buffer
file = Path(__file__).with_name("data.bin")
sink.write(b"PERF_READY\n")
sink.flush()
command = source.readline(64).split()
if command[0] == b"PUT":
    remaining = int(command[1])
    if not 0 < remaining <= 1024**3:
        sys.exit(2)
    digest = hashlib.sha256()
    with file.open("wb") as out:
        while remaining:
            block = source.read(min(remaining, 262144))
            if not block:
                sys.exit(3)
            out.write(block)
            digest.update(block)
            remaining -= len(block)
    sink.write(digest.hexdigest().encode())
elif command == [b"GET"]:
    with file.open("rb") as inp:
        shutil.copyfileobj(inp, sink, 262144)
else:
    sys.exit(4)
