"""Runs a program in a terminal of its own and types into it, for e2e/lib/signing-tool.ts.

The signing tool refuses to run without a terminal (SI-50), so a test has to give it one. This reads one
JSON object from standard input: {"argv": [...], "steps": [{"until": "...", "type": "..."}], "seconds": n}.
Each step waits until its text has been printed since the last one, and then types. It prints one JSON
object: what the terminal showed, the program's exit code, and how many steps were done.

Standard library only, and only for macOS and Linux: a Windows console is tested on a Windows machine.
"""

import fcntl
import json
import os
import pty
import select
import struct
import sys
import termios
import time


def main() -> None:
    task = json.load(sys.stdin)
    child, terminal = pty.fork()
    if child == 0:
        os.execv(task["argv"][0], task["argv"])
    # 40 lines of 120 columns: what a Windows console opens with, but higher.
    fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    ends = time.monotonic() + task["seconds"]
    shown = b""
    seen = 0
    done = 0
    while time.monotonic() < ends:
        ready, _, _ = select.select([terminal], [], [], 0.1)
        if ready:
            try:
                piece = os.read(terminal, 65536)
            except OSError:  # Linux: the program has closed the terminal.
                break
            if not piece:
                break
            shown += piece
        while done < len(task["steps"]):
            step = task["steps"][done]
            at = shown.find(step["until"].encode(), seen)
            if at < 0:
                break
            seen = at + len(step["until"].encode())
            os.write(terminal, step["type"].encode())
            done += 1
    else:
        os.kill(child, 9)
    _, status = os.waitpid(child, 0)
    json.dump(
        {"shown": shown.decode("utf-8", "replace"), "code": os.waitstatus_to_exitcode(status), "steps": done},
        sys.stdout,
    )


main()
