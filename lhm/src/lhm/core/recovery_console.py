import os
import re
import sys


def is_local_recovery_console() -> bool:
    # A PTY cannot prove physical/out-of-band access (or absence of SSH).
    # For acknowledgement, accept only the Linux console/VT/serial devices,
    # not an arbitrary SSH or local-emulator pseudoterminal.
    if any(os.environ.get(name) for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        return False
    try:
        fd = sys.stdin.fileno()
        if os.tcgetpgrp(fd) != os.getpgrp():
            return False
        path = os.ttyname(fd)
    except (OSError, ValueError):
        return False
    return bool(re.fullmatch(r"/dev/(?:console|tty(?:S|AMA|USB)?[0-9]+|hvc[0-9]+)", path))
