"""``python -I -m sandbox_runner.confine CMD ...``: confine this process, then exec the job command."""

from __future__ import annotations

import os
import resource
import sys

from .isolation import landlock_abi, landlock_confine


def main(argv: list) -> None:
    if not argv:
        raise SystemExit("no command")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:  # under memory pressure the kernel kills the job before the supervisor
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("1000")
    except OSError:
        pass
    if landlock_abi() and not landlock_confine():
        raise SystemExit("Landlock is available but could not be applied; refusing to run the job")
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    main(sys.argv[1:])
