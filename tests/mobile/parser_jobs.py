"""Stand-in parser jobs. They run in the parser process, which cannot see a
test's monkeypatches, so each one takes its instructions from the input bytes."""

import os
import time
from pathlib import Path


def hang(data, budget):
    """A parser stuck in a CPU loop that never checks its deadline."""
    Path(data.decode()).write_text(str(os.getpid()))
    while True:
        pass


def record_interval(data, budget):
    folder = Path(data.decode())
    started = time.time()
    time.sleep(0.5)
    (folder / f"{os.getpid()}.span").write_text(f"{started} {time.time()}")
    return os.getpid()


def allocate(data, budget):
    return len(bytearray(int(data)))


def crash(data, budget):
    os._exit(3)


def unexpected(data, budget):
    raise KeyError("boom")
