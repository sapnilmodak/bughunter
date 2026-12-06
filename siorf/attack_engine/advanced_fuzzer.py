"""
Mutation engine for the mutation corpus workbench.

Generates byte-level mutations of seed inputs, reproducibly for a given RNG seed. It only
transforms bytes in memory: it sends nothing to any target, runs no commands, touches no files and
has no coverage feedback (it is not AFL or libFuzzer). Users export the corpus and feed it to
their own tools.

Bounds and de-duplication come from siorf.core.limitless_engine.MutationSession.
"""

import random
import re
from typing import Iterator, List, Optional, Sequence, Tuple

from siorf.core.limitless_engine import HARD_MAX_ITEM_BYTES, MutationSession

# Neutral boundary/delimiter tokens. Deliberately no exploit strings.
BOUNDARY_TOKENS: Tuple[bytes, ...] = (
    b"\x00", b"\xff\xff\xff\xff", b"%s%n%x", b"'", b'"', b"\\", b"<", b">", b"{", b"}",
    b"[", b"]", b"../", b"\r\n", b";", b"|", b"&", b"=", b"%00", b"-1", b"0",
    b"2147483647", b"-2147483648", b"4294967296", b"NaN", b"A" * 64, b"A" * 1024,
)

INTERESTING_INTEGERS: Tuple[int, ...] = (
    -2147483648, -32769, -32768, -129, -128, -1, 0, 1, 16, 32, 64, 100, 127, 128, 255, 256,
    512, 1000, 1024, 4096, 32767, 32768, 65535, 65536, 2147483647, 4294967295, 4294967296,
)

ARITHMETIC_DELTAS: Tuple[int, ...] = (1, -1, 2, -2, 16, -16, 256, -256)

_ASCII_INTEGER = re.compile(rb"\d{1,18}")


def _bit_flip(data: bytes, rng: random.Random, tokens: Sequence[bytes], other: bytes) -> bytes:
    out = bytearray(data)
    index = rng.randrange(len(out))
    out[index] ^= 1 << rng.randrange(8)
    return bytes(out)


def _byte_flip(data: bytes, rng: random.Random, tokens: Sequence[bytes], other: bytes) -> bytes:
    out = bytearray(data)
    start = rng.randrange(len(out))
    for index in range(start, min(len(out), start + rng.choice((1, 2, 4)))):
        out[index] ^= 0xFF
    return bytes(out)


def _replace_ascii_integer(data: bytes, rng: random.Random, transform) -> Optional[bytes]:
    matches = list(_ASCII_INTEGER.finditer(data))
    if not matches:
        return None
    match = rng.choice(matches)
    value = transform(int(match.group()))
    return data[:match.start()] + str(value).encode("ascii") + data[match.end():]


def _arithmetic(data: bytes, rng: random.Random, tokens: Sequence[bytes], other: bytes) -> bytes:
    delta = rng.choice(ARITHMETIC_DELTAS)
    replaced = _replace_ascii_integer(data, rng, lambda value: value + delta)
    if replaced is not None:
        return replaced
    out = bytearray(data)
    index = rng.randrange(len(out))
    out[index] = (out[index] + delta) % 256
    return bytes(out)


def _interesting_values(data: bytes, rng: random.Random, tokens: Sequence[bytes], other: bytes) -> bytes:
    value = rng.choice(INTERESTING_INTEGERS)
    replaced = _replace_ascii_integer(data, rng, lambda _: value)
    if replaced is not None:
        return replaced
    width = 1 if -128 <= value <= 255 else 2 if -32768 <= value <= 65535 else 4
    packed = (value % (1 << (8 * width))).to_bytes(width, rng.choice(("little", "big")))
    index = rng.randrange(len(data))
    return data[:index] + packed + data[index + width:]


def _dictionary(data: bytes, rng: random.Random, tokens: Sequence[bytes], other: bytes) -> bytes:
    token = rng.choice(tokens)
    index = rng.randrange(len(data) + 1)
    overwrite = len(token) if rng.random() < 0.5 else 0
    return data[:index] + token + data[index + overwrite:]


def _block(data: bytes, rng: random.Random, tokens: Sequence[bytes], other: bytes) -> bytes:
    """Delete, duplicate or truncate a block."""
    start = rng.randrange(len(data))
    end = rng.randrange(start, len(data)) + 1
    action = rng.choice(("delete", "duplicate", "truncate"))
    if action == "delete":
        return data[:start] + data[end:]
    if action == "duplicate":
        return data[:end] + data[start:end] * rng.choice((1, 2, 8)) + data[end:]
    return data[:end]


def _splice(data: bytes, rng: random.Random, tokens: Sequence[bytes], other: bytes) -> bytes:
    """Join the head of one seed to the tail of another."""
    return data[:rng.randrange(len(data) + 1)] + other[rng.randrange(len(other) + 1):]


_SINGLE_OPERATORS = {
    "bit_flip": _bit_flip,
    "byte_flip": _byte_flip,
    "arithmetic": _arithmetic,
    "interesting_values": _interesting_values,
    "dictionary": _dictionary,
    "block": _block,
    "splice": _splice,
}

OPERATORS: Tuple[str, ...] = tuple(_SINGLE_OPERATORS) + ("havoc",)


class AdvancedFuzzer:
    """Seeded mutation generator. Same seeds, operators, dictionary and rng_seed give the same output order."""

    def __init__(
        self,
        seeds: Sequence[bytes],
        operators: Optional[Sequence[str]] = None,
        dictionary: Optional[Sequence[bytes]] = None,
        rng_seed: int = 0,
        max_item_bytes: int = HARD_MAX_ITEM_BYTES,
    ):
        self.seeds: List[bytes] = [seed for seed in seeds if seed]
        if not self.seeds:
            raise ValueError("at least one non-empty seed is required")
        chosen = list(dict.fromkeys(operators)) if operators else list(OPERATORS)
        unknown = [name for name in chosen if name not in OPERATORS]
        if unknown:
            raise ValueError(f"unknown mutation operator(s): {', '.join(unknown)}")
        self.operators = chosen
        self.tokens: Tuple[bytes, ...] = BOUNDARY_TOKENS + tuple(t for t in (dictionary or ()) if t)
        self.rng_seed = rng_seed
        self.max_item_bytes = min(max_item_bytes, HARD_MAX_ITEM_BYTES)

    def _apply(self, name: str, data: bytes, rng: random.Random) -> bytes:
        other = rng.choice(self.seeds)
        if name != "havoc":
            return _SINGLE_OPERATORS[name](data, rng, self.tokens, other)
        for _ in range(rng.randint(2, 6)):
            if not data:
                break
            step = rng.choice(tuple(_SINGLE_OPERATORS))
            data = _SINGLE_OPERATORS[step](data, rng, self.tokens, other)[: self.max_item_bytes]
        return data

    def candidates(self) -> Iterator[Tuple[bytes, str, int]]:
        """Endless stream of (mutation, operator, seed index); consume it through a MutationSession."""
        rng = random.Random(self.rng_seed)
        step = 0
        while True:
            seed_index = step % len(self.seeds)
            operator = self.operators[(step // len(self.seeds)) % len(self.operators)]
            yield self._apply(operator, self.seeds[seed_index], rng), operator, seed_index
            step += 1

    def generate(self, session: MutationSession) -> List[Tuple[bytes, str, int]]:
        """Run until the session reaches one of its bounds. Seeds are never reported as new mutations."""
        for seed in self.seeds:
            session.remember(session.digest(seed))
        return session.run(self.candidates())
