"""
Mutation Engine - Advanced AFL-Style Binary Fuzzing

Implements multiple professional mutation strategies for binary fuzzing:
- Random: Single/multi-byte flips
- Guided: Interesting value injection + block operations
- Coverage: Havoc mode combining multiple strategies

Based on AFL/libFuzzer mutation strategies for maximum crash detection coverage.
"""

from typing import List, Dict, Any, Optional, Tuple
import random
import struct
import copy

from siorf.utils.logger import Logger


# Interesting integer boundary values — most likely to trigger overflow/underflow bugs
INTERESTING_8 = [0, 1, 0x7f, 0x80, 0xff, -1, -128, 127]
INTERESTING_16 = [0, 1, 0x7fff, 0x8000, 0xffff, -1, -32768, 32767, 256, 512, 1024]
INTERESTING_32 = [
    0, 1, -1, 0x7fffffff, 0x80000000, 0xffffffff,
    0x40000000, 0x100000000 - 1, 65535, 65536, 100, 1000,
]
INTERESTING_64 = [
    0, 1, -1,
    0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff,
    0x7fffffff00000000, 0x0000000100000000,
]


class MutationEngine:
    """
    Advanced mutation engine for binary fuzzing.

    Implements AFL/libFuzzer-style mutations including:
    - Bit flips, byte flips, byte arithmetic
    - Interesting value substitution (boundary integers)
    - Block duplication, deletion, insertion
    - Splicing (combining parts of two inputs)
    - Havoc mode (random combination of all strategies)
    """

    def __init__(self, strategy: str = "random"):
        """
        Initialize mutation engine.

        Args:
            strategy: Mutation strategy ("random", "guided", "coverage", "havoc")
        """
        self.strategy = strategy
        self.logger = Logger.get_logger(__name__)
        self._interesting_inputs: List[bytes] = []  # Corpus of interesting inputs
        self._coverage_feedback: Dict[int, int] = {}  # address -> hit count
        # Seed corpus for edge-frequency-guided scheduling: each entry is the
        # bytes that produced it plus the rarest edge-hit-count it covered at
        # the time it was recorded (lower = touched less-explored code, so it
        # is a higher-value seed to keep mutating from — the classic AFL
        # "favored seed" idea). This is an emulation-trace approximation of
        # edge coverage (see record_seed_coverage docstring), not real
        # compiler-instrumented basic-block coverage.
        self._seed_corpus: List[Tuple[bytes, int]] = []

    # ─── Public API ──────────────────────────────────────────────────────────

    def mutate(self, data: bytes) -> bytes:
        """
        Mutate data using the configured strategy.

        Args:
            data: Input bytes to mutate

        Returns:
            Mutated bytes
        """
        if not data:
            return data

        if self.strategy == "random":
            return self._random_mutate(data)
        elif self.strategy == "guided":
            return self._guided_mutate(data)
        elif self.strategy == "coverage":
            return self._coverage_mutate(data)
        elif self.strategy == "havoc":
            return self._havoc_mutate(data)
        else:
            return self._random_mutate(data)

    def mutate_batch(self, data: bytes, count: int = 10) -> List[bytes]:
        """
        Generate multiple mutations of input.

        Args:
            data: Source data
            count: Number of mutations to generate

        Returns:
            List of mutated byte strings
        """
        results = []
        for _ in range(count):
            results.append(self.mutate(data))
        return results

    def add_interesting_input(self, data: bytes) -> None:
        """Add interesting input to the corpus for guided mutation."""
        if data not in self._interesting_inputs:
            self._interesting_inputs.append(data)
            if len(self._interesting_inputs) > 1000:
                self._interesting_inputs = self._interesting_inputs[-1000:]

    def update_coverage(self, coverage: Dict[int, int]) -> None:
        """Update coverage feedback for coverage-guided mutation."""
        self._coverage_feedback.update(coverage)

    def record_seed_coverage(self, data: bytes, addresses_hit: List[int]) -> None:
        """
        Record that mutating to `data` caused execution to hit `addresses_hit`
        (the Unicorn emulator's per-instruction address trace for that run —
        an emulation-trace approximation of edge coverage, not real
        compiler-instrumented basic-block coverage).

        Global hit counts for each address are bumped, and `data` is added to
        the seed corpus tagged with the hit count of the *rarest* address it
        touched. A low rarest-hit-count means this seed is currently the (or
        one of the) only inputs reaching that code, which is exactly the
        seed AFL-style "favored seed" scheduling prioritizes for further
        mutation, since it's most likely to still be exploring new ground.
        """
        if not addresses_hit:
            return
        for addr in addresses_hit:
            self._coverage_feedback[addr] = self._coverage_feedback.get(addr, 0) + 1
        rarest_hit_count = min(self._coverage_feedback[addr] for addr in addresses_hit)
        self._seed_corpus.append((data, rarest_hit_count))
        if len(self._seed_corpus) > 500:
            # Keep the corpus bounded; drop the least favored (highest hit-count) seeds first.
            self._seed_corpus.sort(key=lambda entry: entry[1])
            self._seed_corpus = self._seed_corpus[:500]

    def seed_corpus_size(self) -> int:
        """Number of seeds currently recorded for coverage-guided scheduling."""
        return len(self._seed_corpus)

    def select_seed(self, fallback: bytes) -> bytes:
        """
        Pick the next input to mutate from, favoring seeds that hit the
        rarest (least-explored) edges — this is what makes fuzzing
        "coverage-guided" instead of always re-mutating the same static
        starting input: over time, iterations are spent on the inputs most
        likely to reach new code, not repeatedly on already-well-covered ones.

        Falls back to `fallback` (the original code section) until the
        corpus has any recorded seeds.
        """
        if not self._seed_corpus:
            return fallback
        self._seed_corpus.sort(key=lambda entry: entry[1])
        favored_pool = self._seed_corpus[:max(1, len(self._seed_corpus) // 10)]
        return random.choice(favored_pool)[0]

    # ─── Mutation Strategies ─────────────────────────────────────────────────

    def _random_mutate(self, data: bytes) -> bytes:
        """
        Random mutation: Choose 1–3 random mutation operators.
        """
        mutated = bytearray(data)
        ops = random.randint(1, 3)
        for _ in range(ops):
            op = random.randint(0, 4)
            if op == 0:
                mutated = self._bit_flip(mutated)
            elif op == 1:
                mutated = self._byte_flip(mutated)
            elif op == 2:
                mutated = self._byte_arith(mutated)
            elif op == 3:
                mutated = self._insert_interesting_value(mutated)
            else:
                mutated = self._random_block_replace(mutated)
        return bytes(mutated)

    def _guided_mutate(self, data: bytes) -> bytes:
        """
        Guided mutation: Focuses on interesting byte positions and values.
        More likely to inject boundary/interesting values at structured offsets.
        """
        mutated = bytearray(data)

        # Choose mutation based on likely impact
        choice = random.random()
        if choice < 0.3:
            # Block duplicate or delete
            mutated = self._block_dup_or_del(mutated)
        elif choice < 0.6:
            # Inject interesting 32-bit value at a random aligned position
            mutated = self._inject_interesting_32(mutated)
        elif choice < 0.8:
            # Splice from corpus if available
            if self._interesting_inputs:
                donor = random.choice(self._interesting_inputs)
                mutated = self._splice(mutated, bytearray(donor))
            else:
                mutated = self._byte_arith(mutated)
        else:
            # Multi-position byte flip
            for _ in range(random.randint(2, 8)):
                mutated = self._bit_flip(mutated)

        return bytes(mutated)

    def _coverage_mutate(self, data: bytes) -> bytes:
        """
        Coverage-guided (havoc) mutation: Maximizes chance of new coverage.
        Applies a random number of back-to-back mutations similar to AFL havoc.
        """
        return self._havoc_mutate(data)

    def _havoc_mutate(self, data: bytes) -> bytes:
        """
        Havoc mode: Applies 4–32 random operators in sequence.
        Mirrors AFL's havoc stage for maximum exploration.
        """
        mutated = bytearray(data)
        num_ops = random.randint(4, 32)
        operators = [
            self._bit_flip,
            self._byte_flip,
            self._byte_arith,
            self._insert_interesting_value,
            self._random_block_replace,
            self._block_dup_or_del,
            self._inject_interesting_32,
            self._inject_interesting_8,
            self._overwrite_with_random,
            self._insert_random_bytes,
            self._delete_random_bytes,
        ]
        for _ in range(num_ops):
            op = random.choice(operators)
            mutated = op(mutated)
        return bytes(mutated)

    # ─── Primitive Operators ─────────────────────────────────────────────────

    def _bit_flip(self, data: bytearray) -> bytearray:
        """Flip a random bit."""
        if not data:
            return data
        idx = random.randint(0, len(data) - 1)
        bit = random.randint(0, 7)
        data[idx] ^= (1 << bit)
        return data

    def _byte_flip(self, data: bytearray) -> bytearray:
        """XOR random byte with 0xff."""
        if not data:
            return data
        idx = random.randint(0, len(data) - 1)
        data[idx] ^= 0xff
        return data

    def _byte_arith(self, data: bytearray) -> bytearray:
        """Add or subtract a small value from a random byte."""
        if not data:
            return data
        idx = random.randint(0, len(data) - 1)
        delta = random.randint(1, 35)
        if random.random() < 0.5:
            data[idx] = (data[idx] + delta) & 0xff
        else:
            data[idx] = (data[idx] - delta) & 0xff
        return data

    def _insert_interesting_value(self, data: bytearray) -> bytearray:
        """Replace 1-8 bytes with an interesting boundary value."""
        if len(data) < 4:
            return data
        size = random.choice([1, 2, 4, 8])
        if size > len(data):
            size = 1

        idx = random.randint(0, len(data) - size)

        if size == 1:
            val = random.choice(INTERESTING_8)
            data[idx] = val & 0xff
        elif size == 2:
            val = random.choice(INTERESTING_16)
            endian = random.choice(["little", "big"])
            packed = struct.pack(f"{'<' if endian == 'little' else '>'}H", val & 0xffff)
            data[idx:idx+2] = packed
        elif size == 4:
            val = random.choice(INTERESTING_32)
            endian = random.choice(["little", "big"])
            packed = struct.pack(f"{'<' if endian == 'little' else '>'}I", val & 0xffffffff)
            data[idx:idx+4] = packed
        elif size == 8 and len(data) >= idx + 8:
            val = random.choice(INTERESTING_64)
            endian = random.choice(["little", "big"])
            packed = struct.pack(f"{'<' if endian == 'little' else '>'}Q", val & 0xffffffffffffffff)
            data[idx:idx+8] = packed

        return data

    def _inject_interesting_8(self, data: bytearray) -> bytearray:
        """Inject interesting 8-bit values at random positions."""
        if not data:
            return data
        for _ in range(random.randint(1, 4)):
            idx = random.randint(0, len(data) - 1)
            data[idx] = random.choice(INTERESTING_8) & 0xff
        return data

    def _inject_interesting_32(self, data: bytearray) -> bytearray:
        """Inject interesting 32-bit value at a random 4-byte aligned position."""
        if len(data) < 4:
            return data
        val = random.choice(INTERESTING_32)
        max_idx = len(data) - 4
        idx = random.randint(0, max_idx // 4) * 4  # Align to 4 bytes
        packed = struct.pack("<I", val & 0xffffffff)
        data[idx:idx+4] = packed
        return data

    def _random_block_replace(self, data: bytearray) -> bytearray:
        """Replace a random block with random bytes."""
        if len(data) < 4:
            return data
        block_size = random.randint(1, max(1, len(data) // 4))
        start = random.randint(0, len(data) - block_size)
        for i in range(block_size):
            data[start + i] = random.randint(0, 255)
        return data

    def _overwrite_with_random(self, data: bytearray) -> bytearray:
        """Overwrite a position with completely random bytes."""
        if not data:
            return data
        length = random.randint(1, min(32, len(data)))
        start = random.randint(0, len(data) - length)
        for i in range(length):
            data[start + i] = random.randint(0, 255)
        return data

    def _block_dup_or_del(self, data: bytearray) -> bytearray:
        """Duplicate or delete a block of bytes."""
        if len(data) < 4:
            return data

        if random.random() < 0.5 and len(data) > 8:
            # Delete block
            block_size = random.randint(1, len(data) // 4)
            start = random.randint(0, len(data) - block_size)
            data = data[:start] + data[start + block_size:]
        else:
            # Duplicate block
            block_size = random.randint(1, max(1, len(data) // 4))
            start = random.randint(0, len(data) - block_size)
            block = data[start:start + block_size]
            insert_pos = random.randint(0, len(data))
            data = data[:insert_pos] + block + data[insert_pos:]

        return data

    def _insert_random_bytes(self, data: bytearray) -> bytearray:
        """Insert random bytes at a random position."""
        count = random.randint(1, 8)
        pos = random.randint(0, len(data))
        insert = bytearray(random.randint(0, 255) for _ in range(count))
        return data[:pos] + insert + data[pos:]

    def _delete_random_bytes(self, data: bytearray) -> bytearray:
        """Delete random bytes from a random position."""
        if len(data) <= 4:
            return data
        count = random.randint(1, min(8, len(data) - 1))
        pos = random.randint(0, len(data) - count)
        return data[:pos] + data[pos + count:]

    def _splice(self, a: bytearray, b: bytearray) -> bytearray:
        """
        Splice: Create a hybrid of two inputs.
        Copies first part from `a` and remainder from `b`.
        """
        if len(b) == 0:
            return a
        split_a = random.randint(0, len(a))
        split_b = random.randint(0, len(b))
        return a[:split_a] + b[split_b:]
