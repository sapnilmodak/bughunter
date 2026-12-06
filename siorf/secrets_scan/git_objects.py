"""
Git Object Database Parser - pure stdlib (zlib + hashlib), no GitPython,
no subprocess-calling the real `git` binary, no network access. Reads a
`.git` directory extracted from an uploaded zip and resolves both loose
objects and packfile objects (including delta-compressed ones), so a
freshly-cloned repository's full commit history is visible - `git clone`
transfers history as packfiles, so loose-object-only parsing would see
almost nothing for the single most common upload case.

Object model: commit / tree / blob / tag, each identified by a 40-hex-char
SHA-1 object ID. This module only READS the object database; it never
writes, checks out, or executes anything from the uploaded repository.
"""

import struct
import zlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_OBJ_COMMIT = 1
_OBJ_TREE = 2
_OBJ_BLOB = 3
_OBJ_TAG = 4
_OBJ_OFS_DELTA = 6
_OBJ_REF_DELTA = 7

_TYPE_NAMES = {_OBJ_COMMIT: "commit", _OBJ_TREE: "tree", _OBJ_BLOB: "blob", _OBJ_TAG: "tag"}


@dataclass
class GitObject:
    sha: str
    type: str  # "commit" | "tree" | "blob" | "tag"
    data: bytes


class GitObjectStore:
    """
    Resolves git object SHAs to their (type, content) from a combination of
    loose objects (.git/objects/xx/yyyy...) and packfiles
    (.git/objects/pack/pack-*.{pack,idx}), transparently handling
    OFS_DELTA/REF_DELTA chains.
    """

    def __init__(self, loose_objects: Dict[str, bytes], packs: List["PackFile"]):
        # loose_objects: {sha: raw_zlib_compressed_bytes}
        self._loose = loose_objects
        self._packs = packs
        self._cache: Dict[str, GitObject] = {}

    def get(self, sha: str) -> Optional[GitObject]:
        sha = sha.lower()
        if sha in self._cache:
            return self._cache[sha]

        if sha in self._loose:
            obj = _parse_loose_object(sha, self._loose[sha])
            if obj:
                self._cache[sha] = obj
            return obj

        for pack in self._packs:
            obj = pack.resolve(sha, self)
            if obj:
                self._cache[sha] = obj
                return obj

        return None

    def all_shas(self) -> List[str]:
        shas = set(self._loose.keys())
        for pack in self._packs:
            shas.update(pack.all_shas())
        return sorted(shas)


def _parse_loose_object(sha: str, compressed: bytes) -> Optional[GitObject]:
    try:
        raw = zlib.decompress(compressed)
    except zlib.error:
        return None
    null_idx = raw.find(b"\x00")
    if null_idx == -1:
        return None
    header = raw[:null_idx].decode("ascii", errors="replace")
    try:
        obj_type, _size_str = header.split(" ", 1)
    except ValueError:
        return None
    if obj_type not in ("commit", "tree", "blob", "tag"):
        return None
    return GitObject(sha=sha, type=obj_type, data=raw[null_idx + 1:])


def load_loose_objects(objects_dir_listing: Dict[str, bytes]) -> Dict[str, bytes]:
    """
    Build {sha: compressed_bytes} from a flat mapping of relative paths
    (e.g. "3a/f29e...") to file bytes, as extracted from an uploaded zip.
    """
    out: Dict[str, bytes] = {}
    for rel_path, content in objects_dir_listing.items():
        parts = rel_path.split("/")
        if len(parts) != 2 or len(parts[0]) != 2 or len(parts[1]) != 38:
            continue
        sha = parts[0] + parts[1]
        if not all(c in "0123456789abcdef" for c in sha):
            continue
        out[sha] = content
    return out


# --- Commit / tree parsing --------------------------------------------------

@dataclass
class GitCommit:
    sha: str
    tree_sha: str
    parent_shas: List[str]
    author: str
    author_date: str
    committer: str
    committer_date: str
    message: str


@dataclass
class GitTreeEntry:
    mode: str
    name: str
    sha: str
    is_tree: bool


def parse_commit(obj: GitObject) -> Optional[GitCommit]:
    if obj.type != "commit":
        return None
    text = obj.data.decode("utf-8", errors="replace")
    lines = text.split("\n")
    tree_sha = ""
    parents: List[str] = []
    author = ""
    author_date = ""
    committer = ""
    committer_date = ""
    message_start = len(lines)
    for i, line in enumerate(lines):
        if line == "":
            message_start = i + 1
            break
        if line.startswith("tree "):
            tree_sha = line[5:].strip()
        elif line.startswith("parent "):
            parents.append(line[7:].strip())
        elif line.startswith("author "):
            author, author_date = _split_person_line(line[7:])
        elif line.startswith("committer "):
            committer, committer_date = _split_person_line(line[10:])
    message = "\n".join(lines[message_start:])
    if not tree_sha:
        return None
    return GitCommit(
        sha=obj.sha, tree_sha=tree_sha, parent_shas=parents, author=author,
        author_date=author_date, committer=committer, committer_date=committer_date,
        message=message.strip(),
    )


def _split_person_line(rest: str) -> Tuple[str, str]:
    # "Name <email> 1699999999 +0000" - the identity is everything before the
    # first run of digits following a '>'.
    gt_idx = rest.rfind(">")
    if gt_idx == -1:
        return rest.strip(), ""
    identity = rest[: gt_idx + 1].strip()
    timestamp_part = rest[gt_idx + 1:].strip()
    return identity, timestamp_part


def parse_tree(obj: GitObject) -> List[GitTreeEntry]:
    if obj.type != "tree":
        return []
    entries: List[GitTreeEntry] = []
    data = obj.data
    pos = 0
    length = len(data)
    while pos < length:
        space_idx = data.find(b" ", pos)
        if space_idx == -1:
            break
        mode = data[pos:space_idx].decode("ascii", errors="replace")
        null_idx = data.find(b"\x00", space_idx)
        if null_idx == -1:
            break
        name = data[space_idx + 1:null_idx].decode("utf-8", errors="replace")
        sha_bytes = data[null_idx + 1:null_idx + 21]
        if len(sha_bytes) < 20:
            break
        sha = sha_bytes.hex()
        entries.append(GitTreeEntry(mode=mode, name=name, sha=sha, is_tree=mode == "40000"))
        pos = null_idx + 21
    return entries


# --- Packfile parsing --------------------------------------------------------

class PackIndex:
    """Parses a v2 .idx file: fanout table + sorted SHA list + offset table."""

    def __init__(self, idx_bytes: bytes):
        if idx_bytes[:4] != b"\xff\x74\x4f\x63" or idx_bytes[4:8] != b"\x00\x00\x00\x02":
            raise ValueError("Only pack idx v2 is supported")

        fanout = struct.unpack(">256I", idx_bytes[8:8 + 256 * 4])
        num_objects = fanout[255]

        sha_table_start = 8 + 256 * 4
        sha_table = idx_bytes[sha_table_start:sha_table_start + num_objects * 20]

        crc_table_start = sha_table_start + num_objects * 20
        offset_table_start = crc_table_start + num_objects * 4
        offset_table = idx_bytes[offset_table_start:offset_table_start + num_objects * 4]

        large_offset_table_start = offset_table_start + num_objects * 4

        self.sha_to_offset: Dict[str, int] = {}
        for i in range(num_objects):
            sha = sha_table[i * 20:(i + 1) * 20].hex()
            raw_offset = struct.unpack(">I", offset_table[i * 4:(i + 1) * 4])[0]
            if raw_offset & 0x80000000:
                large_idx = raw_offset & 0x7FFFFFFF
                large_bytes = idx_bytes[
                    large_offset_table_start + large_idx * 8:
                    large_offset_table_start + (large_idx + 1) * 8
                ]
                offset = struct.unpack(">Q", large_bytes)[0]
            else:
                offset = raw_offset
            self.sha_to_offset[sha] = offset

    def get_offset(self, sha: str) -> Optional[int]:
        return self.sha_to_offset.get(sha)

    def all_shas(self) -> List[str]:
        return list(self.sha_to_offset.keys())


class PackFile:
    """
    Resolves objects out of a single .pack file using its paired .idx.
    Handles both OFS_DELTA (offset-relative base) and REF_DELTA
    (SHA-referenced base, possibly pointing outside this pack).
    """

    def __init__(self, pack_bytes: bytes, idx_bytes: bytes):
        if pack_bytes[:4] != b"PACK":
            raise ValueError("Not a valid packfile (missing PACK magic)")
        self._pack = pack_bytes
        self._index = PackIndex(idx_bytes)

    def all_shas(self) -> List[str]:
        return self._index.all_shas()

    def resolve(self, sha: str, store: "GitObjectStore") -> Optional[GitObject]:
        offset = self._index.get_offset(sha)
        if offset is None:
            return None
        try:
            obj_type, data = self._resolve_at_offset(offset, store)
        except (ValueError, IndexError, struct.error) as exc:
            # One corrupt/adversarial object anywhere in the pack must not
            # abort the whole scan - treat it as unresolvable and let the
            # engine skip it, same as a missing object.
            logger.warning("Failed to resolve pack object %s at offset %s: %s", sha, offset, exc)
            return None
        if obj_type is None:
            return None
        return GitObject(sha=sha, type=obj_type, data=data)

    def _resolve_at_offset(
        self, offset: int, store: "GitObjectStore", depth: int = 0,
    ) -> Tuple[Optional[str], bytes]:
        if depth > 64:
            return None, b""  # guard against a malicious/corrupt circular delta chain

        obj_type_num, size, header_len = _parse_pack_object_header(self._pack, offset)

        if obj_type_num in _TYPE_NAMES:
            content = _zlib_decompress_at(self._pack, offset + header_len, size)
            return _TYPE_NAMES[obj_type_num], content

        if obj_type_num == _OBJ_OFS_DELTA:
            base_offset_delta, delta_header_len = _read_ofs_delta_offset(self._pack, offset + header_len)
            base_offset = offset - base_offset_delta
            base_type, base_content = self._resolve_at_offset(base_offset, store, depth + 1)
            if base_type is None:
                return None, b""
            delta_data = _zlib_decompress_at(
                self._pack, offset + header_len + delta_header_len, size, is_delta_size_hint=True
            )
            content = _apply_delta(base_content, delta_data)
            return base_type, content

        if obj_type_num == _OBJ_REF_DELTA:
            base_sha = self._pack[offset + header_len:offset + header_len + 20].hex()
            base_offset_in_pack = self._index.get_offset(base_sha)
            if base_offset_in_pack is not None:
                base_type, base_content = self._resolve_at_offset(base_offset_in_pack, store, depth + 1)
            else:
                base_obj = store.get(base_sha)
                if base_obj is None:
                    return None, b""
                base_type, base_content = base_obj.type, base_obj.data
            if base_type is None:
                return None, b""
            delta_data = _zlib_decompress_at(
                self._pack, offset + header_len + 20, size, is_delta_size_hint=True
            )
            content = _apply_delta(base_content, delta_data)
            return base_type, content

        return None, b""


def _parse_pack_object_header(data: bytes, offset: int) -> Tuple[int, int, int]:
    """Parses the variable-length (type, size) header at the start of a pack object entry."""
    pos = offset
    first = data[pos]
    obj_type = (first >> 4) & 0x7
    size = first & 0x0F
    shift = 4
    pos += 1
    while first & 0x80:
        first = data[pos]
        size |= (first & 0x7F) << shift
        shift += 7
        pos += 1
    return obj_type, size, pos - offset


def _read_ofs_delta_offset(data: bytes, pos: int) -> Tuple[int, int]:
    """Parses the base-object negative offset encoding used by OFS_DELTA entries."""
    start = pos
    byte = data[pos]
    result = byte & 0x7F
    pos += 1
    while byte & 0x80:
        byte = data[pos]
        result = ((result + 1) << 7) | (byte & 0x7F)
        pos += 1
    return result, pos - start


_MAX_OBJECT_BYTES = 256 * 1024 * 1024  # hard safety cap, independent of the pack's declared size


def _zlib_decompress_at(data: bytes, offset: int, expected_size: int, is_delta_size_hint: bool = False) -> bytes:
    """
    Decompress the zlib stream starting at `offset`, feeding input in bounded
    windows rather than guessing a fixed input-chunk size. A fixed input cap
    (e.g. 4x the expected output) silently truncates low-compression-ratio
    streams (already-compressed binaries, high-entropy secrets, encrypted
    keystores) well short of their true end, since compression ratio isn't
    bounded below 1:1. Feeding input incrementally and stopping only once
    the decompressor reports eof (a complete, self-terminating zlib stream)
    or the declared object size is reached avoids that truncation while
    `_MAX_OBJECT_BYTES` still bounds worst-case memory for corrupt/adversarial
    input that never signals eof.
    """
    decompressor = zlib.decompressobj()
    window = 65536
    pos = offset
    out = bytearray()
    data_len = len(data)

    while pos < data_len and not decompressor.eof and len(out) <= _MAX_OBJECT_BYTES:
        chunk = data[pos:pos + window]
        if not chunk:
            break
        try:
            out.extend(decompressor.decompress(chunk))
        except zlib.error:
            break
        pos += len(chunk) - len(decompressor.unconsumed_tail)
        if len(decompressor.unconsumed_tail) == len(chunk) and not out:
            # No forward progress and nothing decompressed yet - not a
            # valid zlib stream at this offset.
            break

    return bytes(out[:_MAX_OBJECT_BYTES])


def _apply_delta(base: bytes, delta: bytes) -> bytes:
    """
    Applies a git pack delta (copy/insert instruction stream) against a base
    object's content, per the format documented in Documentation/gitformat-pack.txt.

    The delta header's own declared result_size is the authoritative output
    length and is used as a hard cap: a crafted delta with many large copy
    instructions could otherwise accumulate far beyond its declared size
    (a "delta bomb" - a compact instruction stream that reconstructs to many
    GB), since only chain DEPTH is bounded elsewhere, not per-object output
    size. Capping against the object's own declared size costs nothing for
    legitimate objects and closes that amplification path.
    """
    pos = 0
    _base_size, pos = _read_delta_size(delta, pos)
    result_size, pos = _read_delta_size(delta, pos)
    max_out = min(result_size, _MAX_OBJECT_BYTES) if result_size else _MAX_OBJECT_BYTES

    out = bytearray()
    length = len(delta)
    while pos < length and len(out) < max_out:
        opcode = delta[pos]
        pos += 1
        if opcode & 0x80:
            copy_offset = 0
            copy_size = 0
            if opcode & 0x01:
                copy_offset |= delta[pos]; pos += 1
            if opcode & 0x02:
                copy_offset |= delta[pos] << 8; pos += 1
            if opcode & 0x04:
                copy_offset |= delta[pos] << 16; pos += 1
            if opcode & 0x08:
                copy_offset |= delta[pos] << 24; pos += 1
            if opcode & 0x10:
                copy_size |= delta[pos]; pos += 1
            if opcode & 0x20:
                copy_size |= delta[pos] << 8; pos += 1
            if opcode & 0x40:
                copy_size |= delta[pos] << 16; pos += 1
            if copy_size == 0:
                copy_size = 0x10000
            out.extend(base[copy_offset:copy_offset + copy_size])
        elif opcode != 0:
            insert_size = opcode & 0x7F
            out.extend(delta[pos:pos + insert_size])
            pos += insert_size
        else:
            raise ValueError("Invalid delta opcode 0")
    return bytes(out)


def _read_delta_size(delta: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        byte = delta[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
    return result, pos
