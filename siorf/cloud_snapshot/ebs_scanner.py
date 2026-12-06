"""
Agentless EBS snapshot scanning via AWS's EBS Direct APIs
(ListSnapshotBlocks / GetSnapshotBlock) - reads a snapshot's raw disk
blocks directly over the AWS API, without ever attaching the snapshot to a
running instance or touching the live server it came from. This is the
same underlying technique commercial "agentless" cloud scanners
(Wiz/Orca-style) use.

Scope, stated plainly: this is a **sampled, block-level, pattern-matching
scan** (malware string indicators + secret-pattern regexes over raw block
bytes) - not a full filesystem walk. Reconstructing and mounting a real
filesystem (ext4/NTFS/XFS) from raw EBS blocks in pure Python without a
kernel mount is its own large undertaking (typically done via
libtsk/pytsk3 forensic-parsing bindings) and is out of scope here. A
sampled block scan still catches plaintext secrets and known malware
signatures that happen to fall in a scanned block; it will miss anything
outside the sampled blocks or inside a compressed/encrypted region.

Uses the standard boto3 credential chain (env vars, ~/.aws/credentials, or
an assumed IAM role) - no credentials are accepted via scan config, same
convention as siorf/scanner_modules/p3_handlers.py's cloud-live-posture
module. Every ListSnapshotBlocks/GetSnapshotBlock call is a billed AWS API
request - see max_blocks_listed/max_blocks_scanned for the cost/coverage
tradeoff this deliberately bounds.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_DEFAULT_MAX_BLOCKS_LISTED = 50_000   # ListSnapshotBlocks pagination cap
_DEFAULT_MAX_BLOCKS_SCANNED = 200      # GetSnapshotBlock calls actually made (the billed, per-block reads)


def sample_block_indices(all_indices: List[int], max_scanned: int) -> List[int]:
    """Evenly samples up to `max_scanned` indices spread across the full
    range of `all_indices`, rather than only scanning the start of the
    disk - a fixed API-call budget should cover breadth, not just the
    first few hundred MB."""
    if len(all_indices) <= max_scanned or max_scanned <= 0:
        return list(all_indices)
    ordered = sorted(all_indices)
    step = len(ordered) / max_scanned
    return [ordered[int(i * step)] for i in range(max_scanned)]


class EBSSnapshotScanner:
    """Samples an EBS snapshot's raw blocks for malware indicators and exposed secrets."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.region = self.config.get("region")
        self.max_blocks_listed = int(self.config.get("max_blocks_listed", _DEFAULT_MAX_BLOCKS_LISTED))
        self.max_blocks_scanned = int(self.config.get("max_blocks_scanned", _DEFAULT_MAX_BLOCKS_SCANNED))

    def _get_client(self):
        import boto3
        return boto3.client("ebs", region_name=self.region) if self.region else boto3.client("ebs")

    async def scan_snapshot(self, snapshot_id: str) -> Dict[str, Any]:
        return await asyncio.to_thread(self._scan_snapshot_sync, snapshot_id)

    def _scan_snapshot_sync(self, snapshot_id: str) -> Dict[str, Any]:
        client = self._get_client()

        all_indices: List[int] = []
        block_size = None
        volume_size = None
        next_token = None
        while len(all_indices) < self.max_blocks_listed:
            kwargs: Dict[str, Any] = {"SnapshotId": snapshot_id}
            if next_token:
                kwargs["NextToken"] = next_token
            response = client.list_snapshot_blocks(**kwargs)
            block_size = response.get("BlockSize", block_size)
            volume_size = response.get("VolumeSize", volume_size)
            for block in response.get("Blocks", []):
                all_indices.append(block["BlockIndex"])
            next_token = response.get("NextToken")
            if not next_token:
                break

        sampled = sample_block_indices(all_indices, self.max_blocks_scanned)

        from siorf.scanner_modules.engine import ScannerModuleEngine
        from siorf.secrets_scan.rules import scan_content

        malware_engine = ScannerModuleEngine()
        malware_hits: Dict[str, List[int]] = {}
        secret_hits: Dict[str, List[int]] = {}
        blocks_scanned = 0

        for block_index in sampled:
            try:
                # BlockToken must come from the current ListSnapshotBlocks
                # response for that exact index - re-request it rather than
                # assuming ordering, since pagination/sampling can reorder.
                token_response = client.list_snapshot_blocks(
                    SnapshotId=snapshot_id, StartingBlockIndex=block_index
                )
                blocks = token_response.get("Blocks", [])
                if not blocks or blocks[0]["BlockIndex"] != block_index:
                    continue
                block_token = blocks[0]["BlockToken"]

                block_response = client.get_snapshot_block(
                    SnapshotId=snapshot_id, BlockIndex=block_index, BlockToken=block_token
                )
                data = block_response["BlockData"].read()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Failed to read block %s of %s: %s", block_index, snapshot_id, exc)
                continue

            blocks_scanned += 1
            text = data.decode("utf-8", errors="ignore")

            for indicator in malware_engine._malware_indicators(data, text):
                malware_hits.setdefault(indicator, []).append(block_index)

            for finding in scan_content(f"ebs://{snapshot_id}/block-{block_index}", text):
                secret_hits.setdefault(finding.rule_id, []).append(block_index)

        return {
            "snapshot_id": snapshot_id,
            "volume_size_gib": volume_size,
            "block_size_bytes": block_size,
            "blocks_available": len(all_indices),
            "blocks_scanned": blocks_scanned,
            "malware_indicators": {name: indices[:20] for name, indices in malware_hits.items()},
            "secret_indicators": {rule_id: indices[:20] for rule_id, indices in secret_hits.items()},
        }
