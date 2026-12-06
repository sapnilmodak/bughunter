"""
Binary Analysis Service - Business logic for binary analysis operations.

Handles storage, retrieval, and management of binary analysis results.
"""

import json
import time
import base64
import os
from pathlib import Path
from typing import Optional, List, Dict, Any


class SafeJSONEncoder(json.JSONEncoder):
    """JSON encoder that safely converts non-serializable objects to strings."""
    def default(self, obj):
        try:
            if isinstance(obj, bytes):
                # Convert bytes to base64 string for JSON serialization
                return {"_type": "bytes", "_value": base64.b64encode(obj).decode('utf-8')}
            if hasattr(obj, '__dict__'):
                return obj.__dict__
            if hasattr(obj, 'value'):
                return obj.value
            return str(obj)
        except Exception:
            return str(obj)
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger
from siorf.api.dependencies import get_database


class BinaryAnalysisService:
    """
    Service layer for binary analysis operations.
    
    Handles storage and retrieval of binary analysis results.
    """
    
    def __init__(self, db: Database | PostgreSQLDatabase):
        """
        Initialize binary analysis service.
        
        Args:
            db: Database instance
        """
        self.db = db
        self.logger = Logger.get_logger(__name__)
        self.stale_running_seconds = int(os.getenv("SIORF_BINARY_ANALYSIS_STALE_SECONDS", "120"))

    @staticmethod
    def _canonical_analysis_format(results: Optional[Dict[str, Any]]) -> Optional[str]:
        if not isinstance(results, dict):
            return None
        binary_info = results.get("binary_info")
        analysis_flow = results.get("analysis_flow")
        candidates = [
            results.get("format"),
            binary_info.get("format") if isinstance(binary_info, dict) else None,
            analysis_flow.get("format") if isinstance(analysis_flow, dict) else None,
        ]
        for candidate in candidates:
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip().lower()
        return None

    @staticmethod
    def _canonical_analysis_profile(results: Optional[Dict[str, Any]]) -> Optional[str]:
        if not isinstance(results, dict):
            return None
        for candidate in (results.get("profile"), results.get("analysis_profile")):
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip().lower()
        return None

    @classmethod
    def _canonical_analysis_package_name(cls, results: Optional[Dict[str, Any]]) -> Optional[str]:
        if not isinstance(results, dict):
            return None
        fmt = cls._canonical_analysis_format(results)
        if fmt not in {"apk", "aab", "jar"}:
            return None
        binary_info = results.get("binary_info")
        package_name = binary_info.get("package_name") if isinstance(binary_info, dict) else None
        if isinstance(package_name, str) and package_name.strip():
            return package_name.strip()
        return None

    async def _normalize_stale_analysis_status(
        self,
        analysis_id: str,
        status: str,
        updated_at: Optional[float],
        progress: Optional[Dict[str, Any]] = None,
    ) -> tuple[str, Dict[str, Any]]:
        """
        Mark orphaned running analyses as failed after a restart or long stall.
        """
        progress_dict = progress if isinstance(progress, dict) else {}
        if status != "running":
            return status, progress_dict

        try:
            updated_ts = float(updated_at or 0)
        except (TypeError, ValueError):
            updated_ts = 0.0

        if not updated_ts:
            return status, progress_dict

        age_seconds = time.time() - updated_ts
        if age_seconds < self.stale_running_seconds:
            return status, progress_dict

        normalized_progress = {
            **progress_dict,
            "stage": "failed",
            "progress": progress_dict.get("progress", 0.0),
            "error": "Analysis became stale after restart or timeout",
        }

        try:
            await self.db.execute(
                """
                UPDATE binary_analyses
                SET status = ?, progress = ?, updated_at = ?
                WHERE analysis_id = ?
                """,
                ("failed", json.dumps(normalized_progress, cls=SafeJSONEncoder), time.time(), analysis_id)
            )
        except Exception as exc:
            self.logger.warning(f"Failed to normalize stale analysis {analysis_id}: {exc}")
            return status, progress_dict

        return "failed", normalized_progress

    @staticmethod
    def _effective_file_size_from_results(results: Optional[Dict[str, Any]]) -> int:
        """
        Best file size in bytes from stored results (top-level, binary_info, or metadata).
        Fills the gap when the engine omitted file_size (e.g. PEData has no file_size field).
        """
        if not results or not isinstance(results, dict):
            return 0
        candidates: list[int] = []
        try:
            t = int(results.get("file_size") or 0)
            if t > 0:
                candidates.append(t)
        except (TypeError, ValueError):
            pass
        bi = results.get("binary_info")
        if not isinstance(bi, dict):
            return max(candidates) if candidates else 0
        try:
            b = int(bi.get("file_size") or 0)
            if b > 0:
                candidates.append(b)
        except (TypeError, ValueError):
            pass
        meta = bi.get("metadata")
        if isinstance(meta, dict):
            try:
                s = int(meta.get("size") or 0)
                if s > 0:
                    candidates.append(s)
            except (TypeError, ValueError):
                pass
        return max(candidates) if candidates else 0

    @staticmethod
    def normalize_imports_for_api(
        imports: Any,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Flatten parser-specific import records into the shape expected by the UI
        (function/name + library/module).

        Handles:
        - PE: {DLL, Functions: [{Name, Ordinal, RVA}, ...]}
        - Mach-O / generic: {name, ...} in metadata.imports or top-level list
        - Already-normalized rows with function/name and library/module
        """
        out: List[Dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def add_row(
            fn: Optional[str],
            lib: Optional[str],
            evidence: Optional[Dict[str, Any]] = None,
        ) -> None:
            name = (fn or "").strip() or None
            module = (lib or "").strip() or None
            if not name and not module:
                return
            key = (name or "", module or "")
            if key in seen:
                return
            seen.add(key)
            row: Dict[str, Any] = {
                "name": name,
                "function": name,
                "library": module,
                "module": module,
            }
            if evidence:
                for k, v in evidence.items():
                    if k not in row:
                        row[k] = v
            out.append(row)

        buckets: List[Any] = []
        if isinstance(imports, list):
            buckets.extend(imports)
        elif isinstance(imports, dict):
            buckets.extend(imports.values())

        if isinstance(metadata, dict):
            mi = metadata.get("imports")
            if isinstance(mi, list):
                buckets.extend(mi)
            elif isinstance(mi, dict):
                buckets.extend(mi.values())

        for item in buckets:
            if not isinstance(item, dict):
                continue

            if isinstance(item.get("Functions"), list):
                dll = str(item.get("DLL") or "").strip()
                for func in item["Functions"]:
                    if not isinstance(func, dict):
                        continue
                    fname = func.get("Name")
                    if fname:
                        add_row(
                            str(fname),
                            dll or None,
                            {"ordinal": func.get("Ordinal"), "rva": func.get("RVA")},
                        )
                    elif func.get("Ordinal") is not None:
                        add_row(
                            f"ordinal_{func.get('Ordinal')}",
                            dll or None,
                            {"ordinal": func.get("Ordinal"), "rva": func.get("RVA")},
                        )
                continue

            fn = item.get("function") or item.get("name") or item.get("Name")
            lib = item.get("library") or item.get("module") or item.get("DLL")
            if fn or lib:
                extra = {
                    k: v
                    for k, v in item.items()
                    if k
                    not in (
                        "function",
                        "name",
                        "Name",
                        "library",
                        "module",
                        "DLL",
                        "Functions",
                    )
                }
                add_row(
                    str(fn).strip() if fn else None,
                    str(lib).strip() if lib else None,
                    extra if extra else None,
                )

        return out

    @staticmethod
    def merge_max_file_size_into_results(results: Dict[str, Any], prior_best: int) -> None:
        """Raise file_size fields to at least prior_best when re-saving partial or merged results."""
        if prior_best <= 0 or not isinstance(results, dict):
            return
        try:
            cur_top = int(results.get("file_size") or 0)
        except (TypeError, ValueError):
            cur_top = 0
        best = max(prior_best, cur_top)
        if best <= 0:
            return
        if cur_top < best:
            results["file_size"] = best
        bi = results.get("binary_info")
        if isinstance(bi, dict):
            try:
                bi_fs = int(bi.get("file_size") or 0)
            except (TypeError, ValueError):
                bi_fs = 0
            if bi_fs < best:
                results["binary_info"] = {**bi, "file_size": best}

    def _normalize_results_file_size(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Set results['file_size'] and binary_info['file_size'] to the best known size before persist."""
        if not isinstance(results, dict):
            return {}
        es = self._effective_file_size_from_results(results)
        if not es:
            return results
        out: Dict[str, Any] = {**results, "file_size": es}
        bi = out.get("binary_info")
        if isinstance(bi, dict):
            try:
                have = int(bi.get("file_size") or 0)
            except (TypeError, ValueError):
                have = 0
            if not have or have < es:
                out["binary_info"] = {**bi, "file_size": es}
        return out

    @staticmethod
    def coalesce_file_size_from_disk(results: Optional[Dict[str, Any]], tmp_path: Optional[str]) -> None:
        """
        Fill results and binary_info file_size from the analyzed on-disk file when the engine
        left size at 0 (e.g. PE/ELF without file_size). Used by API background jobs and other callers.
        """
        if not results or not isinstance(results, dict) or not tmp_path:
            return
        try:
            p = Path(tmp_path)
            if not p.is_file():
                return
            sz = int(p.stat().st_size)
        except OSError:
            return
        if sz <= 0:
            return
        try:
            have_top = int(results.get("file_size") or 0)
        except (TypeError, ValueError):
            have_top = 0
        best = max(have_top, sz)
        results["file_size"] = best
        bi = results.get("binary_info")
        if not isinstance(bi, dict):
            return
        try:
            have_bi = int(bi.get("file_size") or 0)
        except (TypeError, ValueError):
            have_bi = 0
        if best > have_bi or not have_bi:
            results["binary_info"] = {**bi, "file_size": best}

    async def save_analysis(
        self,
        analysis_id: str,
        file_path: str,
        file_hash: str,
        analysis_type: str,
        results: Dict[str, Any],
        status: str = "completed",
        progress: Optional[Dict[str, Any]] = None,
        uploaded_by: Optional[str] = None,
    ) -> None:
        """
        Save binary analysis results.

        Args:
            analysis_id: Unique analysis ID
            file_path: Path to analyzed file
            file_hash: SHA256 hash of file
            analysis_type: Type of analysis (static, dynamic, comprehensive)
            results: Analysis results
            status: Analysis status
            progress: Progress information
            uploaded_by: user_id of the uploader; only set on first insert, never
                overwritten on subsequent progress/result updates for the same
                analysis_id (ON CONFLICT DO UPDATE deliberately omits this column).
        """
        try:
            await self._ensure_table_exists()
            results = dict(results or {})
            prior_best = 0
            try:
                existing_row = await self.db.fetchone(
                    "SELECT results FROM binary_analyses WHERE analysis_id = ?",
                    (analysis_id,),
                )
                if existing_row and existing_row.get("results"):
                    prev = json.loads(existing_row["results"])
                    prior_best = self._effective_file_size_from_results(prev)
            except Exception:
                pass
            self.merge_max_file_size_into_results(results, prior_best)
            results = self._normalize_results_file_size(results)
            
            # Calculate statistics from results (for fast progress endpoint access)
            statistics = self._calculate_statistics(results)
            
            payload = (
                analysis_id,
                file_path,
                file_hash,
                analysis_type,
                status,
                json.dumps(results, cls=SafeJSONEncoder),  # Full results JSON (100MB+)
                json.dumps(progress or {}),
                json.dumps(statistics),  # Pre-calculated statistics (small JSON)
                uploaded_by,
                time.time(),
                time.time()
            )

            await self.db.execute(
                """
                INSERT INTO binary_analyses (
                    analysis_id, file_path, file_hash, analysis_type, status,
                    results, progress, statistics, uploaded_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(analysis_id) DO UPDATE SET
                    status=CASE
                        WHEN binary_analyses.status = 'paused' AND excluded.status = 'running'
                        THEN binary_analyses.status ELSE excluded.status END,
                    results=excluded.results,
                    progress=excluded.progress,
                    statistics=excluded.statistics,
                    updated_at=excluded.updated_at
                """,
                payload
            )
        except Exception as e:
            self.logger.error(f"Failed to save analysis {analysis_id}: {e}")
            raise
    
    async def get_analysis(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """
        Get binary analysis by ID.
        
        Args:
            analysis_id: Analysis ID
            
        Returns:
            Analysis data or None if not found
        """
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT * FROM binary_analyses WHERE analysis_id = ?",
                (analysis_id,)
            )
            
            if not row:
                return None
            
            results_dict = json.loads(row["results"]) if row["results"] else {}
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            normalized_status, normalized_progress = await self._normalize_stale_analysis_status(
                row["analysis_id"],
                row["status"],
                row["updated_at"],
                progress_dict,
            )
            stat_fs = 0
            try:
                if row.get("statistics"):
                    st = json.loads(row["statistics"])
                    if isinstance(st, dict):
                        stat_fs = int(st.get("file_size") or 0)
            except (json.JSONDecodeError, TypeError, ValueError):
                stat_fs = 0
            # Patch in-memory results so API consumers see consistent file_size inside `results` too
            eff = self._effective_file_size_from_results(results_dict)
            best_fs = max(int(eff or 0), int(stat_fs or 0))
            if best_fs > 0:
                try:
                    if int(results_dict.get("file_size") or 0) < best_fs:
                        results_dict = {**results_dict, "file_size": best_fs}
                    bi0 = results_dict.get("binary_info")
                    if isinstance(bi0, dict):
                        try:
                            bi_have = int(bi0.get("file_size") or 0)
                        except (TypeError, ValueError):
                            bi_have = 0
                        if bi_have < best_fs:
                            results_dict = {**results_dict, "binary_info": {**bi0, "file_size": best_fs}}
                except (TypeError, ValueError):
                    pass
            
            return {
                "analysis_id": row["analysis_id"],
                "file_path": row["file_path"],
                "filename": row["file_path"],  # Map to filename for frontend
                "file_size": self._effective_file_size_from_results(results_dict) or results_dict.get("file_size", 0),
                "file_hash": row["file_hash"],
                "analysis_type": row["analysis_type"],
                "status": normalized_status,
                "results": results_dict,
                "progress": normalized_progress,
                "uploaded_by": row.get("uploaded_by"),
                "created_at": row["created_at"],
                "updated_at": time.time() if normalized_status != row["status"] else row["updated_at"]
            }
        except Exception as e:
            self.logger.error(f"Failed to get analysis {analysis_id}: {e}")
            return None
    
    async def get_analysis_progress_only(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """
        Get only progress, status, and statistics (lightweight, no full results).
        
        This method is optimized for progress endpoints - it loads pre-calculated
        statistics instead of the full 100MB+ results JSON.
        
        Args:
            analysis_id: Analysis ID
            
        Returns:
            Analysis progress data with statistics or None if not found
        """
        try:
            await self._ensure_table_exists()
            # Only select needed columns - avoid loading huge results JSON
            # Include statistics column which has pre-calculated counts
            row = await self.db.fetchone(
                "SELECT analysis_id, status, progress, statistics, uploaded_by, created_at, updated_at FROM binary_analyses WHERE analysis_id = ?",
                (analysis_id,)
            )
            
            if not row:
                return None
            
            # Parse progress and statistics (both are small JSON)
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status, progress_dict = await self._normalize_stale_analysis_status(
                row["analysis_id"],
                row["status"],
                row["updated_at"],
                progress_dict,
            )
            
            # Statistics: load cache, or recompute if missing, or if file_size is 0 (legacy bad stats)
            statistics_dict: Dict[str, Any] = {}
            if row.get("statistics"):
                try:
                    statistics_dict = json.loads(row["statistics"])
                except (json.JSONDecodeError, TypeError):
                    statistics_dict = {}
            need_recalc = status == "completed" and (
                not statistics_dict
                or int(statistics_dict.get("file_size") or 0) == 0
            )
            if need_recalc:
                try:
                    full_analysis = await self.get_analysis(analysis_id)
                    if full_analysis and full_analysis.get("results"):
                        statistics_dict = self._calculate_statistics(full_analysis["results"])
                        await self.db.execute(
                            "UPDATE binary_analyses SET statistics = ? WHERE analysis_id = ?",
                            (json.dumps(statistics_dict, cls=SafeJSONEncoder), analysis_id)
                        )
                except Exception as e:
                    self.logger.warning(f"Could not refresh statistics for {analysis_id}: {e}")
                    if not statistics_dict:
                        statistics_dict = {}
            
            return {
                "analysis_id": row["analysis_id"],
                "status": status,
                "progress": progress_dict,
                "statistics": statistics_dict,  # Pre-calculated statistics (no need to load full results)
                "uploaded_by": row.get("uploaded_by"),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]
            }
        except Exception as e:
            self.logger.error(f"Failed to get analysis progress {analysis_id}: {e}")
            return None
    
    async def list_analyses(
        self,
        status: Optional[str] = None,
        analysis_type: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        uploaded_by: Optional[str] = None,
        include_unowned: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        List binary analyses with optional filtering.

        Args:
            status: Filter by status
            analysis_type: Filter by analysis type
            limit: Maximum number of results
            offset: Offset for pagination
            uploaded_by: If set, restrict results to analyses owned by this user_id
                (used to enforce per-user visibility for non-admin callers)

        Returns:
            List of analyses
        """
        try:
            # Ensure database is connected and not a coroutine
            db = self.db
            if hasattr(db, '__await__'):
                db = await db
            
            # Ensure database connection is established
            if hasattr(db, 'connect'):
                try:
                    if hasattr(db, '_conn') and db._conn is None:
                        await db.connect()
                    elif hasattr(db, '_pool') and db._pool is None:
                        await db.connect()
                except Exception:
                    pass  # Connection might already be established
            
            # Temporarily set db for _ensure_table_exists
            original_db = self.db
            self.db = db
            await self._ensure_table_exists()
            self.db = original_db
            
            query = "SELECT * FROM binary_analyses WHERE 1=1"
            params = []
            
            if status:
                query += " AND status = ?"
                params.append(status)
            
            if analysis_type:
                query += " AND analysis_type = ?"
                params.append(analysis_type)

            if uploaded_by is not None:
                # An empty id must match nothing owned, never disable the filter.
                if include_unowned:
                    query += " AND (uploaded_by = ? OR uploaded_by IS NULL OR uploaded_by = '')"
                else:
                    query += " AND uploaded_by = ?"
                params.append(uploaded_by)

            query += " ORDER BY updated_at DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            
            rows = await db.fetchall(query, tuple(params))
            
            analyses = []
            for row in rows:
                progress_dict = json.loads(row["progress"]) if row["progress"] else {}
                results_dict = json.loads(row["results"]) if row["results"] else {}
                normalized_status, normalized_progress = await self._normalize_stale_analysis_status(
                    row["analysis_id"],
                    row["status"],
                    row["updated_at"],
                    progress_dict,
                )
                
                # Calculate progress percentage
                progress_pct = 0
                if normalized_progress:
                    if "percentage" in normalized_progress:
                        progress_pct = normalized_progress["percentage"]
                    elif "progress" in normalized_progress:
                        progress_pct = int(normalized_progress["progress"] * 100) if isinstance(normalized_progress["progress"], (int, float)) else 0
                
                bin_info = results_dict.get("binary_info") if isinstance(results_dict.get("binary_info"), dict) else {}
                stat_sz = 0
                try:
                    if row.get("statistics"):
                        st = json.loads(row["statistics"])
                        if isinstance(st, dict):
                            stat_sz = int(st.get("file_size") or 0)
                except (json.JSONDecodeError, TypeError, ValueError):
                    stat_sz = 0
                eff_size = max(
                    int(self._effective_file_size_from_results(results_dict) or 0),
                    int(results_dict.get("file_size") or 0),
                    stat_sz,
                )
                analyses.append({
                    "analysis_id": row["analysis_id"],
                    "file_path": row["file_path"],
                    "filename": row["file_path"],  # Map to filename for frontend
                    "file_size": eff_size,
                    "file_hash": row["file_hash"],
                    "analysis_type": row["analysis_type"],
                    "status": normalized_status,
                    "progress": progress_pct,  # Add progress percentage
                    "uploaded_by": row.get("uploaded_by"),
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                    "format": self._canonical_analysis_format(results_dict),
                    "profile": self._canonical_analysis_profile(results_dict),
                    "package_name": self._canonical_analysis_package_name(results_dict),
                })
            
            return analyses
        except Exception as e:
            self.logger.error(f"Failed to list analyses: {e}")
            return []
    
    async def get_status(self, analysis_id: str) -> Optional[str]:
        """Stored status only; unlike the getters it never rewrites a stale row."""
        try:
            row = await self.db.fetchone(
                "SELECT status FROM binary_analyses WHERE analysis_id = ?", (analysis_id,)
            )
        except Exception as e:
            self.logger.warning(f"Could not read status of analysis {analysis_id}: {e}")
            return None
        return row["status"] if row else None

    async def update_analysis_status(
        self,
        analysis_id: str,
        status: str,
        progress: Optional[Dict[str, Any]] = None,
        keep_paused: bool = False,
    ) -> None:
        """
        Update analysis status and progress.
        
        Args:
            analysis_id: Analysis ID
            status: New status
            progress: Progress information
        """
        try:
            await self._ensure_table_exists()
            
            # keep_paused: background progress must never undo a user's pause.
            guard = " AND status <> 'paused'" if keep_paused else ""
            if progress:
                await self.db.execute(
                    f"""
                    UPDATE binary_analyses
                    SET status = ?, progress = ?, updated_at = ?
                    WHERE analysis_id = ?{guard}
                    """,
                    (status, json.dumps(progress, cls=SafeJSONEncoder), time.time(), analysis_id)
                )
            else:
                await self.db.execute(
                    f"""
                    UPDATE binary_analyses
                    SET status = ?, updated_at = ?
                    WHERE analysis_id = ?{guard}
                    """,
                    (status, time.time(), analysis_id)
                )
        except Exception as e:
            self.logger.error(f"Failed to update analysis status {analysis_id}: {e}")
            raise
    
    async def delete_analysis(self, analysis_id: str) -> None:
        """
        Delete binary analysis.
        
        Args:
            analysis_id: Analysis ID
        """
        try:
            await self._ensure_table_exists()
            await self.db.execute(
                "DELETE FROM binary_analyses WHERE analysis_id = ?",
                (analysis_id,)
            )
        except Exception as e:
            self.logger.error(f"Failed to delete analysis {analysis_id}: {e}")
            raise
    
    async def save_exploit(
        self,
        analysis_id: str,
        exploit_id: str,
        exploit_data: Dict[str, Any]
    ) -> None:
        """
        Save exploit for an analysis.
        
        Args:
            analysis_id: Analysis ID
            exploit_id: Exploit ID
            exploit_data: Exploit data
        """
        try:
            await self._ensure_exploits_table_exists()
            
            # Convert bytes to base64 strings recursively before serialization
            serializable_data = self._make_json_serializable(exploit_data)
            
            await self.db.execute(
                """
                INSERT INTO binary_exploits (
                    exploit_id, analysis_id, exploit_data, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(exploit_id) DO UPDATE SET
                    exploit_data=excluded.exploit_data,
                    updated_at=excluded.updated_at
                """,
                (exploit_id, analysis_id, json.dumps(serializable_data, cls=SafeJSONEncoder), time.time(), time.time())
            )
        except Exception as e:
            self.logger.error(f"Failed to save exploit {exploit_id}: {e}")
            raise
    
    async def get_exploit(self, exploit_id: str) -> Optional[Dict[str, Any]]:
        """
        Get exploit by ID.
        
        Args:
            exploit_id: Exploit ID
            
        Returns:
            Exploit data or None
        """
        try:
            await self._ensure_exploits_table_exists()
            row = await self.db.fetchone(
                "SELECT * FROM binary_exploits WHERE exploit_id = ?",
                (exploit_id,)
            )
            
            if not row:
                return None
            
            exploit_data = json.loads(row["exploit_data"]) if row["exploit_data"] else {}
            
            # Convert base64 strings back to bytes
            exploit_data = self._restore_bytes(exploit_data)
            
            return {
                "exploit_id": row["exploit_id"],
                "analysis_id": row["analysis_id"],
                "exploit_data": exploit_data,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]
            }
        except Exception as e:
            self.logger.error(f"Failed to get exploit {exploit_id}: {e}")
            return None
    
    async def list_exploits(self, analysis_id: str) -> List[Dict[str, Any]]:
        """
        List exploits for an analysis.
        
        Args:
            analysis_id: Analysis ID
            
        Returns:
            List of exploits
        """
        try:
            await self._ensure_exploits_table_exists()
            rows = await self.db.fetchall(
                "SELECT * FROM binary_exploits WHERE analysis_id = ? ORDER BY created_at DESC",
                (analysis_id,)
            )
            
            return [
                {
                    "exploit_id": row["exploit_id"],
                    "analysis_id": row["analysis_id"],
                    "exploit_data": self._restore_bytes(json.loads(row["exploit_data"]) if row["exploit_data"] else {}),
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"]
                }
                for row in rows
            ]
        except Exception as e:
            self.logger.error(f"Failed to list exploits for {analysis_id}: {e}")
            return []
    
    def _make_json_serializable(self, obj: Any) -> Any:
        """
        Recursively convert bytes objects to base64 strings for JSON serialization.
        
        Args:
            obj: Object to convert (dict, list, bytes, or other)
            
        Returns:
            JSON-serializable version of the object
        """
        if isinstance(obj, bytes):
            return {"_type": "bytes", "_value": base64.b64encode(obj).decode('utf-8')}
        elif isinstance(obj, dict):
            return {key: self._make_json_serializable(value) for key, value in obj.items()}
        elif isinstance(obj, list):
            return [self._make_json_serializable(item) for item in obj]
        elif isinstance(obj, tuple):
            return tuple(self._make_json_serializable(item) for item in obj)
        else:
            return obj
    
    def _restore_bytes(self, obj: Any) -> Any:
        """
        Recursively restore bytes objects from base64 strings.
        
        Args:
            obj: Object to restore (dict, list, or other)
            
        Returns:
            Object with bytes restored
        """
        if isinstance(obj, dict):
            if obj.get("_type") == "bytes" and "_value" in obj:
                return base64.b64decode(obj["_value"])
            else:
                return {key: self._restore_bytes(value) for key, value in obj.items()}
        elif isinstance(obj, list):
            return [self._restore_bytes(item) for item in obj]
        elif isinstance(obj, tuple):
            return tuple(self._restore_bytes(item) for item in obj)
        else:
            return obj

    def _calculate_statistics(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Build a lightweight stats summary without loading the full result body later."""
        static_analysis = results.get("static_analysis", {}) or {}
        dynamic_analysis = results.get("dynamic_analysis", {}) or {}

        def _count_list(container: Dict[str, Any], key: str) -> int:
            value = container.get(key, [])
            return len(value) if isinstance(value, list) else 0

        def _dynamic_target_crash_count(container: Dict[str, Any]) -> int:
            """Count dynamic crashes attributed to the emulated program, not emulator infra."""
            items = container.get("crashes", [])
            if not isinstance(items, list):
                return 0
            n = 0
            for c in items:
                if not isinstance(c, dict):
                    continue
                if c.get("crash_class") == "emulator_failure":
                    continue
                if str(c.get("type", "") or "") == "INTERNAL_ERROR":
                    continue
                n += 1
            return n

        def _dynamic_emulator_failure_count(container: Dict[str, Any]) -> int:
            items = container.get("crashes", [])
            if not isinstance(items, list):
                return 0
            n = 0
            for c in items:
                if not isinstance(c, dict):
                    continue
                if c.get("crash_class") == "emulator_failure" or str(c.get("type", "") or "") == "INTERNAL_ERROR":
                    n += 1
            return n

        return {
            "file_size": self._effective_file_size_from_results(results) or results.get("file_size", 0),
            "format": results.get("format"),
            "architecture": results.get("architecture"),
            "functions": _count_list(static_analysis, "functions"),
            "instructions": _count_list(static_analysis, "instructions"),
            "vulnerabilities": _count_list(static_analysis, "vulnerabilities"),
            "rop_gadgets": _count_list(static_analysis, "rop_gadgets"),
            "crashes": _count_list(dynamic_analysis, "crashes"),
            "crashes_target": _dynamic_target_crash_count(dynamic_analysis),
            "crashes_emulator_failure": _dynamic_emulator_failure_count(dynamic_analysis),
            "trace_entries": _count_list(dynamic_analysis, "trace"),
            "loops_detected": len(dynamic_analysis.get("loops_detected", []) or []),
            "suspicious_activity": len(dynamic_analysis.get("suspicious_activity", []) or []),
        }
    
    async def _ensure_table_exists(self) -> None:
        """Ensure binary_analyses table exists."""
        try:
            # Ensure database is connected and not a coroutine
            if hasattr(self.db, '__await__'):
                self.db = await self.db
            # Ensure connection is established (works for both SQLite and PostgreSQL)
            if hasattr(self.db, 'connect'):
                try:
                    # For SQLite, check _conn attribute
                    if hasattr(self.db, '_conn') and self.db._conn is None:
                        await self.db.connect()
                    # For PostgreSQL, check _pool attribute
                    elif hasattr(self.db, '_pool') and self.db._pool is None:
                        await self.db.connect()
                    # If neither attribute exists, try to connect anyway
                    elif not hasattr(self.db, '_conn') and not hasattr(self.db, '_pool'):
                        await self.db.connect()
                except Exception:
                    # Connection might already be established, continue
                    pass
            
            await self.db.execute(
                """
                CREATE TABLE IF NOT EXISTS binary_analyses (
                    analysis_id TEXT PRIMARY KEY,
                    file_path TEXT NOT NULL,
                    file_hash TEXT NOT NULL,
                    analysis_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    results TEXT,
                    progress TEXT,
                    statistics TEXT,
                    uploaded_by TEXT,
                    created_at DOUBLE PRECISION NOT NULL,
                    updated_at DOUBLE PRECISION NOT NULL
                )
                """
            )

            # Add statistics column if it doesn't exist (for existing databases)
            try:
                # Try to add column (will fail silently if it already exists)
                if isinstance(self.db, PostgreSQLDatabase):
                    await self.db.execute(
                        "ALTER TABLE binary_analyses ADD COLUMN IF NOT EXISTS statistics TEXT"
                    )
                else:
                    # For SQLite, check if column exists first
                    try:
                        await self.db.execute(
                            "ALTER TABLE binary_analyses ADD COLUMN statistics TEXT"
                        )
                    except Exception:
                        # Column likely already exists, ignore
                        pass
            except Exception as e:
                # Column might already exist, ignore
                self.logger.debug(f"Statistics column check: {e}")

            # Add uploaded_by column if it doesn't exist (for existing databases)
            try:
                if isinstance(self.db, PostgreSQLDatabase):
                    await self.db.execute(
                        "ALTER TABLE binary_analyses ADD COLUMN IF NOT EXISTS uploaded_by TEXT"
                    )
                else:
                    try:
                        await self.db.execute(
                            "ALTER TABLE binary_analyses ADD COLUMN uploaded_by TEXT"
                        )
                    except Exception:
                        # Column likely already exists, ignore
                        pass
            except Exception as e:
                self.logger.debug(f"uploaded_by column check: {e}")
        except Exception as e:
            # Table might already exist or database might not support this syntax
            self.logger.debug(f"Table creation note: {e}")
    
    async def _ensure_exploits_table_exists(self) -> None:
        """Ensure binary_exploits table exists."""
        try:
            # Ensure database is connected and not a coroutine
            if hasattr(self.db, '__await__'):
                self.db = await self.db
            # Ensure connection is established (works for both SQLite and PostgreSQL)
            if hasattr(self.db, 'connect'):
                try:
                    # For SQLite, check _conn attribute
                    if hasattr(self.db, '_conn') and self.db._conn is None:
                        await self.db.connect()
                    # For PostgreSQL, check _pool attribute
                    elif hasattr(self.db, '_pool') and self.db._pool is None:
                        await self.db.connect()
                    # If neither attribute exists, try to connect anyway
                    elif not hasattr(self.db, '_conn') and not hasattr(self.db, '_pool'):
                        await self.db.connect()
                except Exception:
                    # Connection might already be established, continue
                    pass
            
            await self.db.execute(
                """
                CREATE TABLE IF NOT EXISTS binary_exploits (
                    exploit_id TEXT PRIMARY KEY,
                    analysis_id TEXT NOT NULL,
                    exploit_data TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES binary_analyses(analysis_id)
                )
                """
            )
        except Exception as e:
            self.logger.debug(f"Exploits table creation note: {e}")

    async def save_fuzzing_results(self, analysis_id: str, fuzz_id: str, 
                                   fuzz_results: Dict[str, Any]) -> None:
        """
        Save fuzzing results.
        
        Args:
            analysis_id: Analysis ID
            fuzz_id: Fuzzing job ID
            fuzz_results: Fuzzing results dictionary
        """
        try:
            await self._ensure_fuzzing_table_exists()
            
            await self.db.execute(
                """
                INSERT INTO binary_fuzzing_results
                (fuzz_id, analysis_id, results, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(fuzz_id) DO UPDATE SET
                    analysis_id=excluded.analysis_id,
                    results=excluded.results,
                    status=excluded.status,
                    updated_at=excluded.updated_at
                """,
                (
                    fuzz_id,
                    analysis_id,
                    json.dumps(fuzz_results, cls=SafeJSONEncoder),
                    fuzz_results.get("status", "completed"),
                    time.time(),
                    time.time()
                )
            )
            
            # Update analysis results with fuzzing data
            analysis = await self.get_analysis(analysis_id)
            if analysis:
                results = dict(analysis.get("results") or {})
                results["fuzzing"] = fuzz_results
                await self.save_analysis(
                    analysis_id=analysis_id,
                    file_path=analysis.get("file_path", ""),
                    file_hash=analysis.get("file_hash", ""),
                    analysis_type=analysis.get("analysis_type", "comprehensive"),
                    results=results,
                    status=analysis.get("status", "completed"),
                    progress=analysis.get("progress")
                )
        except Exception as e:
            self.logger.error(f"Error saving fuzzing results: {e}", exc_info=True)
            raise

    async def get_fuzzing_results(self, fuzz_id: str) -> Optional[Dict[str, Any]]:
        """
        Get fuzzing results by ID.
        
        Args:
            fuzz_id: Fuzzing job ID
            
        Returns:
            Fuzzing results dictionary or None
        """
        try:
            await self._ensure_fuzzing_table_exists()
            
            row = await self.db.fetchone(
                """
                SELECT fuzz_id, analysis_id, results, status, created_at, updated_at
                FROM binary_fuzzing_results
                WHERE fuzz_id = ?
                """,
                (fuzz_id,)
            )
            
            if row:
                return {
                    "fuzz_id": row["fuzz_id"],
                    "analysis_id": row["analysis_id"],
                    "results": json.loads(row["results"]) if row["results"] else {},
                    "status": row["status"],
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"]
                }
            return None
        except Exception as e:
            self.logger.error(f"Error getting fuzzing results: {e}", exc_info=True)
            return None

    async def list_fuzzing_results(self, analysis_id: str) -> List[Dict[str, Any]]:
        """
        List all fuzzing results for an analysis.
        
        Args:
            analysis_id: Analysis ID
            
        Returns:
            List of fuzzing results
        """
        try:
            await self._ensure_fuzzing_table_exists()
            
            rows = await self.db.fetchall(
                """
                SELECT fuzz_id, analysis_id, results, status, created_at, updated_at
                FROM binary_fuzzing_results
                WHERE analysis_id = ?
                ORDER BY created_at DESC
                """,
                (analysis_id,)
            )
            
            return [
                {
                    "fuzz_id": row["fuzz_id"],
                    "analysis_id": row["analysis_id"],
                    "results": json.loads(row["results"]) if row["results"] else {},
                    "status": row["status"],
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"]
                }
                for row in rows
            ]
        except Exception as e:
            self.logger.error(f"Error listing fuzzing results: {e}", exc_info=True)
            return []

    async def update_fuzzing_status(self, analysis_id: str, status: str) -> None:
        """
        Update fuzzing status.
        
        Args:
            analysis_id: Analysis ID
            status: New status
        """
        try:
            await self._ensure_fuzzing_table_exists()
            
            await self.db.execute(
                """
                UPDATE binary_fuzzing_results
                SET status = ?, updated_at = ?
                WHERE analysis_id = ?
                """,
                (status, time.time(), analysis_id)
            )
            
            # Update analysis results
            analysis = await self.get_analysis(analysis_id)
            if analysis:
                results = dict(analysis.get("results") or {})
                if "fuzzing" in results:
                    results["fuzzing"]["status"] = status
                    await self.save_analysis(
                        analysis_id,
                        analysis.get("file_path", ""),
                        analysis.get("file_hash", ""),
                        analysis.get("analysis_type", "comprehensive"),
                        results,
                        analysis.get("status", "completed"),
                        analysis.get("progress")
                    )
        except Exception as e:
            self.logger.error(f"Error updating fuzzing status: {e}", exc_info=True)
            raise

    async def _ensure_fuzzing_table_exists(self) -> None:
        """Ensure fuzzing results table exists."""
        try:
            # Ensure database is connected and not a coroutine
            if hasattr(self.db, '__await__'):
                self.db = await self.db
            # Ensure connection is established (works for both SQLite and PostgreSQL)
            if hasattr(self.db, 'connect'):
                try:
                    # For SQLite, check _conn attribute
                    if hasattr(self.db, '_conn') and self.db._conn is None:
                        await self.db.connect()
                    # For PostgreSQL, check _pool attribute
                    elif hasattr(self.db, '_pool') and self.db._pool is None:
                        await self.db.connect()
                    # If neither attribute exists, try to connect anyway
                    elif not hasattr(self.db, '_conn') and not hasattr(self.db, '_pool'):
                        await self.db.connect()
                except Exception:
                    # Connection might already be established, continue
                    pass
            
            await self.db.execute(
                """
                CREATE TABLE IF NOT EXISTS binary_fuzzing_results (
                    fuzz_id TEXT PRIMARY KEY,
                    analysis_id TEXT NOT NULL,
                    results TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'running',
                    created_at DOUBLE PRECISION NOT NULL,
                    updated_at DOUBLE PRECISION NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES binary_analyses(analysis_id)
                )
                """
            )

            # Migrate pre-existing tables whose created_at/updated_at were
            # created as TEXT. On PostgreSQL a float bound to a TEXT column is
            # rejected with "expected str, got float", so widen them to
            # DOUBLE PRECISION to match the time.time() values we store.
            if isinstance(self.db, PostgreSQLDatabase):
                for column in ("created_at", "updated_at"):
                    try:
                        await self.db.execute(
                            f"ALTER TABLE binary_fuzzing_results "
                            f"ALTER COLUMN {column} TYPE DOUBLE PRECISION "
                            f"USING {column}::double precision"
                        )
                    except Exception as e:
                        # Already the right type, or table is brand new.
                        self.logger.debug(f"Fuzzing {column} type migration note: {e}")
        except Exception as e:
            self.logger.debug(f"Fuzzing table creation note: {e}")


# Dependency injection
_binary_analysis_service: Optional[BinaryAnalysisService] = None


async def get_binary_analysis_service() -> BinaryAnalysisService:
    """Get binary analysis service instance."""
    global _binary_analysis_service
    if _binary_analysis_service is None:
        from siorf.api.dependencies import get_database
        db = await get_database()
        # Ensure database is connected and not a coroutine
        if hasattr(db, '__await__'):
            db = await db
        # Ensure database connection is established
        if hasattr(db, 'connect'):
            try:
                if hasattr(db, '_conn') and db._conn is None:
                    await db.connect()
                elif hasattr(db, '_pool') and db._pool is None:
                    await db.connect()
            except Exception:
                pass  # Connection might already be established
        _binary_analysis_service = BinaryAnalysisService(db)
    return _binary_analysis_service
