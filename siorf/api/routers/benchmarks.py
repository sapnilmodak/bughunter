"""Phase 4 scanner accuracy benchmark API."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.benchmark_service import BenchmarkService, get_benchmark_service

router = APIRouter(prefix="/api/v1/benchmarks", tags=["benchmarks"])


def _model_dict(model: BaseModel) -> Dict[str, Any]:
    if hasattr(model, "model_dump"):
        return model.model_dump(exclude_none=True)
    return model.dict(exclude_none=True)


class BenchmarkGatePayload(BaseModel):
    min_precision: Optional[float] = Field(None, ge=0, le=1)
    min_recall: Optional[float] = Field(None, ge=0, le=1)
    min_f1: Optional[float] = Field(None, ge=0, le=1)
    max_false_positive_rate: Optional[float] = Field(None, ge=0, le=1)
    min_evidence_tier: Optional[str] = Field(None, pattern="^(weak|probable|confirmed)$")


class BenchmarkRunCreate(BaseModel):
    dataset_id: str = Field("external-target-suite", min_length=1)
    source_label: Optional[str] = None
    gate: Optional[BenchmarkGatePayload] = None


class BenchmarkImportCreate(BaseModel):
    dataset_id: str = Field("external-import", min_length=1)
    source_label: str = Field("Imported benchmark report", min_length=1)
    report: Dict[str, Any]


@router.get("/datasets")
async def list_datasets(
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> List[Dict[str, Any]]:
    return service.list_datasets()


@router.get("/summary")
async def get_summary(
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    return await service.summary()


@router.get("/runs")
async def list_runs(
    dataset_id: Optional[str] = Query(None),
    passed: Optional[bool] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> List[Dict[str, Any]]:
    return await service.list_runs(dataset_id=dataset_id, passed=passed, limit=limit, offset=offset)


@router.post("/runs")
async def start_run(
    payload: BenchmarkRunCreate,
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    try:
        return await service.run_dataset(
            payload.dataset_id,
            gate=_model_dict(payload.gate) if payload.gate else None,
            source_label=payload.source_label,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/runs/import")
async def import_report(
    payload: BenchmarkImportCreate,
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    if "metrics" not in payload.report or "counts" not in payload.report:
        raise HTTPException(status_code=400, detail="Benchmark report must include metrics and counts")
    return await service.save_report(
        dataset_id=payload.dataset_id,
        source_label=payload.source_label,
        report=payload.report,
    )


@router.get("/runs/{run_id}")
async def get_run(
    run_id: str,
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    run = await service.get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Benchmark run not found")
    return run


@router.delete("/runs/{run_id}")
async def delete_run(
    run_id: str,
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_DELETE)),
) -> Dict[str, Any]:
    run = await service.get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Benchmark run not found")
    await service.delete_run(run_id)
    return {"status": "deleted", "run_id": run_id}


@router.get("/runs/{run_id}/export.json")
async def export_run(
    run_id: str,
    service: BenchmarkService = Depends(get_benchmark_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Response:
    run = await service.get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Benchmark run not found")
    return Response(
        content=json.dumps(run.get("report") or {}, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="phase4-benchmark-{run_id}.json"'},
    )
