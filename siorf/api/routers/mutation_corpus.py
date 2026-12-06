"""
Mutation corpus workbench API. Corpora are private to the user who created them (administrators
included). It generates and exports data only; there is no route that sends it anywhere.
"""

from functools import wraps
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.api.services import mutation_corpus_service as corpus
from siorf.core.limitless_engine import HARD_MAX_UNIQUE

router = APIRouter(prefix="/api/v1/mutation-corpus", tags=["mutation-corpus"])

READ = Depends(require_permission(Permission.SCANS_READ))
WRITE = Depends(require_permission(Permission.SCANS_CREATE))

_services: Dict[int, corpus.MutationCorpusService] = {}


async def get_corpus_service(db=Depends(get_database)) -> corpus.MutationCorpusService:
    service = _services.get(id(db))
    if service is None or service.db is not db:
        service = _services[id(db)] = corpus.MutationCorpusService(db)
    return service


Service = Depends(get_corpus_service)


def _owner(user: Dict[str, Any]) -> str:
    owner = str(user.get("user_id") or "")
    if not owner:
        raise HTTPException(status_code=403, detail="No user identity")
    return owner


def _guard(handler):
    @wraps(handler)
    async def inner(*args, **kwargs):
        try:
            return await handler(*args, **kwargs)
        except corpus.CorpusError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))

    return inner


class CreateCorpus(BaseModel):
    name: str = Field(..., min_length=1, max_length=corpus.MAX_NAME_LENGTH)


class Input(BaseModel):
    # 8192 characters comfortably covers the 4096-byte item limit in base64.
    data: str = Field(..., min_length=1, max_length=8192)
    encoding: Literal["text", "base64"] = "text"


class AddSeeds(BaseModel):
    seeds: List[Input] = Field(..., min_length=1, max_length=corpus.MAX_SEEDS_PER_REQUEST)


class Generate(BaseModel):
    count: int = Field(200, ge=1, le=HARD_MAX_UNIQUE)
    operators: Optional[List[str]] = Field(None, max_length=32)
    dictionary: Optional[List[Input]] = Field(None, max_length=corpus.MAX_DICTIONARY_TOKENS)
    rng_seed: Optional[int] = Field(None, ge=0, le=corpus.MAX_RNG_SEED)


@router.get("/limits")
async def get_limits(user=READ):
    return corpus.limits()


@router.get("/corpora")
@_guard
async def list_corpora(user=READ, service=Service):
    return {"items": await service.list_corpora(_owner(user))}


@router.post("/corpora", status_code=201)
@_guard
async def create_corpus(body: CreateCorpus, user=WRITE, service=Service):
    return await service.create_corpus(_owner(user), body.name)


@router.get("/corpora/{corpus_id}")
@_guard
async def get_corpus(corpus_id: str, user=READ, service=Service):
    return await service.get_corpus(_owner(user), corpus_id)


@router.delete("/corpora/{corpus_id}")
@_guard
async def delete_corpus(corpus_id: str, user=WRITE, service=Service):
    await service.delete_corpus(_owner(user), corpus_id)
    return {"deleted": corpus_id}


@router.post("/corpora/{corpus_id}/seeds")
@_guard
async def add_seeds(corpus_id: str, body: AddSeeds, user=WRITE, service=Service):
    return await service.add_seeds(_owner(user), corpus_id, [seed.model_dump() for seed in body.seeds])


@router.post("/corpora/{corpus_id}/generate")
@_guard
async def generate(corpus_id: str, body: Generate, user=WRITE, service=Service):
    return await service.generate(
        _owner(user), corpus_id, body.count, operators=body.operators,
        dictionary=[token.model_dump() for token in body.dictionary or []], rng_seed=body.rng_seed,
    )


@router.get("/corpora/{corpus_id}/items")
@_guard
async def list_items(
    corpus_id: str, kind: Optional[Literal["seed", "mutation"]] = None, limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0), user=READ, service=Service,
):
    return await service.list_items(_owner(user), corpus_id, kind, limit, offset)


@router.delete("/corpora/{corpus_id}/items/{item_id}")
@_guard
async def delete_item(corpus_id: str, item_id: str, user=WRITE, service=Service):
    await service.delete_item(_owner(user), corpus_id, item_id)
    return {"deleted": item_id}


@router.delete("/corpora/{corpus_id}/mutations")
@_guard
async def clear_mutations(corpus_id: str, user=WRITE, service=Service):
    return {"deleted": await service.clear_mutations(_owner(user), corpus_id)}


@router.get("/corpora/{corpus_id}/export")
@_guard
async def export_corpus(
    corpus_id: str, export_format: Literal["jsonl", "zip"] = Query("jsonl", alias="format"), user=READ, service=Service,
):
    content, media_type, filename = await service.export(_owner(user), corpus_id, export_format)
    return Response(
        content=content, media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-Content-Type-Options": "nosniff"},
    )
