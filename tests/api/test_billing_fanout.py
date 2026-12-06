"""The real launch paths under plan limits: a recon deep scan is charged for every web scan it chains,
and a request answered with an already running scan costs nothing."""
from types import SimpleNamespace

from siorf.api.routers import recon
from siorf.api.services.scan_service import ScanService
from siorf.billing import entitlements
from test_billing_entitlements import ALICE, run


class _Targets:
    async def is_authorized(self, target):
        return True, {}


def test_recon_deep_scan_charges_each_chained_scan_and_stops_at_the_quota(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        await grant(["asm", "core_scans"], max_scans=3)

        async def database():
            return db

        monkeypatch.setattr(recon, "get_database", database)
        monkeypatch.setattr("siorf.api.dependencies.get_database", database)

        class Scans:
            async def create_scan(self, target, **_):
                reused = target.startswith("https://b.")
                if reused:
                    await entitlements.release_current()  # what ScanService does for an existing scan
                return SimpleNamespace(job_id=target, target=target), reused

        results = {"subdomains": [{"name": f"{n}.example.test"} for n in "abcd"]}
        async with entitlements.entitled(db, ALICE, ("A",), "recon", ("web_scan",)):
            billing = entitlements.current_billing()
        outcome = await recon._launch_deep_web_scans(
            "example.test", results, Scans(), _Targets(), "alice", 25, billing=billing)
        # 1 for the recon run, then a and c; b already ran; d and the root exceed the quota of 3.
        assert await used() == 3
        assert [s["target"].split("//")[1].split(".")[0] for s in outcome["scans"]] == ["a", "b", "c"]
        assert outcome["skipped_count"] == 2 and "used up" in outcome["skipped"][0]["reason"]

    run(tmp_path, monkeypatch, body)


def test_scan_service_gives_the_unit_back_when_it_returns_an_existing_scan(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        await grant(["core_scans"], max_scans=5)
        existing = SimpleNamespace(job_id="running", config={"_owner_user_id": "alice"})

        async def nothing(*_):
            return None

        async def active(_):
            return 1

        async def job(_):
            return existing

        async def authorized(self, target):
            return True, {}

        monkeypatch.setattr(
            "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository.is_authorized", authorized)
        service = ScanService.__new__(ScanService)
        service.logger = SimpleNamespace(info=lambda *a: None, error=lambda *a, **k: None)
        service.orchestrator = SimpleNamespace(
            storage=db, _ensure_storage=nothing, count_active_scans_for_target=active,
            get_active_job_for_target=job)

        async def valid(*_):
            return True, []

        service.validate_scan_config = valid
        service._can_view = lambda *_: True
        async with entitlements.entitled(db, ALICE, ("A",), "web_scan"):
            assert await used() == 1
            assert await service.create_scan("https://example.test", requesting_user=ALICE) == (existing, True)
        assert await used() == 0

    run(tmp_path, monkeypatch, body)
