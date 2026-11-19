from prober import (
    PRODUCTION_TIER,
    STAGING_TIER,
    GoneError,
    HealthTracker,
    Prober,
    ResultSink,
    Settings,
    StorageError,
    build_rows,
    create_app,
    due_tiers,
    run_tier,
)
from fastapi.testclient import TestClient


def test_settings() -> Settings:
    return Settings(
        database_url="unused",
        staging_interval_seconds=300,
        production_interval_seconds=3600,
    )


class FakeAuth:
    def __init__(self):
        self.signins = 0

    def signin(self):
        self.signins += 1
        return "tok"


class FakeStore:
    """Storage + inventory share one object set, like MinIO under the API."""

    def __init__(self, fail_step=None):
        self.objects: dict[str, bytes] = {}
        self.upload_buckets: list[str] = []
        self.deleted: list[str] = []
        self.fail_step = fail_step

    def upload(self, token, bucket, name, data):
        assert token == "tok"
        self.upload_buckets.append(bucket)
        file_id = f"file-{name}"
        self.objects[file_id + "/" + name] = data
        return file_id

    def download(self, token, file_id):
        if self.fail_step == "download":
            raise StorageError("boom")
        for key, data in self.objects.items():
            if key.startswith(file_id + "/"):
                return data
        raise GoneError(file_id)

    def remove(self, token, file_id):
        self.deleted.append(file_id)
        for key in [k for k in self.objects if k.startswith(file_id + "/")]:
            del self.objects[key]


class FakeInventory:
    def __init__(self, store: FakeStore):
        self.store = store

    def keys_containing(self, fragment):
        return [k for k in self.store.objects if fragment in k]


class RecordingSink:
    def __init__(self):
        self.rows = []

    def append(self, rows):
        self.rows.extend(rows)


def test_due_tiers_split_cadence():
    assert set(due_tiers(10**6, {}, 300, 3600)) == {STAGING_TIER, PRODUCTION_TIER}
    assert due_tiers(100.0, {STAGING_TIER: 0.0, PRODUCTION_TIER: 0.0}, 300, 3600) == []
    assert due_tiers(400.0, {STAGING_TIER: 0.0, PRODUCTION_TIER: 0.0}, 300, 3600) == [STAGING_TIER]


def test_two_strikes_per_tier():
    tracker = HealthTracker()
    tracker.record(STAGING_TIER, False)
    assert tracker.is_healthy()
    tracker.record(STAGING_TIER, False)
    assert not tracker.is_healthy()
    assert tracker.unhealthy_tiers() == [STAGING_TIER]
    tracker.record(STAGING_TIER, True)
    assert tracker.is_healthy()


def test_full_round_trip_passes_and_cleans_up():
    settings = test_settings()
    store = FakeStore()
    ok, steps, run_id = run_tier(STAGING_TIER, "vg-staging", settings,
                                 FakeAuth(), store, FakeInventory(store))
    assert ok
    assert all(s.ok for s in steps)
    assert store.objects == {}
    assert any(s.step == "gone_404" for s in steps)


def test_failed_download_still_cleans_up():
    settings = test_settings()
    store = FakeStore(fail_step="download")
    ok, steps, run_id = run_tier(STAGING_TIER, "vg-staging", settings,
                                 FakeAuth(), store, FakeInventory(store))
    assert not ok
    assert store.objects == {}
    assert any(s.step == "cleanup" and s.ok for s in steps)


def test_tick_uses_tier_buckets_and_flips_health_after_two_strikes():
    settings = test_settings()
    store = FakeStore()
    sink = RecordingSink()
    client = TestClient(create_app(settings, FakeAuth(), store,
                                   FakeInventory(store), sink, start_loop=False))
    prober = client.app.state.prober
    prober.tick(10**6)
    assert set(store.upload_buckets) == {"vg-staging", "vg-production"}
    assert client.get("/healthz").status_code == 200
    assert sink.rows and all(set(r) == {"run_id", "tier", "step", "ok",
                                        "latency_ms", "detail"} for r in sink.rows)

    store.fail_step = "download"
    prober.tick(10**6 + 400)
    assert client.get("/healthz").status_code == 200
    prober.tick(10**6 + 800)
    unhealthy = client.get("/healthz")
    assert unhealthy.status_code == 503
    assert STAGING_TIER in unhealthy.json()["tiers"]
