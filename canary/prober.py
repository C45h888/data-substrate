"""Storage canary sidecar: scheduled proof that MinIO-backed object storage works.

Runs VPS-local over loopback as a dedicated Auth user (the exact human upload
path), tier by tier: staging round-trips every few minutes, production writes
hourly, each under a unique canary prefix with guaranteed cleanup. Results go
to an append-only table; two consecutive per-tier failures flip /healthz to
503 so the runtime marks storage unhealthy. The DB sink is best-effort: a
sink outage never masks a storage verdict.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse

AUDIT_LOGGER = logging.getLogger("canary.prober")

STAGING_TIER = "staging"
PRODUCTION_TIER = "production"
UNHEALTHY_STRIKES = 2


@dataclass(frozen=True)
class Settings:
    database_url: str
    auth_url: str = "http://auth:4000/v1"
    storage_url: str = "http://storage:5000"
    s3_endpoint: str = "http://minio:9000"
    s3_access_key: str = ""
    s3_secret_key: str = ""
    s3_bucket: str = "nhost"
    canary_email: str = ""
    canary_password: str = ""
    staging_bucket: str = "vg-staging"
    production_bucket: str = "vg-production"
    staging_interval_seconds: int = 300
    production_interval_seconds: int = 3600
    tick_seconds: int = 30
    signin_path: str = "/signin/emailpassword"
    upload_path: str = "/v1/files/upload"
    file_path_template: str = "/v1/files/{id}"
    request_timeout_seconds: float = 15.0

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.environ["CANARY_DATABASE_URL"],
            auth_url=os.getenv("CANARY_AUTH_URL", "http://auth:4000/v1").rstrip("/"),
            storage_url=os.getenv("CANARY_STORAGE_URL", "http://storage:5000").rstrip("/"),
            s3_endpoint=os.getenv("CANARY_S3_ENDPOINT", "http://minio:9000").rstrip("/"),
            s3_access_key=os.getenv("CANARY_S3_ACCESS_KEY", ""),
            s3_secret_key=os.getenv("CANARY_S3_SECRET_KEY", ""),
            s3_bucket=os.getenv("CANARY_S3_BUCKET", "nhost"),
            canary_email=os.getenv("CANARY_AUTH_EMAIL", ""),
            canary_password=os.getenv("CANARY_AUTH_PASSWORD", ""),
            staging_bucket=os.getenv("CANARY_STAGING_BUCKET", "vg-staging"),
            production_bucket=os.getenv("CANARY_PROD_BUCKET", "vg-production"),
            staging_interval_seconds=int(os.getenv("CANARY_STAGING_SECONDS", "300")),
            production_interval_seconds=int(os.getenv("CANARY_PROD_SECONDS", "3600")),
            tick_seconds=int(os.getenv("CANARY_TICK_SECONDS", "30")),
        )


@dataclass
class StepResult:
    step: str
    ok: bool
    latency_ms: int | None = None
    detail: str | None = None


def due_tiers(
    now: float,
    last_run: dict[str, float],
    staging_interval: int,
    production_interval: int,
) -> list[str]:
    """Tiers whose cadence elapsed. Pure function of clock and last-run map."""
    due = []
    if now - last_run.get(STAGING_TIER, 0.0) >= staging_interval:
        due.append(STAGING_TIER)
    if now - last_run.get(PRODUCTION_TIER, 0.0) >= production_interval:
        due.append(PRODUCTION_TIER)
    return due


class HealthTracker:
    """Two-strike rule counted per tier: any tier at the limit flips unhealthy."""

    def __init__(self, limit: int = UNHEALTHY_STRIKES):
        self.limit = limit
        self.consecutive: dict[str, int] = {}

    def record(self, tier: str, ok: bool) -> None:
        self.consecutive[tier] = 0 if ok else self.consecutive.get(tier, 0) + 1

    def unhealthy_tiers(self) -> list[str]:
        return sorted(t for t, n in self.consecutive.items() if n >= self.limit)

    def is_healthy(self) -> bool:
        return not self.unhealthy_tiers()


def build_rows(run_id: str, tier: str, steps: list[StepResult]) -> list[dict[str, Any]]:
    return [
        {
            "run_id": run_id,
            "tier": tier,
            "step": s.step,
            "ok": s.ok,
            "latency_ms": s.latency_ms,
            "detail": s.detail,
        }
        for s in steps
    ]


class AuthClient(Protocol):
    def signin(self) -> str: ...


class StorageClient(Protocol):
    def upload(self, token: str, bucket: str, name: str, data: bytes) -> str: ...
    def download(self, token: str, file_id: str) -> bytes: ...
    def remove(self, token: str, file_id: str) -> None: ...


class InventoryClient(Protocol):
    def keys_containing(self, fragment: str) -> list[str]: ...


class ResultSink(Protocol):
    def append(self, rows: list[dict[str, Any]]) -> None: ...


class BestEffortPostgresSink:
    """Append-only INSERTs; a sink outage is logged, never masks a verdict."""

    def __init__(self, dsn: str):
        self.dsn = dsn

    def append(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        try:
            import psycopg

            with psycopg.connect(self.dsn, connect_timeout=2) as conn:
                with conn.cursor() as cur:
                    cur.executemany(
                        """
                        INSERT INTO platform.storage_canary_runs
                            (run_id, tier, step, ok, latency_ms, detail)
                        VALUES (%(run_id)s, %(tier)s, %(step)s, %(ok)s,
                                %(latency_ms)s, %(detail)s)
                        """,
                        rows,
                    )
                conn.commit()
        except Exception:
            AUDIT_LOGGER.warning("canary result sink write failed", exc_info=True)


def _timed(fn: Callable[[], Any], label: str, results: list[StepResult]) -> Any:
    start = time.monotonic()
    try:
        value = fn()
    except Exception as exc:
        results.append(
            StepResult(step=label, ok=False,
                       latency_ms=int((time.monotonic() - start) * 1000),
                       detail=f"{type(exc).__name__}")
        )
        raise
    results.append(
        StepResult(step=label, ok=True,
                   latency_ms=int((time.monotonic() - start) * 1000))
    )
    return value


def run_tier(
    tier: str,
    bucket: str,
    settings: Settings,
    auth: AuthClient,
    storage: StorageClient,
    inventory: InventoryClient,
) -> tuple[bool, list[StepResult], str]:
    """One tier round-trip with guaranteed cleanup. Returns (ok, steps, run_id)."""
    run_id = str(uuid.uuid4())
    tag = run_id[:8]
    name = f"canary-{tag}.bin"
    payload = f"canary:{tier}:{run_id}".encode()
    steps: list[StepResult] = []
    file_id: str | None = None
    try:
        token = _timed(auth.signin, "signin", steps)
        file_id = _timed(
            lambda: storage.upload(token, bucket, name, payload), "upload", steps
        )
        body = _timed(lambda: storage.download(token, file_id), "download", steps)
        if body != payload:
            steps.append(StepResult(step="byte_compare", ok=False, detail="mismatch"))
            return False, steps, run_id
        steps.append(StepResult(step="byte_compare", ok=True))
        present = _timed(
            lambda: inventory.keys_containing(tag), "minio_present", steps
        )
        if not present:
            steps.append(StepResult(step="minio_present", ok=False, detail="tag absent"))
            return False, steps, run_id
        _timed(lambda: storage.remove(token, file_id), "delete", steps)
        file_id = None
        try:
            storage.download(token, file_id or "")
            steps.append(StepResult(step="gone_404", ok=False, detail="still served"))
            return False, steps, run_id
        except GoneError:
            steps.append(StepResult(step="gone_404", ok=True))
        absent = _timed(
            lambda: inventory.keys_containing(tag), "minio_absent", steps
        )
        if absent:
            steps.append(StepResult(step="minio_absent", ok=False, detail="tag remains"))
            return False, steps, run_id
        return True, steps, run_id
    except (StorageError, AuthError):
        return False, steps, run_id
    finally:
        if file_id is not None:
            try:
                token = auth.signin()
                storage.remove(token, file_id)
                steps.append(StepResult(step="cleanup", ok=True))
            except Exception:
                steps.append(StepResult(step="cleanup", ok=False, detail="leaked"))
                AUDIT_LOGGER.warning("canary object leaked: %s", file_id)


class AuthError(Exception):
    pass


class StorageError(Exception):
    pass


class GoneError(StorageError):
    """The object is gone (HTTP 404): the expected post-delete state."""


class HttpxAuthClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    def signin(self) -> str:
        try:
            response = httpx.post(
                self.settings.auth_url + self.settings.signin_path,
                json={"email": self.settings.canary_email,
                      "password": self.settings.canary_password},
                timeout=self.settings.request_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise AuthError(str(exc)) from exc
        if response.status_code != 200:
            raise AuthError(f"signin HTTP {response.status_code}")
        try:
            return response.json()["session"]["accessToken"]
        except (ValueError, KeyError) as exc:
            raise AuthError("signin response missing accessToken") from exc


class HttpxStorageClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    def _file_url(self, file_id: str) -> str:
        return self.settings.storage_url + self.settings.file_path_template.format(id=file_id)

    def upload(self, token: str, bucket: str, name: str, data: bytes) -> str:
        try:
            response = httpx.post(
                self.settings.storage_url + self.settings.upload_path,
                headers={"Authorization": f"Bearer {token}"},
                data={"bucket-id": bucket},
                files={"file[]": (name, data, "application/octet-stream")},
                timeout=self.settings.request_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise StorageError(str(exc)) from exc
        if response.status_code not in (200, 201):
            raise StorageError(f"upload HTTP {response.status_code}")
        try:
            body = response.json()
        except ValueError as exc:
            raise StorageError("upload response not JSON") from exc
        item = body[0] if isinstance(body, list) else body.get("processedFiles", [body])[0] \
            if isinstance(body, dict) else None
        file_id = (item or {}).get("id") if isinstance(item, dict) else None
        if not file_id:
            raise StorageError("upload response missing id")
        return str(file_id)

    def download(self, token: str, file_id: str) -> bytes:
        try:
            response = httpx.get(
                self._file_url(file_id),
                headers={"Authorization": f"Bearer {token}"},
                timeout=self.settings.request_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise StorageError(str(exc)) from exc
        if response.status_code == 404:
            raise GoneError(file_id)
        if response.status_code != 200:
            raise StorageError(f"download HTTP {response.status_code}")
        return response.content

    def remove(self, token: str, file_id: str) -> None:
        try:
            response = httpx.delete(
                self._file_url(file_id),
                headers={"Authorization": f"Bearer {token}"},
                timeout=self.settings.request_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise StorageError(str(exc)) from exc
        if response.status_code not in (200, 204):
            raise StorageError(f"delete HTTP {response.status_code}")


class S3InventoryClient:
    """Physical-object check against MinIO. boto3 is imported lazily so unit
    tests and minimal installs never require it."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._client = None

    def _client_or_raise(self):
        if self._client is None:
            import boto3

            self._client = boto3.client(
                "s3",
                endpoint_url=self.settings.s3_endpoint,
                aws_access_key_id=self.settings.s3_access_key,
                aws_secret_access_key=self.settings.s3_secret_key,
                region_name="us-east-1",
            )
        return self._client

    def keys_containing(self, fragment: str) -> list[str]:
        try:
            client = self._client_or_raise()
            found = []
            token = None
            while True:
                kwargs: dict[str, Any] = {"Bucket": self.settings.s3_bucket, "MaxKeys": 1000}
                if token:
                    kwargs["ContinuationToken"] = token
                page = client.list_objects_v2(**kwargs)
                for obj in page.get("Contents", []):
                    if fragment in obj.get("Key", ""):
                        found.append(obj["Key"])
                if not page.get("IsTruncated"):
                    return found
                token = page.get("NextContinuationToken")
        except Exception as exc:
            raise StorageError(f"inventory: {exc}") from exc


@dataclass
class Prober:
    settings: Settings
    auth: AuthClient
    storage: StorageClient
    inventory: InventoryClient
    sink: ResultSink
    tracker: HealthTracker = field(default_factory=HealthTracker)
    last_run: dict[str, float] = field(default_factory=dict)

    def tick(self, now: float) -> list[str]:
        """Run due tiers. Returns tiers that failed this tick."""
        failed = []
        for tier in due_tiers(
            now, self.last_run,
            self.settings.staging_interval_seconds,
            self.settings.production_interval_seconds,
        ):
            bucket = (self.settings.staging_bucket if tier == STAGING_TIER
                      else self.settings.production_bucket)
            ok, steps, run_id = run_tier(tier, bucket, self.settings,
                                         self.auth, self.storage, self.inventory)
            self.sink.append(build_rows(run_id, tier, steps))
            self.tracker.record(tier, ok)
            self.last_run[tier] = now
            if not ok:
                failed.append(tier)
                AUDIT_LOGGER.warning("canary tier failed: %s run=%s", tier, run_id)
        return failed


def create_app(
    settings: Settings | None = None,
    auth: AuthClient | None = None,
    storage: StorageClient | None = None,
    inventory: InventoryClient | None = None,
    sink: ResultSink | None = None,
    start_loop: bool = True,
) -> FastAPI:
    settings = settings or Settings.from_env()
    prober = Prober(
        settings=settings,
        auth=auth or HttpxAuthClient(settings),
        storage=storage or HttpxStorageClient(settings),
        inventory=inventory or S3InventoryClient(settings),
        sink=sink or BestEffortPostgresSink(settings.database_url),
    )
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def healthz():
        if prober.tracker.is_healthy():
            return {"status": "ok"}
        return JSONResponse(
            status_code=503,
            content={"status": "unhealthy",
                     "tiers": prober.tracker.unhealthy_tiers()},
        )

    if not start_loop:
        app.state.prober = prober
        return app

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        stop = asyncio.Event()

        async def loop() -> None:
            while not stop.is_set():
                await asyncio.to_thread(prober.tick, time.time())
                try:
                    await asyncio.wait_for(stop.wait(), timeout=settings.tick_seconds)
                except asyncio.TimeoutError:
                    continue

        task = asyncio.create_task(loop())
        yield
        stop.set()
        await task

    app.router.lifespan_context = lifespan
    app.state.prober = prober
    return app
