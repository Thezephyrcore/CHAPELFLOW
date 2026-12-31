"""Bounded, non-PII authentication telemetry; fail open when Redis is unavailable."""
import logging
import math
import time
from collections import Counter
from functools import lru_cache

from django.conf import settings
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry

logger = logging.getLogger("chapelflow.auth.metrics")
PATHS = {f"/api/v1/auth/{name}/": name for name in ("login", "register", "refresh")}
BOUNDS = (100, 200, 300, 500, 700, 1000, 1500, 2000, 3000, 5000, 10000)
_pause_until = 0.0


@lru_cache(maxsize=1)
def _client(url):
    return Redis.from_url(url, socket_connect_timeout=0.15, socket_timeout=0.15, retry=Retry(NoBackoff(), 0), decode_responses=True)


def _key(hour):
    return f"chapelflow:auth-metrics:v1:{hour}"


class AuthMetricsMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        global _pause_until
        operation = PATHS.get(request.path)
        if request.method != "POST" or not operation:
            return self.get_response(request)
        started = time.perf_counter()
        response = self.get_response(request)
        duration = (time.perf_counter() - started) * 1000
        status = response.status_code
        response["Cache-Control"] = "no-store"
        logger.info("auth_request operation=%s status=%s duration_ms=%.1f", operation, status, duration)
        url = getattr(settings, "REDIS_URL", None)
        if url and time.monotonic() >= _pause_until:
            try:
                key = _key(int(time.time() // 3600))
                bucket = next((str(bound) for bound in BOUNDS if duration <= bound), "overflow")
                with _client(url).pipeline(transaction=True) as batch:
                    batch.hincrby(key, f"{operation}:status:{status // 100}", 1)
                    batch.hincrby(key, f"{operation}:latency:{bucket}", 1)
                    batch.expire(key, 90000)
                    batch.execute()
            except Exception:
                _pause_until = time.monotonic() + 60
        return response


def auth_metrics_snapshot():
    url = getattr(settings, "REDIS_URL", None)
    now = int(time.time() // 3600)
    result = {"available": False, "window": "current and previous 23 UTC hours", "operations": []}
    if not url:
        return result
    try:
        with _client(url).pipeline(transaction=False) as batch:
            for hour in range(now - 23, now + 1):
                batch.hgetall(_key(hour))
            counts = Counter()
            for entry in batch.execute():
                counts.update({key: int(value) for key, value in entry.items()})
        result["available"] = True
        for operation in PATHS.values():
            status_counts = [counts[f"{operation}:status:{n}"] for n in range(1, 6)]
            total = sum(status_counts)
            p95 = None
            overflow = False
            if total:
                cumulative = 0
                for bound in BOUNDS:
                    cumulative += counts[f"{operation}:latency:{bound}"]
                    if cumulative >= math.ceil(total * 0.95):
                        p95 = bound
                        break
                overflow = p95 is None
            result["operations"].append({"operation": operation, "requests": total, "success": status_counts[1], "client_errors": status_counts[3], "server_errors": status_counts[4], "p95_upper_ms": p95, "p95_overflow": overflow})
    except Exception:
        result["available"] = False
    return result
