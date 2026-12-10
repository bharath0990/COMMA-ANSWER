"""Sliding-window rate limiters (in-memory single-worker & shared fail-closed Redis)."""

import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from threading import Lock
from typing import Any, Optional, Protocol


@dataclass(frozen=True)
class RateLimitPolicy:
    """Target rate limits enforced across licensing and admin endpoints."""

    window_seconds: int = 60
    challenge_requests_per_ip: int = 30
    activation_attempts_per_ip: int = 10
    activation_attempts_per_key_id: int = 10
    license_verify_attempts_per_ip: int = 60
    admin_login_attempts_per_ip: int = 10
    admin_login_attempts_per_account: int = 8
    admin_mfa_attempts_per_session: int = 6


DEFAULT_RATE_LIMIT_POLICY = RateLimitPolicy()

# Authentication, MFA, challenge, and activation buckets must NEVER fail open.
SENSITIVE_RATE_LIMIT_BUCKETS = frozenset(
    {
        "admin_login_ip",
        "admin_login_acct",
        "admin_mfa",
        "license_activate_ip",
        "license_activate_key",
        "license_deactivate_ip",
        "challenge_issue",
    }
)

_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_req = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= max_req then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry_ms = window_ms
  if oldest[2] ~= nil then
    retry_ms = math.max(1000, tonumber(oldest[2]) + window_ms - now_ms)
  end
  return {0, math.ceil(retry_ms / 1000)}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, 0}
"""


class RateLimiterUnavailableError(RuntimeError):
    """Raised when a shared rate-limiter backend is unavailable on a sensitive bucket."""


class RateLimiterBackend(Protocol):
    def allow(
        self, key: str, max_requests: int, window_seconds: int
    ) -> tuple[bool, int]: ...

    def reset(self) -> None: ...


class SlidingWindowRateLimiter:
    """Thread-safe bounded in-memory sliding-window rate limiter (single-worker mode)."""

    def __init__(self, max_buckets: int = 10_000) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._max_buckets = max_buckets
        self._lock = Lock()

    def allow(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        """Record request if within quota; returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            if key not in self._buckets and len(self._buckets) >= self._max_buckets:
                self._prune_expired_locked(cutoff)
                if len(self._buckets) >= self._max_buckets:
                    oldest_key = next(iter(self._buckets))
                    del self._buckets[oldest_key]

            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def _prune_expired_locked(self, cutoff: float) -> None:
        stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
        for k in stale:
            del self._buckets[k]

    def reset(self) -> None:
        """Clear all rate-limit counters (useful in test fixtures)."""
        with self._lock:
            self._buckets.clear()


class RedisSlidingWindowRateLimiter:
    """Shared Redis-backed sliding-window limiter for multi-worker deployments.

    Fails CLOSED (`RateLimiterUnavailableError`) on sensitive authentication,
    MFA, challenge, and activation endpoints when Redis is unreachable.
    """

    def __init__(
        self,
        *,
        redis_url: str = "",
        redis_client: Optional[Any] = None,
        fail_closed_sensitive: bool = True,
        key_prefix: str = "ca_rl:",
    ) -> None:
        self._fail_closed_sensitive = fail_closed_sensitive
        self._key_prefix = key_prefix
        self._fallback_local = SlidingWindowRateLimiter(max_buckets=5_000)

        if redis_client is not None:
            self._redis = redis_client
        else:
            if not redis_url:
                raise ValueError("redis_url or redis_client is required.")
            try:
                import redis as redis_lib  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "REDIS_URL is configured but the 'redis' package is not installed."
                ) from exc
            self._redis = redis_lib.Redis.from_url(
                redis_url,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
                decode_responses=False,
            )

    def allow(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        bucket = key.split(":", 1)[0]
        namespaced = f"{self._key_prefix}{key}"
        now_ms = int(time.time() * 1000)
        window_ms = int(window_seconds) * 1000
        member = f"{now_ms}:{secrets.token_hex(6)}"

        try:
            res = self._redis.eval(
                _REDIS_SLIDING_WINDOW_LUA,
                1,
                namespaced,
                now_ms,
                window_ms,
                int(max_requests),
                member,
            )
            allowed_int, retry_after = int(res[0]), int(res[1])
            return allowed_int == 1, retry_after
        except Exception as exc:
            if bucket in SENSITIVE_RATE_LIMIT_BUCKETS and self._fail_closed_sensitive:
                raise RateLimiterUnavailableError(
                    "Shared rate-limiting service unavailable for sensitive endpoint."
                ) from exc
            # Non-sensitive endpoints fall back strictly to a tightened local ceiling
            return self._fallback_local.allow(key, max(1, max_requests // 2), window_seconds)

    def reset(self) -> None:
        self._fallback_local.reset()


def create_rate_limiter(
    *,
    redis_url: str = "",
    fail_closed_sensitive: bool = True,
) -> RateLimiterBackend:
    """Select Redis limiter when REDIS_URL is configured; otherwise single-process limiter."""
    cleaned = (redis_url or "").strip()
    if cleaned and "CHANGE_ME" not in cleaned:
        return RedisSlidingWindowRateLimiter(
            redis_url=cleaned,
            fail_closed_sensitive=fail_closed_sensitive,
        )
    return SlidingWindowRateLimiter()


def compute_lockout_duration(
    failed_attempts: int,
    max_attempts: int,
    base_lockout_minutes: int,
) -> timedelta:
    """Compute progressive lockout duration once failed_attempts reaches threshold."""
    if failed_attempts < max_attempts:
        return timedelta(0)
    exponent = min(failed_attempts - max_attempts, 4)
    minutes = min(base_lockout_minutes * (2**exponent), 240)
    return timedelta(minutes=minutes)
