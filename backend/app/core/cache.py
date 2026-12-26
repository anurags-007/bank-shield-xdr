"""Thread-safe, memory-bounded TTL caches with explicit invalidation and telemetry."""

import threading
import time
from collections import OrderedDict
from typing import Any


class BoundedTTLCache:
    """Thread-safe LRU + TTL bounded cache. Never store mutable balances or auth decisions."""

    def __init__(self, name: str, *, maxsize: int = 512, ttl_seconds: float = 30.0) -> None:
        self.name = name
        self.maxsize = max(8, maxsize)
        self.ttl_seconds = max(1.0, ttl_seconds)
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key: str) -> Any | None:
        now = time.monotonic()
        with self._lock:
            item = self._store.get(key)
            if item is None:
                self.misses += 1
                return None
            exp_ts, val = item
            if exp_ts <= now:
                del self._store[key]
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1
            return val

    def set(self, key: str, value: Any, *, ttl_seconds: float | None = None) -> None:
        ttl = self.ttl_seconds if ttl_seconds is None else max(0.5, ttl_seconds)
        exp_ts = time.monotonic() + ttl
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (exp_ts, value)
            while len(self._store) > self.maxsize:
                self._store.popitem(last=False)
                self.evictions += 1

    def invalidate(self, key_or_prefix: str | None = None) -> int:
        with self._lock:
            if key_or_prefix is None:
                n = len(self._store)
                self._store.clear()
                return n
            keys = [k for k in self._store if k == key_or_prefix or k.startswith(key_or_prefix)]
            for k in keys:
                del self._store[k]
            return len(keys)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total = self.hits + self.misses
            return {
                "name": self.name,
                "entries": len(self._store),
                "maxsize": self.maxsize,
                "ttl_seconds": self.ttl_seconds,
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
                "hit_rate_pct": round(100.0 * self.hits / total, 2) if total else 0.0,
            }


rbac_cache = BoundedTTLCache("rbac_roles_perms", maxsize=256, ttl_seconds=15.0)
catalog_cache = BoundedTTLCache("static_catalogs", maxsize=512, ttl_seconds=300.0)
siem_rule_cache = BoundedTTLCache("siem_rule_conditions", maxsize=512, ttl_seconds=120.0)

ALL_CACHES = (rbac_cache, catalog_cache, siem_rule_cache)


def get_all_cache_stats() -> list[dict[str, Any]]:
    return [c.stats() for c in ALL_CACHES]


def invalidate_all_caches() -> dict[str, int]:
    return {c.name: c.invalidate() for c in ALL_CACHES}
