"""Loads apis.toml, and a project's own additions, into lookup tables."""

from __future__ import annotations

import fnmatch
import re
import tomllib
from functools import lru_cache
from pathlib import Path

KINDS = {
    "source", "flash_read", "flash_write", "decrypt", "encrypt", "stream", "verify", "set_key",
    "hash", "hash_update", "hash_final", "mac", "mac_update", "mac_final", "compare", "kdf",
    "rng", "weak_rng", "time", "uid", "wipe", "memset", "copy", "strcopy", "alloc", "send",
    "log", "boot", "key_load", "halt", "pass", "pure", "strlen", "sprint", "parse", "seed", "stored", "cost", "find", "block", "stage", "activate", "hex",
}


class ApiError(ValueError):
    pass


class Spec(dict):
    """One API entry. spec.nonce is None when the entry has no such field."""

    __getattr__ = dict.get
    __hash__ = object.__hash__


@lru_cache(maxsize=None)
def words(name: str) -> frozenset[str]:
    parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)
    return frozenset(p.lower() for p in parts)


class Apis:
    def __init__(self, extra: list[Path] = ()):
        self.exact: dict[str, list[Spec]] = {}
        self.guesses: list[Spec] = []
        self.names: dict[str, set[str]] = {}
        self.regions: dict[str, list[str]] = {}
        self.mmio: dict[str, list[str]] = {}
        self._guess_cache: dict[str, Spec | None] = {}
        for path in [Path(__file__).with_name("apis.toml"), *extra]:
            self._read(Path(path))

    def _read(self, path: Path) -> None:
        try:
            data = tomllib.loads(path.read_text())
        except tomllib.TOMLDecodeError as e:
            raise ApiError(f"{path}: {e}") from None
        added = []
        for section in ("api", "guess"):
            for entry in data.get(section, []):
                kind = entry.get("kind")
                if kind not in KINDS or not entry.get("names"):
                    raise ApiError(f"{path}: [[{section}]] entry needs names and a known kind, got {entry}")
                spec = Spec(entry)
                if section == "guess":
                    added.append(spec)
                    continue
                for name in entry["names"]:
                    old = self.exact.get(name, [])
                    self.exact[name] = [spec] + [s for s in old if s.argc != spec.argc]
        self.guesses = added + self.guesses
        for table, target in (("names", self.names), ("regions", self.regions), ("mmio", self.mmio)):
            for key, values in data.get(table, {}).items():
                if table == "names":
                    target.setdefault(key, set()).update(values if key == "asserts" else (v.lower() for v in values))
                else:
                    target.setdefault(key, []).extend(values)

    def find(self, name: str, argc: int) -> Spec | None:
        for spec in self.exact.get(name, ()):
            if spec.argc is None or spec.argc == argc:
                return spec
        return None

    def guess(self, name: str) -> Spec | None:
        if name not in self._guess_cache:
            low = name.lower()

            def hit(patterns):
                return any(fnmatch.fnmatchcase(low, g.lower()) for g in patterns)

            self._guess_cache[name] = next(
                (s for s in self.guesses if hit(s["names"]) and not hit(s.get("except", ()))), None)
        return self._guess_cache[name]

    def is_a(self, kind: str, name: str) -> bool:
        return bool(words(name) & self.names[kind])

    def secret_name(self, name: str) -> bool:
        return self.is_a("secret", name) and not self.is_a("not_secret", name)

    def mac_name(self, name: str) -> bool:
        return self.is_a("mac", name) and not self.is_a("not_secret", name)

    def region_is(self, kind: str, region: str | None) -> bool:
        return bool(region) and any(fnmatch.fnmatchcase(region.upper(), g) for g in self.regions[kind])

    def mmio_clock(self, base: str, field: str) -> bool:
        return (any(fnmatch.fnmatchcase(base.upper(), g) for g in self.mmio["clock_base"])
                and field.upper() in self.mmio["clock_field"])

    def mmio_source(self, base: str, field: str) -> bool:
        return (any(fnmatch.fnmatchcase(base.upper(), g) for g in self.mmio["base"])
                and field.upper() in self.mmio["field"])
