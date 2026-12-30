"""Add-on packages: installed Python packages that add to Redline by declaring entry points.

  redline.commands   a function that is given the subparsers and adds commands
  redline.probes     a function that returns a list of Probe
  redline.mappings   a function that returns framework references for the add-on's own checks:
                     {probe id or command: {"owasp" | "atlas" | "nist" | "aml": [ids]}}
  redline.scan       an object with add_arguments(parser) and after_scan(args, report), and
                     before_scan(args) if it needs one; see the functions of those names

An add-on that can't be loaded is an error, because running without it would check less than the
user thinks. REDLINE_NO_ADDONS=1 turns all of them off.
"""
from __future__ import annotations

import contextlib
import functools
import os
from argparse import Namespace
from collections.abc import Iterable, Iterator
from importlib.metadata import EntryPoint, entry_points
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .probes import Probe


class AddonError(ValueError):
    """An installed add-on can't be used."""


@functools.cache
def _entry_points(group: str) -> list[EntryPoint]:
    if os.environ.get("REDLINE_NO_ADDONS") == "1":
        return []
    return sorted(entry_points(group=group), key=lambda ep: ep.name)


def _package(ep: EntryPoint) -> str:
    return f"{ep.dist.name} {ep.dist.version}" if ep.dist else ep.value


@contextlib.contextmanager
def _loading(ep: EntryPoint) -> Iterator[None]:
    """Say which add-on it was when one fails to load."""
    try:
        yield
    except (Exception, SystemExit) as e:  # noqa: BLE001 - an add-on can fail in any way
        raise AddonError(f"the add-on {_package(ep)} can't be loaded: {type(e).__name__}: {e}. "
                         "Fix or uninstall it, or set REDLINE_NO_ADDONS=1 to run without "
                         "add-ons.") from e


def installed() -> list[str]:
    """Name and version of every add-on package."""
    groups = ("redline.commands", "redline.probes", "redline.mappings", "redline.scan")
    return sorted({_package(ep) for group in groups for ep in _entry_points(group)})


def register(sub) -> None:
    """Add the add-ons' commands and `scan` options to the command line. Their probes and
    mappings are loaded here too, so a broken one shows up now and not after a long scan."""
    if not installed():
        return
    from .probes import all_probes
    for ep in _entry_points("redline.commands"):
        with _loading(ep):
            ep.load()(sub)
    for ep in _entry_points("redline.scan"):
        with _loading(ep):
            ep.load().add_arguments(sub.choices["scan"])
    all_probes()
    mappings()


def add_probes(built_in: Iterable[Probe]) -> list[Probe]:
    """The built-in probes, then the add-ons' ones. Results are kept by probe id, so an add-on
    can't use one that is taken."""
    probes = list(built_in)
    taken = {p.id for p in probes}
    for ep in _entry_points("redline.probes"):
        with _loading(ep):
            for p in ep.load()():
                if p.id in taken:
                    raise ValueError(f"there is already a probe {p.id}")
                taken.add(p.id)
                probes.append(p)
    return probes


@functools.cache
def mappings() -> dict[str, dict[str, list[str]]]:
    """Framework references for the add-ons' own checks, by probe id or command."""
    from .core.compliance import _MAP, ATLAS, OWASP
    from .core.nist import AML
    known: dict[str, Iterable[str]] = {"owasp": OWASP, "atlas": ATLAS, "aml": AML}
    found: dict[str, dict[str, list[str]]] = {}
    for ep in _entry_points("redline.mappings"):
        with _loading(ep):
            for check, refs in ep.load()().items():
                if check in _MAP or check in found:
                    raise ValueError(f"there is already a mapping for {check}")
                unknown = sorted(refs.keys() - {*known, "nist"}) + [
                    i for framework in known for i in refs.get(framework, [])
                    if i not in known[framework]]
                if unknown:
                    raise ValueError(f"{check} is mapped to unknown ids: {', '.join(unknown)}")
                found[check] = refs
    return found


def before_scan(args: Namespace) -> dict[str, Any]:
    """Let the add-ons check their options before anything is sent. Returns the extra arguments
    for run_scan() that they ask for."""
    extra: dict[str, Any] = {}
    for ep in _entry_points("redline.scan"):
        addon = ep.load()
        if hasattr(addon, "before_scan"):
            extra.update(addon.before_scan(args) or {})
    return extra


def after_scan(args: Namespace, report: dict) -> int | None:
    """Give the add-ons the JSON report, plus what changed since the --baseline. Returns the
    highest exit code they gave the findings, or None if they leave that to --fail-on."""
    codes = [ep.load().after_scan(args, report) for ep in _entry_points("redline.scan")]
    return max((c for c in codes if c is not None), default=None)
