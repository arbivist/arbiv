"""Locate and load the Arbiv v1 reference implementation."""
import importlib.util
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_candidates = [
    os.environ.get("ARBIV_REPO"),
    ROOT / "contrib" / "arbiv",
    ROOT.parent / "arbiv-core",
    ROOT.parent / "arbiv",
    ROOT,
]
ARBIV_ROOT = next(
    (Path(c).resolve() for c in _candidates if c and (Path(c) / "reference" / "arbiv.py").is_file()),
    None,
)
if ARBIV_ROOT is None:
    raise SystemExit(
        "error: could not locate reference/arbiv.py "
        "(place Arbiv Core in contrib/arbiv, ../arbiv-core, ../arbiv, or set ARBIV_REPO)"
    )

ARBIV_CLI = ARBIV_ROOT / "reference" / "arbiv.py"
_spec = importlib.util.spec_from_file_location("_arbiv_reference", ARBIV_CLI)
if _spec is None or _spec.loader is None:
    raise SystemExit(f"error: unable to load {ARBIV_CLI}")

arbiv = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = arbiv
_spec.loader.exec_module(arbiv)
if arbiv.MANIFEST_VERSION != 1 or arbiv.HASH_SUITE != 1:
    raise SystemExit("error: expected an Arbiv v1 SHA-256 reference implementation")
