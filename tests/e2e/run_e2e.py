#!/usr/bin/env python3
"""Canonical E2E test runner for Esim-Manager (--self-check | --target real|self-check)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.e2e.harness.config import ConfigError, resolve_e2e_config, set_active_config  # noqa: E402


def _discovery_specs(tier: str, target: str) -> list[tuple[Path, str]]:
    """Return list of `(start_dir, filename_pattern)` pairs for unittest discovery."""
    e2e_root = REPO_ROOT / "tests" / "e2e"
    harness_dir = e2e_root / "harness"

    if tier == "harness":
        return [(harness_dir, "test_*.py")]
    if tier == "1":
        specs = [(e2e_root, "test_t1_*.py")]
        if (e2e_root / "tier1").is_dir():
            specs.append((e2e_root / "tier1", "test_*.py"))
        return specs
    if tier == "2":
        specs = [(e2e_root, "test_t2_*.py")]
        if (e2e_root / "tier2").is_dir():
            specs.append((e2e_root / "tier2", "test_*.py"))
        return specs
    if tier == "3":
        specs = [(e2e_root, "test_t3_*.py")]
        if (e2e_root / "tier3").is_dir():
            specs.append((e2e_root / "tier3", "test_*.py"))
        return specs
    if tier == "4":
        specs = [(e2e_root, "test_t4_*.py")]
        if (e2e_root / "tier4").is_dir():
            specs.append((e2e_root / "tier4", "test_*.py"))
        return specs

    # tier == "all"
    specs = []
    if target == "self-check":
        specs.append((harness_dir, "test_*.py"))
    specs.append((e2e_root, "test_t*.py"))
    for subdir_name in ("tier1", "tier2", "tier3", "tier4"):
        sub = e2e_root / subdir_name
        if sub.is_dir():
            specs.append((sub, "test_*.py"))
    return specs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Esim-Manager opaque-box E2E tests across all 23 features (F01-F23)."
    )
    parser.add_argument(
        "--self-check",
        dest="self_check",
        action="store_true",
        help="Run harness smoke & E2E tests against the self-check server and fixture zip.",
    )
    parser.add_argument(
        "--target",
        default=None,
        choices=("real", "self-check"),
        help="Execution target: 'real' (strict compiled binary + zip, default) or 'self-check'.",
    )
    parser.add_argument(
        "--tier",
        default="all",
        choices=("1", "2", "3", "4", "harness", "all"),
        help="Test tier to execute (default: all).",
    )
    parser.add_argument(
        "--bin",
        dest="bin_path",
        default=None,
        help="Explicit path to esim-managerd executable (overrides ESIM_BIN).",
    )
    parser.add_argument(
        "--zip",
        dest="zip_path",
        default=None,
        help="Explicit path to module .zip archive (overrides ESIM_ZIP).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose unittest output.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_check and args.target == "real":
        print(
            "[E2E CONFIG ERROR] Cannot combine --self-check with --target real.",
            file=sys.stderr,
        )
        return 2

    effective_target = (
        "self-check"
        if args.self_check
        else (args.target or os.environ.get("E2E_TARGET") or "real")
    )

    try:
        cfg = resolve_e2e_config(
            target=effective_target,
            bin_path=args.bin_path,
            zip_path=args.zip_path,
        )
    except ConfigError as exc:
        print(f"[E2E CONFIG ERROR] {exc}", file=sys.stderr)
        return 2

    os.environ["E2E_TARGET"] = cfg.target
    os.environ["ESIM_BIN"] = str(cfg.bin_path)
    os.environ["ESIM_ZIP"] = str(cfg.zip_path)
    os.environ["E2E_REPO_ROOT"] = str(cfg.repo_root)
    set_active_config(cfg)

    specs = _discovery_specs(args.tier, cfg.target)
    master_suite = unittest.TestSuite()
    seen_test_ids: set[str] = set()

    def _collect_unique(suite: unittest.TestSuite) -> None:
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                _collect_unique(item)
            else:
                tid = item.id()
                if tid not in seen_test_ids:
                    seen_test_ids.add(tid)
                    master_suite.addTest(item)

    for start_dir, pattern in specs:
        if not start_dir.is_dir():
            print(
                f"[E2E DISCOVERY ERROR] Missing test directory for tier={args.tier}: {start_dir}",
                file=sys.stderr,
            )
            return 2
        loader = unittest.TestLoader()
        # Use recursive discovery only inside dedicated subdirectories; for tests/e2e root,
        # avoid recursing into tests/e2e/harness unintentionally when target=="real".
        if start_dir == REPO_ROOT / "tests" / "e2e":
            for py_file in sorted(start_dir.glob(pattern)):
                if not py_file.is_file():
                    continue
                mod_name = f"tests.e2e.{py_file.stem}"
                try:
                    mod_suite = loader.loadTestsFromName(mod_name)
                except Exception as exc:
                    print(f"[E2E DISCOVERY ERROR] Failed loading {mod_name}: {exc}", file=sys.stderr)
                    return 2
                if loader.errors:
                    for err in loader.errors:
                        print(f"[E2E DISCOVERY ERROR] {err}", file=sys.stderr)
                    return 2
                _collect_unique(mod_suite)
        else:
            sub_suite = loader.discover(
                start_dir=str(start_dir),
                pattern=pattern,
                top_level_dir=str(REPO_ROOT),
            )
            if loader.errors:
                for err in loader.errors:
                    print(f"[E2E DISCOVERY ERROR] {err}", file=sys.stderr)
                return 2
            _collect_unique(sub_suite)

    if master_suite.countTestCases() == 0:
        print(
            f"[E2E DISCOVERY ERROR] Zero test cases discovered for tier={args.tier} target={cfg.target}",
            file=sys.stderr,
        )
        return 2

    verbosity = 2 if args.verbose else 1
    runner = unittest.TextTestRunner(verbosity=verbosity, stream=sys.stdout)
    result = runner.run(master_suite)

    print(
        f"E2E SUMMARY: target={cfg.target} tier={args.tier} "
        f"run={result.testsRun} failures={len(result.failures)} "
        f"errors={len(result.errors)} skipped={len(result.skipped)} "
        f"expectedFailures={len(result.expectedFailures)} "
        f"unexpectedSuccesses={len(result.unexpectedSuccesses)}",
        flush=True,
    )

    if result.skipped:
        print("[E2E ZERO-SKIP VIOLATION] Skipped tests are forbidden:", file=sys.stderr)
        for test_obj, reason in result.skipped:
            print(f"  - {test_obj}: {reason}", file=sys.stderr)
        return 1

    if (
        result.testsRun == 0
        or result.expectedFailures
        or result.unexpectedSuccesses
        or not result.wasSuccessful()
    ):
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
