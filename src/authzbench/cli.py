"""Command-line entry point: build, eval, report, review-pr."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import dataset
from .gh import GitHub, find_token


def _gh(args: argparse.Namespace) -> GitHub:
    return GitHub(token=find_token(), cache_dir=Path(args.cache) / "gh")


def cmd_build(args: argparse.Namespace) -> int:
    gh = _gh(args)
    pool = dataset.fetch_pool(gh)
    cases, report = dataset.build_cases(pool, gh, dataset.BuildConfig(per_repo_cap=args.per_repo_cap))
    dataset.write_dataset(cases, report, Path(args.out))
    print(json.dumps(asdict(report), indent=2))
    print(f"GitHub requests made (uncached): {gh.requests_made}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="authzbench", description=__doc__)
    p.add_argument("--cache", default=".cache", help="cache directory (default .cache)")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the dataset from GitHub advisories")
    b.add_argument("--out", default="data")
    b.add_argument("--per-repo-cap", type=int, default=20)
    b.set_defaults(func=cmd_build)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rc: int = args.func(args)
    return rc
