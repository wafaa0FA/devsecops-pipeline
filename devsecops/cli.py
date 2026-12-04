"""Command line: run the pipeline on a repository and exit 0 (pass), 1 (gate fail) or 2 (usage or incomplete).

  python -m devsecops.cli samples/clean_app --name clean --out reports --skip-audit
"""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .pipeline import run_pipeline


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Local DevSecOps pipeline with a policy gate.")
    ap.add_argument("root", help="folder to check")
    ap.add_argument("--name", required=True)
    ap.add_argument("--out", default="reports")
    ap.add_argument("--waivers", help="JSON file with waivers")
    ap.add_argument("--exclude", action="append", default=[], help="relative path prefix to skip (repeatable)")
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--skip-audit", action="store_true", help="skip the dependency audit (no network)")
    ap.add_argument("--as-of", help="YYYY-MM-DD, used for waiver expiry (default: today)")
    args = ap.parse_args(argv)
    root = Path(args.root)
    if not root.is_dir():
        print(f"not a folder: {root}", file=sys.stderr)
        return 2
    as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()
    result = run_pipeline(root, Path(args.out), args.name, Path(args.waivers) if args.waivers else None,
                          as_of, args.skip_tests, args.skip_audit, args.exclude)
    print(f"{args.name}: gate {result['gate']}; blocking {len(result['blocking'])}; waived {len(result['waived'])}; "
          + ", ".join(f"{s['stage']}={s['status']}" for s in result["stages"]))
    return {"pass": 0, "fail": 1}.get(result["gate"], 2)


if __name__ == "__main__":
    raise SystemExit(main())
