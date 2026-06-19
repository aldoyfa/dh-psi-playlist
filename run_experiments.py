from __future__ import annotations

import argparse
from pathlib import Path

from dh_psi.experiment import run_benchmarks


def main() -> None:
    parser = argparse.ArgumentParser(description="Run reproducible playlist PSI experiments")
    parser.add_argument("--quick", action="store_true", help="run a small smoke benchmark")
    parser.add_argument("--output", default="results", help="result directory")
    args = parser.parse_args()
    benchmark, attacks = run_benchmarks(Path(args.output), quick=args.quick)
    print(f"wrote {benchmark}")
    print(f"wrote {attacks}")


if __name__ == "__main__":
    main()

