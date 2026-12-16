"""Ratcheting code-coverage floor gate.

Vendored from arf-forge-ops (forgeops/coverage_ratchet.py on demonic,
/tank/home/hedon/forge-ops/arf-forge-ops) with three changes for this
repository:

* the baseline file is passed with --baseline (CI reads it from the branch
  `ci/coverage-baseline`, so the ratchet never pushes to main);
* --tolerance lets a run fall up to that many points below the recorded
  baseline without failing (llvm-cov counts can move by a few lines between
  runs that take different scheduling paths); the floor itself is never
  lowered, and the baseline only rises;
* when the baseline rises, the file `updated` is written beside it so the
  next CI step knows to record it.

Gate = max(FLOOR, baseline - tolerance). FLOOR defaults to 70.
Exit 1 if measured coverage < gate.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET

FLOOR_DEFAULT = 70.0


def parse_cobertura(path: str) -> float:
    root = ET.parse(path).getroot()
    lr = root.get("line-rate")
    if lr is not None:
        return float(lr) * 100.0
    hit = tot = 0
    for line in root.iter("line"):
        tot += 1
        if int(line.get("hits", "0")) > 0:
            hit += 1
    return 100.0 * hit / tot if tot else 0.0


def parse_lcov(path: str) -> float:
    lh = lf = 0
    with open(path) as f:
        for ln in f:
            if ln.startswith("LH:"):
                lh += int(ln[3:])
            elif ln.startswith("LF:"):
                lf += int(ln[3:])
    return 100.0 * lh / lf if lf else 0.0


def load_baseline(path: str) -> float:
    try:
        with open(path) as f:
            return float(json.load(f).get("coverage", 0.0))
    except FileNotFoundError:
        return 0.0
    except (ValueError, TypeError) as e:
        # A damaged baseline must not silently lower the gate to the floor.
        print(f"::error::cannot read baseline {path}: {e}")
        sys.exit(1)


def main() -> None:
    ap = argparse.ArgumentParser(description="Ratcheting coverage floor gate")
    ap.add_argument("coverage_file")
    ap.add_argument("--format", choices=["cobertura", "lcov"], default="cobertura")
    ap.add_argument("--floor", type=float,
                    default=float(os.environ.get("COVERAGE_FLOOR", FLOOR_DEFAULT)))
    ap.add_argument("--tolerance", type=float, default=0.25)
    ap.add_argument("--baseline", default=".forge/state/coverage-baseline.json")
    ap.add_argument("--update-baseline", action="store_true",
                    help="on main or integration: raise the baseline if this run is higher")
    a = ap.parse_args()

    measured = {"cobertura": parse_cobertura, "lcov": parse_lcov}[a.format](a.coverage_file)
    baseline = load_baseline(a.baseline)
    gate = max(a.floor, baseline - a.tolerance)
    print(f"coverage: measured={measured:.2f}% floor={a.floor:.0f}% "
          f"baseline={baseline:.2f}% tolerance={a.tolerance:.2f} gate={gate:.2f}%")

    if measured + 1e-9 < gate:
        print(f"::error::line coverage {measured:.2f}% is below the gate {gate:.2f}%")
        sys.exit(1)

    if a.update_baseline and measured > baseline:
        os.makedirs(os.path.dirname(a.baseline) or ".", exist_ok=True)
        with open(a.baseline, "w") as f:
            json.dump({"coverage": round(measured, 2), "floor": a.floor}, f, indent=2)
            f.write("\n")
        with open(os.path.join(os.path.dirname(a.baseline) or ".", "updated"), "w") as f:
            f.write(f"{measured:.2f}\n")
        print(f"baseline raised {baseline:.2f}% -> {measured:.2f}%")
    print("coverage gate passed")


if __name__ == "__main__":
    main()
