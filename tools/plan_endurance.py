"""Project the S10 observation and export budget from an independently checked pilot."""

import argparse
import json
from pathlib import Path
import shutil

from check_transport import verify_attempt
from interaction.endurance import projection


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("pilot", type=Path, help="directory of a complete S10 pilot attempt")
    cli.add_argument("--profile", choices=("24h", "72h"), required=True)
    cli.add_argument("--rate", type=int, required=True, help="total planned events per second")
    cli.add_argument("--destination", type=Path, required=True, help="existing path on the intended filesystem")
    cli.add_argument("--budget-bytes", type=int, help="optional cap within the available capacity")
    args = cli.parse_args()
    verify_attempt(args.pilot)
    free = shutil.disk_usage(args.destination).free
    budget = free if args.budget_bytes is None else min(free, args.budget_bytes)
    if budget <= 0:
        cli.error("budget must be positive")
    estimate = projection(args.profile, args.rate, args.pilot, budget)
    print(json.dumps(estimate, sort_keys=True))
    return 0 if estimate["fits"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
