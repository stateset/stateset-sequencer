# Local outage measurements

The whitepaper uses the two original voter 3 runs from 14 December 2026, with the optimized validator built from the 0.11.0 candidate. Both records have executable SHA-256 `cbe77216e812696a0ccd5c68ed4f76269033f28d92e9fcc8754a3453acf255bd`. The separate six-event example ran on another committee.

[The archive](outages.zip) contains the two plans, summaries and raw reports. On a single Linux machine, network namespaces added a configured 20 ms delay and 5 ms jitter to peer traffic with no configured packet loss. The clients ran locally. Work unrelated to the experiment also ran on the host. One trial per profile cannot separate profile effects from leader schedules, initial connections or machine load.

Each phase schedules 100 batches of 12 events. Latency includes waiting for a client slot. Phase assignment follows the scheduled time, even if completion occurs in a later phase. The recovery target is the highest verified receipt height before the restart request. The time to a ready status at or above that target includes polling. This can understate the time to resume processing fresh events.

## Recalculate from the repository root

```sh
OUT=$(mktemp -d)
python3 -m zipfile -e docs/papers/0.11.0/measurements/outages.zip "$OUT"
python3 scripts/check_commonware_outage.py "$OUT/directed-responsive" \
  --compare-peer-to "$OUT/standard" --require-rejoin --require-admission-stages
```

The checker recalculates metrics from the reports. Online clients verified the receipts during the experiment. These measurement logs alone cannot authenticate a live run. To repeat the experiment, follow the [benchmark guide](../../../COMMONWARE_SSH_BENCHMARK.md) with `--lab regional --load 20 5 12 --outage-voters 3 --simplex-profile wan --pair-peer-profiles directed-responsive --trace-peers --trace-admission`. The published performance targets are illustrative.
