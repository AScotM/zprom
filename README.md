# zprom 1.0 — Network Anomaly Observatory

Linux network exporter, Python 3.10+, standard library only. GPLv3.

## Run

    python3 main.py --debug-console --debug-api --exclude-loopback
    curl http://127.0.0.1:9108/metrics
    curl http://127.0.0.1:9108/readyz
    curl http://127.0.0.1:9108/debug/summary

Debug API is opt-in. Keep the listener on loopback; use a trusted reverse proxy for remote access. No authentication is implemented. Synthetic mode: `python3 main.py --selftest-mode --debug-console`. Test: `python3 -m unittest -v`.

## Changes

Bounded 256-sample statistics, cooldown-independent baseline protection, explicit null ratios, warm-up health, ifindex/iflink/MAC reset detection, stable synthetic identities, raw counters, grouped metric families, collector freshness and error metrics, cumulative event count, private default file permissions, socket timeout and lunar console heading. Replay uses configured source interval independent of playback speed.

## Limitations

Replay still loops and can reset counters. Existing SQLite events_v2 schemas with NOT NULL ratio reject undefined ratios; use a new database or migrate after backup. Storage is synchronous and unbounded on disk. HTTP concurrency is not bounded. Configuration file still overrides CLI. Rates in JSON may be zero on invalid intervals; inspect elapsed. The baseline recovery policy still allows adaptation after sustained anomalies. No EWMA, MAD, hysteresis, namespace-wide discovery or asynchronous storage. No Prometheus ingestion test performed. Existing metric names retained for compatibility. New raw counters use original field names. This is a corrective single-file release, not the full planned modular rewrite.
