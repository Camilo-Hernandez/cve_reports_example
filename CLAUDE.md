# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A single-script exporter (`main.py`) that pulls devices and their CVEs from the TrendAI (Trend Micro) Vision One API v3.0 and writes them as Parquet (default) or CSV. The columns (`COLUMNS`) mirror the console report "Device List With Vulnerability Details", in the same order. Code comments, CLI help and console output are in Spanish; keep them that way.

## Commands

Managed with `uv` (Python >= 3.14, see `.python-version`). Add dependencies with `uv add <pkg>`, not pip.

```powershell
uv run main.py                                  # Parquet, last 30 days, affected devices only
uv run main.py --format csv --out report.csv    # CSV (utf-8-sig so Excel opens it correctly)
uv run main.py --dump-sample                    # write sample_highRiskDevices.json / sample_vulnerableDevices.json and exit
uv run main.py --filter "globalExploitActivityLevel eq 'high'" --days 0
uv run main.py --help
```

There are no tests, linter or build step.

Configuration comes from environment variables, loaded from a gitignored `.env` via python-dotenv:
- `V1_API_KEY` (required)
- `V1_BASE_URL` (optional; defaults to the US region `https://api.xdr.trendmicro.com`)

Every run calls the client's live Vision One tenant and can take thousands of calls. Ask before running it, other than `--help`.

## How it works

The script runs in two stages:

1. **Enrichment**: `load_risk_devices` pages through `GET /v3.0/asrm/highRiskDevices` and builds a dict keyed by device `id`. Its only purpose is to provide "Operating system" and "Last User", which `vulnerableDevices` does not return.
2. **Main export**: it streams `GET /v3.0/asrm/vulnerableDevices` and turns each device into **one row per CVE** in `cveRecords`. Device fields and enrichment fields are copied onto every one of that device's CVE rows.

Things that are easy to get wrong:

- **Field mapping**: `FIELD_MAP` maps each output column to a list of candidate dotted paths, and `pick()` returns the first one that is not null. To fix a column name, change `FIELD_MAP`. Columns that need logic are filled by helper functions after the mapping: `os_or_app`, `prevention_rules`, `mitigation_options`, and the `EXPLOIT_LABEL` translation from API to console values.
- **Verified vs. guessed fields**: the `device` and `cve` mappings were checked against the OpenAPI v3.0 spec. The `riskDevice` fields (`os`, `lastLogonUser`) were not checked; confirm them with `--dump-sample`. "Data source" does not exist in the API and is always left empty.
- **Pagination**: `V1Client.paginate` follows `nextLink`. The query params are sent only on the first request, because `nextLink` already carries `top` and `skipToken`. The `TMV1-Filter` header is sent again on every page.
- **Date window**: the API cannot filter by date. `--days` is applied locally by comparing each CVE's `lastDetectedDateTime` as an ISO-8601 UTC string. CVEs with no date are kept.
- **Size and timeouts**: a device carries about 2,000 CVEs, and a full export can reach around 8.5M rows. `--top` defaults to 10 devices per page so requests stay under the API's 60 s timeout. `Sink` writes in batches of 200k rows. Parquet uses zstd and an all-string schema, so values are cast with `str()`.
- **Retries**: `V1Client.get` retries 429 and 5xx responses, honouring `Retry-After` when it is present, and uses exponential backoff for network errors. `--min-interval` throttles the calls.
- **Late output errors**: `Sink` is created only after stage 1 has finished, so a missing `pyarrow` or an unwritable `--out` path only shows up after all the enrichment calls have been made.
