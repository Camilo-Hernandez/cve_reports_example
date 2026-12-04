#!/usr/bin/env python3
"""
Extrae de TrendAI Vision One (API v3.0, región EE. UU.) los dispositivos con sus CVE
y los deja en Parquet (recomendado) o CSV con las columnas del reporte
"Device List With Vulnerability Details".

Endpoints usados
  GET /v3.0/asrm/vulnerableDevices              -> dispositivos + CVE (paginado, nextLink)
  GET /v3.0/asrm/highRiskDevices                -> SO y último usuario por dispositivo (enriquecimiento)

Campos verificados contra la especificación OpenAPI v3.0 del Automation Center.
"Data source" no existe en la API (columna vacía). El SO y el último usuario de
highRiskDevices no están verificados: revisar con --dump-sample.

Requisitos: pip install requests pyarrow
API key: variable de entorno V1_API_KEY (o un .env fuera de Git / gestor de secretos).
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, TextIO

import requests
from dotenv import load_dotenv

load_dotenv()

BASE_URL: str = os.environ.get("V1_BASE_URL", "https://api.xdr.trendmicro.com")

COLUMNS: list[str] = [
    "Device name", "Operating system", "IP address", "Last User", "Last detected",
    "Data source", "Vulnerability ID", "Status", "OS/Application",
    "Global exploit potential", "Prevention rule", "Published", "CVSS score",
    "Device ID", "Mitigation options",
]

# Nombres verificados contra la especificación OpenAPI v3.0 del Automation Center
# (sección Device Vulnerabilities). "Data source" no existe en la respuesta.
FIELD_MAP: dict[str, dict[str, list[str]]] = {
    "device": {
        "Device ID": ["id"],
        "Device name": ["deviceName"],
        "IP address": ["ip"],
    },
    "cve": {
        "Vulnerability ID": ["id"],
        "CVSS score": ["cvssScore"],
        "Published": ["publishedDateTime"],
        "Status": ["mitigationStatus"],
        "Global exploit potential": ["globalExploitActivityLevel"],
        "Last detected": ["lastDetectedDateTime"],
    },
    "riskDevice": {
        "Operating system": ["os"],
        "Last User": ["lastLogonUser"],
    },
}

# Equivalencias documentadas API -> consola (el resto se deja tal cual)
EXPLOIT_LABEL: dict[str, str] = {"high": "Actively exploited", "medium": "High"}


def os_or_app(cve: dict) -> str | None:
    """Tipo (OS/Application) + componentes afectados, p. ej. 'Application: 7-Zip'."""
    names = [d.get("name") for d in cve.get("affectedComponentDetails") or [] if d.get("name")]
    names = names or list(cve.get("affectedComponents") or [])
    typ = cve.get("affectedComponentType")
    if not typ and not names:
        return None
    return f"{typ}: {', '.join(names)}" if typ else ", ".join(names)


def prevention_rules(cve: dict) -> str | None:
    rules = cve.get("protectionRules") or []
    return "; ".join(
        f"{r.get('product')}:{r.get('id')}" + (f" {r['name']}" if r.get("name") else "") for r in rules
    ) or None


def mitigation_options(cve: dict) -> str | None:
    mo = cve.get("mitigationOption") or {}
    parts: list[str] = []
    win = mo.get("windowsRemediations") or {}
    kbs = [k.get("kbId") for k in win.get("minimalKbs") or [] if k.get("kbId")]
    if kbs:
        parts.append("KB mínimas: " + ", ".join(kbs))
    sec = [k.get("kbId") for k in win.get("securityOnlyKbs") or [] if k.get("kbId")]
    if sec:
        parts.append("KB security-only: " + ", ".join(sec))
    for l in mo.get("linuxRemediations") or []:
        parts.append(f"{l.get('packageName')} >= {l.get('minimumPatchedPackageVersion')} ({l.get('securityAdvisoryId')})")
    return " | ".join(parts) or None


def pick(obj: dict, paths: list[str]) -> Any:
    for path in paths:
        cur: Any = obj
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur is not None:
            return cur
    return None


def flat(value: Any) -> Any:
    """Listas/objetos -> texto, para que quepan en una celda CSV/Parquet."""
    if value is None:
        return None
    if isinstance(value, list):
        return "; ".join(
            json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
            for v in value
        )
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    return value


class ApiError(RuntimeError):
    def __init__(self, status: int, msg: str) -> None:
        super().__init__(msg)
        self.status = status


class V1Client:
    def __init__(self, api_key: str, max_retries: int = 8, min_interval: float = 0.0) -> None:
        self.s = requests.Session()
        self.s.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": "tp-v1-vuln-export/1.0",
        })
        self.max_retries = max_retries
        self.min_interval = min_interval  # pausa mínima entre llamadas (s), para no rozar el rate limit
        self._last = 0.0
        self.calls = 0

    def get(self, url: str, params: dict | None = None, headers: dict | None = None) -> dict:
        for attempt in range(self.max_retries + 1):
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            try:
                r = self.s.get(url, params=params, headers=headers, timeout=90)
            except (requests.ConnectionError, requests.Timeout) as e:
                if attempt >= self.max_retries:
                    raise
                print(f"  Error de red ({e.__class__.__name__}); reintento {attempt + 1}", file=sys.stderr)
                time.sleep(min(60, 2 ** attempt))
                continue
            self.calls += 1
            if r.status_code == 200:
                return r.json()
            if r.status_code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                retry_after = r.headers.get("Retry-After")
                delay = float(retry_after) if retry_after and retry_after.isdigit() else min(60, 2 ** attempt)
                print(f"  HTTP {r.status_code}; reintento {attempt + 1} en {delay:.0f}s", file=sys.stderr)
                time.sleep(delay)
                continue
            raise ApiError(r.status_code, f"HTTP {r.status_code} en {url}: {r.text[:500]}")
        raise RuntimeError("Se agotaron los reintentos")

    def paginate(self, path: str, params: dict, tmv1_filter: str | None = None) -> Iterator[dict]:
        """Sigue nextLink. El TMV1-Filter se reenvía igual en cada página."""
        headers = {"TMV1-Filter": tmv1_filter} if tmv1_filter else None
        url: str | None = f"{BASE_URL}{path}"
        p: dict | None = params
        while url:
            data = self.get(url, params=p, headers=headers)
            yield data
            url = data.get("nextLink")
            p = None  # nextLink ya trae top/skipToken


def load_risk_devices(cli: V1Client, sample_dir: Path | None) -> dict[str, dict]:
    """Opcional: si el rol de la API key no tiene permiso (403), se sigue sin SO ni último usuario."""
    out: dict[str, dict] = {}
    try:
        for i, page in enumerate(cli.paginate("/v3.0/asrm/highRiskDevices", {"top": 1000})):
            if sample_dir and i == 0:
                (sample_dir / "sample_highRiskDevices.json").write_text(json.dumps(page, indent=2))
            for d in page.get("items", []):
                if d.get("id"):
                    out[d["id"]] = d
    except ApiError as e:
        if e.status != 403:
            raise
        print(f"  AVISO: sin permiso para highRiskDevices ({e}).\n"
              "  Se continúa sin enriquecimiento: 'Operating system' y 'Last User' quedarán vacíos.\n"
              "  Para llenarlas, dar al rol de la API key acceso a High-risk devices "
              "(Cyber Risk Exposure Management) en Vision One.", file=sys.stderr)
    return out


class Sink:
    """Escribe por lotes para no cargar 8,5 M de filas en memoria."""

    writer: Any  # pyarrow.parquet.ParquetWriter o csv.DictWriter, según fmt
    fh: TextIO  # solo en CSV

    def __init__(self, path: Path, fmt: str, batch: int = 200_000) -> None:
        self.fmt, self.batch, self.total = fmt, batch, 0
        self.rows: list[dict] = []
        if fmt == "parquet":
            import pyarrow as pa
            import pyarrow.parquet as pq
            self.pa = pa
            self.schema = pa.schema([(c, pa.string()) for c in COLUMNS])
            self.writer = pq.ParquetWriter(str(path), self.schema, compression="zstd")
        else:
            self.fh = open(path, "w", newline="", encoding="utf-8-sig")
            self.writer = csv.DictWriter(self.fh, fieldnames=COLUMNS)
            self.writer.writeheader()
            self.fh.flush()

    def add(self, row: dict) -> None:
        if self.fmt == "csv":  # el CSV no necesita lotes: se escribe directo
            self.writer.writerow(row)
            self.total += 1
            return
        self.rows.append(row)
        if len(self.rows) >= self.batch:
            self.flush()

    def flush(self) -> None:
        if not self.rows:
            return
        if self.fmt == "parquet":
            cols = {c: [None if r.get(c) is None else str(r.get(c)) for r in self.rows] for c in COLUMNS}
            self.writer.write_table(self.pa.table(cols, schema=self.schema))
        else:
            self.writer.writerows(self.rows)
        self.total += len(self.rows)
        self.rows = []

    def sync(self) -> None:
        """Lleva el CSV a disco, para no perder lo escrito si el proceso se corta."""
        if self.fmt == "csv":
            self.fh.flush()

    def close(self) -> None:
        self.flush()
        (self.writer if self.fmt == "parquet" else self.fh).close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="v1_device_vulnerabilities.parquet")
    ap.add_argument("--format", choices=["parquet", "csv"], default="parquet")
    ap.add_argument("--top", default="10", choices=["10", "50", "100", "200"],
                    help="Dispositivos por página. Cada dispositivo trae ~2.000 CVE: páginas pequeñas evitan el timeout de 60 s")
    ap.add_argument("--detection-status", default="affected", choices=["affected", "any"],
                    help="affected = solo dispositivos con CVE; any = todos los dispositivos descubiertos")
    ap.add_argument("--days", type=int, default=30,
                    help="Ventana por lastDetectedDateTime (filtro local; la API no filtra por fecha). 0 = sin filtro")
    ap.add_argument("--filter", default=None,
                    help="Valor de TMV1-Filter, p. ej. \"globalExploitActivityLevel eq 'high'\"")
    ap.add_argument("--min-interval", type=float, default=0.0, help="Segundos mínimos entre llamadas")
    ap.add_argument("--dump-sample", action="store_true", help="Guarda la primera página de cada endpoint y termina")
    args = ap.parse_args()

    api_key = os.environ.get("V1_API_KEY")
    if not api_key:
        sys.exit("Falta la variable de entorno V1_API_KEY")
    cli = V1Client(api_key, min_interval=args.min_interval)
    t0 = time.time()
    out = Path(args.out)
    sample_dir = out.parent if args.dump_sample else None

    print("1/2 Enriquecimiento de dispositivos (highRiskDevices)…")
    risk = load_risk_devices(cli, sample_dir)
    print(f"    {len(risk)} dispositivos")

    params: dict[str, str] = {"top": args.top, "cveDetectionStatus": args.detection_status}
    pages = cli.paginate("/v3.0/asrm/vulnerableDevices", params, args.filter)

    if args.dump_sample:
        first = next(pages, {})
        (out.parent / "sample_vulnerableDevices.json").write_text(json.dumps(first, indent=2))
        print("Muestras guardadas (sample_*.json). Revisar nombres de campo y ajustar FIELD_MAP.")
        return

    print("2/2 Dispositivos con CVE (vulnerableDevices)…")
    cutoff: str | None = None
    if args.days:
        from datetime import datetime, timedelta, timezone
        cutoff = (datetime.now(timezone.utc) - timedelta(days=args.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sink = Sink(out, args.format)
    try:
        n_dev, skipped = export(pages, sink, risk, cutoff, cli)
    finally:  # cierra el archivo aunque haya error o Ctrl+C: conserva lo ya escrito
        sink.close()

    print(f"Listo: {sink.total:,} filas en {out} | dispositivos: {n_dev:,} | "
          f"fuera de ventana: {skipped:,} | {cli.calls:,} llamadas | {time.time() - t0:,.0f}s")


def export(pages: Iterator[dict], sink: Sink, risk: dict[str, dict], cutoff: str | None,
           cli: V1Client) -> tuple[int, int]:
    n_dev = skipped = 0
    for page in pages:
        if n_dev == 0 and "totalCount" in page:
            print(f"    totalCount (dispositivos): {page['totalCount']:,}")
        for dev in page.get("items", []):
            n_dev += 1
            base: dict[str, Any] = {col: flat(pick(dev, p)) for col, p in FIELD_MAP["device"].items()}
            rd = risk.get(dev.get("id"), {})
            base.update({col: flat(pick(rd, p)) for col, p in FIELD_MAP["riskDevice"].items()})
            for cve in dev.get("cveRecords", []) or []:
                last = cve.get("lastDetectedDateTime")
                # ISO 8601 en UTC se compara bien como texto; sin fecha se conserva
                if cutoff and last and last < cutoff:
                    skipped += 1
                    continue
                row = dict(base)
                row.update({col: flat(pick(cve, p)) for col, p in FIELD_MAP["cve"].items()})
                row["Global exploit potential"] = EXPLOIT_LABEL.get(row["Global exploit potential"],
                                                                    row["Global exploit potential"])
                row["OS/Application"] = os_or_app(cve)
                row["Prevention rule"] = prevention_rules(cve)
                row["Mitigation options"] = mitigation_options(cve)
                row["Data source"] = None  # no existe en la respuesta de la API
                sink.add(row)
        sink.sync()
        print(f"    dispositivos: {n_dev:,} | filas: {sink.total + len(sink.rows):,} | "
              f"fuera de ventana: {skipped:,} | llamadas: {cli.calls:,}")
    return n_dev, skipped


if __name__ == "__main__":
    main()