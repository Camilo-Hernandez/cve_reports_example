#!/usr/bin/env bash
# Equivalente en curl + jq de:
#   python v1_vulnerable_devices_export.py --format csv --out demo.csv --filter "globalExploitActivityLevel eq 'high'"
# Resultado: output/demo.csv (mismas 15 columnas, ventana de 30 días por lastDetectedDateTime, top=10).
# Requisitos: curl, jq, GNU date. API key en la variable de entorno TREND_API_KEY.
set -euo pipefail

: "${TREND_API_KEY:?Falta la variable de entorno TREND_API_KEY}"
BASE="${V1_BASE_URL:-https://api.xdr.trendmicro.com}"
FILTER="globalExploitActivityLevel eq 'high'"
TOP=10
DAYS=30
OUT_DIR="output"
OUT="$OUT_DIR/demo.csv"

mkdir -p "$OUT_DIR"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
CUTOFF=$(date -u -d "$DAYS days ago" +%Y-%m-%dT%H:%M:%SZ)
echo 0 > "$TMP/calls"   # contador en archivo: api_get corre dentro de $( ), en un subshell
calls() { cat "$TMP/calls"; }

# GET con reintentos ante 429/5xx (respeta Retry-After). Uso: api_get URL [opciones curl...]
api_get() {
  local url=$1; shift
  local attempt code wait
  for attempt in 0 1 2 3 4 5 6 7 8; do
    code=$(curl -sS -o "$TMP/body" -D "$TMP/headers" -w '%{http_code}' \
      -H "Authorization: Bearer $TREND_API_KEY" -H "Accept: application/json" "$@" "$url") || code=000
    echo $(( $(calls) + 1 )) > "$TMP/calls"
    case "$code" in
      200) cat "$TMP/body"; return 0 ;;
      000|429|500|502|503|504)
        wait=$(grep -i '^retry-after:' "$TMP/headers" 2>/dev/null | tr -dc '0-9' || true)
        [ -z "$wait" ] && wait=$(( 2 ** attempt > 60 ? 60 : 2 ** attempt ))
        echo "  HTTP $code; reintento $((attempt + 1)) en ${wait}s" >&2
        sleep "$wait" ;;
      *) echo "HTTP $code en $url: $(head -c 500 "$TMP/body")" >&2; return 1 ;;
    esac
  done
  echo "Se agotaron los reintentos: $url" >&2; return 1
}

# Recorre todas las páginas siguiendo nextLink y guarda los items (un JSON por línea).
# Uso: paginate URL_INICIAL ARCHIVO_SALIDA [opciones curl...]
paginate() {
  local url=$1 out=$2; shift 2
  local page
  : > "$out"
  while [ -n "$url" ]; do
    page=$(api_get "$url" "$@")
    jq -c '.items[]' <<<"$page" >> "$out"
    url=$(jq -r '.nextLink // empty' <<<"$page")
    echo "    $(wc -l < "$out") registros | llamadas: $(calls)" >&2
  done
}

echo "1/2 Enriquecimiento de dispositivos (highRiskDevices)…"
paginate "$BASE/v3.0/asrm/highRiskDevices?top=1000" "$TMP/risk.jsonl"

echo "2/2 Dispositivos con CVE (vulnerableDevices)…"
paginate "$BASE/v3.0/asrm/vulnerableDevices?top=$TOP&cveDetectionStatus=affected" \
  "$TMP/vuln.jsonl" -H "TMV1-Filter: $FILTER"

echo "Generando $OUT…"
printf '\xEF\xBB\xBF' > "$OUT"   # BOM UTF-8 para que Excel muestre bien las tildes
jq -rn --slurpfile risk "$TMP/risk.jsonl" --arg cutoff "$CUTOFF" '
  def cell: if type == "array" then join("; ") elif type == "object" then tojson else . end;
  ($risk | map({key: .id, value: .}) | from_entries) as $r
  | ["Device name","Operating system","IP address","Last User","Last detected","Data source",
     "Vulnerability ID","Status","OS/Application","Global exploit potential","Prevention rule",
     "Published","CVSS score","Device ID","Mitigation options"],
    ( inputs as $d
      | ($r[$d.id] // {}) as $rd
      | $d.cveRecords[]? as $c
      | select(($c.lastDetectedDateTime // "") == "" or $c.lastDetectedDateTime >= $cutoff)
      | ([ $c.affectedComponentDetails[]?.name // empty ]
         | if length == 0 then ($c.affectedComponents // []) else . end | join(", ")) as $names
      | [ $d.deviceName,
          $rd.os,
          $d.ip,
          $rd.lastLogonUser,
          $c.lastDetectedDateTime,
          null,                                             # Data source: no existe en la API
          $c.id,
          $c.mitigationStatus,
          (if $c.affectedComponentType then "\($c.affectedComponentType): \($names)" else $names end),
          ({"high": "Actively exploited", "medium": "High"}[$c.globalExploitActivityLevel // ""]
             // $c.globalExploitActivityLevel),
          ([ $c.protectionRules[]? | "\(.product):\(.id)" + (if .name then " \(.name)" else "" end) ]
             | join("; ")),
          $c.publishedDateTime,
          $c.cvssScore,
          $d.id,
          ([ ([ $c.mitigationOption.windowsRemediations.minimalKbs[]?.kbId ]
                | select(length > 0) | "KB mínimas: " + join(", ")),
             ([ $c.mitigationOption.windowsRemediations.securityOnlyKbs[]?.kbId ]
                | select(length > 0) | "KB security-only: " + join(", ")),
             ($c.mitigationOption.linuxRemediations[]?
                | "\(.packageName) >= \(.minimumPatchedPackageVersion) (\(.securityAdvisoryId))")
           ] | join(" | "))
        ] | map(cell) )
  | @csv
' "$TMP/vuln.jsonl" >> "$OUT"

echo "Listo: $(( $(wc -l < "$OUT") - 1 )) filas en $OUT | $(calls) llamadas"
