#!/usr/bin/env bash
set -euo pipefail

# Cross-check postquantumtestio JSON scan output against OpenSSL 3.5+ s_client.
# Usage: ./crosscheck-openssl.sh <scan-report.json>

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <scan-report.json>" >&2
  exit 2
fi

REPORT_JSON="$1"

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required (OpenSSL 3.5+ for X25519MLKEM768)" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "error: jq is required" >&2
  exit 1
fi

OPENSSL_VER="$(openssl version)"
echo "OpenSSL binary: $OPENSSL_VER"
if ! openssl s_client -help 2>&1 | grep -q -- "-groups"; then
  echo "error: openssl s_client does not support -groups" >&2
  exit 1
fi

AGREE=0
DISAGREE=0
SKIP=0

printf "%-32s %-15s %-18s %-12s\n" "ENDPOINT" "TOOL_STATUS" "OPENSSL_MLKEM" "MATCH"
printf "%-32s %-15s %-18s %-12s\n" "--------" "-----------" "-------------" "-----"

while IFS=$'\t' read -r host port status kex forced_kex; do
  if [ "$status" = "unreachable" ]; then
    SKIP=$((SKIP + 1))
    printf "%-32s %-15s %-18s %-12s\n" "${host}:${port}" "$status" "skipped" "SKIP"
    continue
  fi

  # Offer X25519MLKEM768 first followed by X25519 (matching Probe 1 preference order)
  out="$(openssl s_client -connect "${host}:${port}" -servername "$host" -tls1_3 -groups X25519MLKEM768:X25519 </dev/null 2>&1 || true)"
  if echo "$out" | grep -qiE "Server Temp Key:.*X25519MLKEM768|Negotiated TLS1\.3 group:.*X25519MLKEM768"; then
    ossl_pq="yes"
  elif echo "$out" | grep -qiE "New, TLSv1\.3|Server Temp Key:|Negotiated TLS1\.3 group:"; then
    ossl_pq="no"
  else
    # Fallback check for TLS 1.2 or connection reset
    out12="$(openssl s_client -connect "${host}:${port}" -servername "$host" </dev/null 2>&1 || true)"
    if echo "$out12" | grep -qiE "New, TLSv1\."; then
      ossl_pq="no"
    else
      ossl_pq="error"
    fi
  fi

  if [ "$ossl_pq" = "error" ]; then
    SKIP=$((SKIP + 1))
    printf "%-32s %-15s %-18s %-12s\n" "${host}:${port}" "$status" "connect-error" "SKIP"
    continue
  fi

  tool_pq="no"
  if [ "$status" = "pqc_ready" ]; then
    tool_pq="yes"
  fi

  if [ "$tool_pq" = "$ossl_pq" ]; then
    AGREE=$((AGREE + 1))
    match="AGREE"
  else
    DISAGREE=$((DISAGREE + 1))
    match="DISAGREE"
  fi

  printf "%-32s %-15s %-18s %-12s\n" "${host}:${port}" "$status" "$ossl_pq" "$match"
done < <(jq -r '.results[] | [.host, .port, .status, (.key_exchange // ""), (.forced_pqc_key_exchange // "")] | @tsv' "$REPORT_JSON")

echo
echo "Summary: AGREE=$AGREE DISAGREE=$DISAGREE SKIP=$SKIP"
