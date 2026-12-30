#!/usr/bin/env bash
# Creates whatever is missing of the test CRLs, all issued by the test intermediate CA with fixed
# dates; `--fresh` deletes them first.
set -euo pipefail

cd "$(dirname "$0")"

case "${1:-}" in
  "") ;;
  --fresh) rm -f ./*.crl ;;
  *) echo "usage: $0 [--fresh]" >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

entry() { # serial revocation-time[,reason]
  printf 'R\t21260101000000Z\t%s\t%s\tunknown\t/CN=rades test revoked\n' "$2" "$1"
}

crl() { # name extensions [entry...]
  local name=$1 ext=$2
  shift 2
  [[ -e "$name.crl" ]] && return
  : >"$work/index"
  for line in "$@"; do printf '%s\n' "$line" >>"$work/index"; done
  cat >"$work/ca.cnf" <<CNF
[ca]
default_ca = test
[test]
database = $work/index
default_md = sha384
[ext]
$ext
CNF
  local extensions=()
  [[ -n "$ext" ]] && extensions=(-crlexts ext)
  openssl ca -config "$work/ca.cnf" -gencrl -cert ../pki/intermediate.crt -keyfile ../pki/intermediate.key \
    -crl_lastupdate 20260101000000Z -crl_nextupdate 20260201000000Z "${extensions[@]}" \
    -out "$work/crl.pem" 2>/dev/null
  openssl crl -in "$work/crl.pem" -outform DER -out "$name.crl"
}

akid='authorityKeyIdentifier = keyid'

crl v1 "" "$(entry 2001 251201000000Z)"
crl v2 "$akid" \
  "$(entry 1001 251201000000Z,keyCompromise)" \
  "$(entry 80FF 251202000000Z,certificateHold)" \
  "$(entry 1003 251203000000Z)"
crl delta "$akid
2.5.29.27 = critical,ASN1:INTEGER:1"
crl indirect "$akid
issuingDistributionPoint = critical,@idp
[idp]
indirectCRL = TRUE"
crl some-reasons "$akid
issuingDistributionPoint = critical,@idp
[idp]
onlysomereasons = keyCompromise"
crl user-certificates "$akid
issuingDistributionPoint = critical,@idp
[idp]
onlyuser = TRUE"

for file in ./*.crl; do
  openssl crl -in "$file" -inform DER -CAfile ../pki/intermediate.crt -noout 2>&1 | grep -q 'verify OK' ||
    { echo "$file does not verify" >&2; exit 1; }
done

echo "test CRLs complete"
