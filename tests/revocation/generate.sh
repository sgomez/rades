#!/usr/bin/env bash
# Creates whatever is missing of the certificates and CRLs of the revocation cases, with fixed dates; nothing existing changes.
# Everything here is fictitious; no test uses a real certificate.
set -euo pipefail

cd "$(dirname "$0")"

NOT_BEFORE=20260101000000Z
NOT_AFTER=21260101000000Z
SUBJECT_BASE="/O=rades test"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

IDENTIFIERS=$'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
CA_EXT=$'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'$IDENTIFIERS
CA_NO_CRL_SIGN_EXT=$'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n'$IDENTIFIERS
SIGNER_EXT=$'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,nonRepudiation,digitalSignature\n'$IDENTIFIERS

key() { # name curve
  [[ -e "$1.key" ]] || openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$2" -out "$1.key"
}

issue() { # name common-name extensions parent [not-after]
  [[ -e "$1.crt" ]] && return
  printf '%s' "$3" >"$work/ext"
  openssl req -new -key "$1.key" -subj "$SUBJECT_BASE/CN=$2" -out "$work/csr"
  openssl x509 -req -in "$work/csr" -CA "$4.crt" -CAkey "$4.key" -sha384 \
    -not_before "$NOT_BEFORE" -not_after "${5:-$NOT_AFTER}" -extfile "$work/ext" -out "$1.crt" 2>/dev/null
}

# `revoked` is `certificate:date:reason`, with a date of any time, or nothing.
crl() { # name issuer this-update next-update [revoked]
  [[ -e "$1.crl" ]] && return
  : >"$work/index"
  if [[ -n "${5:-}" ]]; then
    local certificate date reason serial
    IFS=: read -r certificate date reason <<<"$5"
    serial=$(openssl x509 -in "$certificate.crt" -noout -serial)
    printf 'R\t%s\t%s,%s\t%s\tunknown\t/CN=%s\n' "$NOT_AFTER" "$date" "$reason" "${serial#serial=}" "$certificate" >"$work/index"
  fi
  printf '[ca]\ndefault_ca=ca\ndatabase=%s\ndefault_md=sha384\n[crl]\nauthorityKeyIdentifier=keyid\n' "$work/index" >"$work/cnf"
  openssl ca -gencrl -config "$work/cnf" -crlexts crl -cert "$2.crt" -keyfile "$2.key" -sigopt nonce-type:1 \
    -crl_lastupdate "$3" -crl_nextupdate "$4" -out "$work/pem" 2>/dev/null
  openssl crl -in "$work/pem" -outform DER -out "$1.crl"
}

hex() { od -An -v -tx1 "$1" | tr -d ' \n'; }

# A SEQUENCE of 128 to 65535 bytes.
sequence() {
  local length=$((${#1} / 2)) format='3082%04x%s'
  ((length > 255)) || format='3081%02x%s'
  # shellcheck disable=SC2059
  printf "$format" "$length" "$1"
}

# shellcheck disable=SC2059
unhex() { printf "$(sed 's/../\\x&/g' <<<"$1")"; }

# `openssl ca` always writes a nextUpdate.
without_next_update() { # name from issuer
  [[ -e "$1.crl" ]] && return
  local tbs signature algorithm
  openssl asn1parse -inform DER -in "$2.crl" -strparse 4 -noout -out "$work/tbs"
  # Of its two UTCTimes, side by side, the second.
  tbs=$(hex "$work/tbs" | sed -E 's/^30(81..|82....)//; s/(170d[0-9a-f]{26})170d[0-9a-f]{26}/\1/')
  algorithm=300a06082a8648ce3d040303 # ecdsa-with-SHA384
  unhex "$(sequence "$tbs")" >"$work/tbs"
  openssl dgst -sha384 -sign "$3.key" -sigopt nonce-type:1 -out "$work/signature" "$work/tbs"
  signature=$(hex "$work/signature")
  unhex "$(sequence "$(hex "$work/tbs")$algorithm$(printf '03%02x00' $((${#signature} / 2 + 1)))$signature")" >"$1.crl"
}

bad_signature() { # name from
  [[ -e "$1.crl" ]] && return
  local der last
  der=$(hex "$2.crl")
  last=$(printf '%02x' $((0x${der: -2} ^ 1)))
  unhex "${der%??}$last" >"$1.crl"
}
RESPONDER_EXT=$'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'$IDENTIFIERS
OCSP_SIGNING=$'extendedKeyUsage=OCSPSigning\n'
NO_CHECK=$'noCheck=ignored\n'

key root P-384
[[ -e root.crt ]] || openssl req -new -x509 -key root.key -sha384 -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
  -subj "$SUBJECT_BASE/CN=rades test revocation root CA" -config /dev/null \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out root.crt

key ca P-384
issue ca "rades test revocation CA" "$CA_EXT" root
key ca-other P-384
issue ca-other "rades test revocation other CA" "$CA_EXT" root
key ca-no-crl-sign P-384
issue ca-no-crl-sign "rades test revocation CA without cRLSign" "$CA_NO_CRL_SIGN_EXT" root

key signer P-256
issue signer "rades test revocation signer" "$SIGNER_EXT" ca
key signer-no-crl-sign P-256
issue signer-no-crl-sign "rades test revocation signer without cRLSign" "$SIGNER_EXT" ca-no-crl-sign

# OCSP responders of `ca`.
key responder-nocheck P-384
issue responder-nocheck "rades test revocation responder" "$RESPONDER_EXT$OCSP_SIGNING$NO_CHECK" ca
key responder P-384
issue responder "rades test revocation responder without ocsp-nocheck" "$RESPONDER_EXT$OCSP_SIGNING" ca
key responder-no-purpose P-384
issue responder-no-purpose "rades test revocation responder without the purpose" "$RESPONDER_EXT$NO_CHECK" ca
key responder-expired P-384
issue responder-expired "rades test revocation expired responder" "$RESPONDER_EXT$OCSP_SIGNING$NO_CHECK" ca 20261001000000Z

# The cases are judged at 2026-12-31, but where `cases.tsv` says otherwise.
OLD=20261101000000Z
NEW=20261201000000Z
NEXT=20270601000000Z
REVOKED=260701000000Z

crl root-good root "$NEW" "$NEXT"
crl root-expired root "$OLD" "$NEW"
crl root-ca-revoked root "$NEW" "$NEXT" "ca:$REVOKED:CACompromise"

crl ca-good ca "$NEW" "$NEXT"
crl ca-good-old ca "$OLD" "$NEXT"
crl ca-expired ca "$OLD" "$NEW"
crl ca-future ca 20270115000000Z "$NEXT"
crl ca-revoked ca "$NEW" "$NEXT" "signer:$REVOKED:keyCompromise"
crl ca-revoked-old ca "$OLD" "$NEXT" "signer:$REVOKED:keyCompromise"
crl ca-revoked-expired ca "$OLD" "$NEW" "signer:$REVOKED:keyCompromise"
crl ca-revoked-later ca "$NEW" "$NEXT" "signer:270201000000Z:keyCompromise"
crl ca-on-hold ca "$NEW" "$NEXT" "signer:$REVOKED:certificateHold"
without_next_update ca-no-next-update ca-good ca
bad_signature ca-bad-signature ca-good
crl ca-other ca-other "$NEW" "$NEXT"
crl ca-no-crl-sign ca-no-crl-sign "$NEW" "$NEXT"

for ca in ca ca-other ca-no-crl-sign; do
  openssl verify -x509_strict -CAfile root.crt "$ca.crt" >/dev/null
done
openssl verify -x509_strict -CAfile root.crt -untrusted ca.crt signer.crt >/dev/null
openssl verify -x509_strict -CAfile root.crt -untrusted ca-no-crl-sign.crt signer-no-crl-sign.crt >/dev/null
for responder in responder-nocheck responder responder-no-purpose; do
  openssl verify -x509_strict -CAfile root.crt -untrusted ca.crt "$responder.crt" >/dev/null
done
openssl verify -x509_strict -no_check_time -CAfile root.crt -untrusted ca.crt responder-expired.crt >/dev/null

for crl in *.crl; do
  issuer=${crl%%-*}
  [[ -e "${crl%.crl}.crt" ]] && issuer=${crl%.crl}
  verified=$(openssl crl -inform DER -in "$crl" -noout -CAfile "$issuer.crt" 2>&1 || true)
  expected="verify OK"
  [[ "$crl" == ca-bad-signature.crl ]] && expected="verify failure"
  [[ "$verified" == *"$expected"* ]] || { echo "$crl: $verified, expected $expected" >&2; exit 1; }
done

echo "revocation certificates and CRLs complete"
