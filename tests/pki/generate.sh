#!/usr/bin/env bash
# Creates whatever is missing of the test PKI, its CRLs and the third-party CAdES B-B fixture next to this script,
# and the responses of its TSA to the requests in ../tsa, keeping every existing key and certificate; `--fresh` deletes them all first.
# Everything here is fictitious; no test uses a real certificate.
set -euo pipefail

cd "$(dirname "$0")"

DAYS=36500
P12_PASSWORD=rades
SUBJECT_BASE="/O=rades test"

case "${1:-}" in
  "") ;;
  --fresh) rm -f ./*.crt ./*.key ./*.p12 ./*.crl ./*.p7m ./content.txt ../tsa/*.tsr ;;
  *) echo "usage: $0 [--fresh]" >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

ca_ext() {
  printf 'basicConstraints=critical,CA:TRUE,pathlen:%s\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$1"
}

signer_ext() {
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,nonRepudiation,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
}

tsa_ext() {
  signer_ext
  printf 'extendedKeyUsage=critical,timeStamping\n'
}

key() { # name genpkey-options...
  local name=$1
  shift
  [[ -e "$name.key" ]] || openssl genpkey "$@" -out "$name.key" 2>/dev/null
}

issue() { # name common-name extensions parent [not-before not-after digest]
  local name=$1 cn=$2 ext=$3 parent=$4 digest=${7:-sha384}
  [[ -e "$name.crt" ]] && return
  not_before=${5:-$(openssl x509 -in "$parent.crt" -noout -startdate -dateopt iso_8601 | sed 's/^notBefore=//; s/[-: ]//g')}
  local validity=(-days "$DAYS")
  [[ -n "${6:-}" ]] && validity=(-not_after "$6")
  printf '%s\n' "$ext" >"$work/$name.ext"
  openssl req -new -key "$name.key" -subj "$SUBJECT_BASE/CN=$cn" -out "$work/$name.csr"
  openssl x509 -req -in "$work/$name.csr" -CA "$parent.crt" -CAkey "$parent.key" \
    -CAcreateserial -CAserial "$work/serial" "-$digest" -not_before "$not_before" "${validity[@]}" \
    -extfile "$work/$name.ext" -out "$name.crt" 2>/dev/null
}

key root -algorithm EC -pkeyopt ec_paramgen_curve:P-384
[[ -e root.crt ]] || openssl req -new -x509 -key root.key -sha384 -days "$DAYS" \
  -subj "$SUBJECT_BASE/CN=rades test root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out root.crt

key intermediate -algorithm EC -pkeyopt ec_paramgen_curve:P-384
issue intermediate "rades test intermediate CA" "$(ca_ext 0)" root

key signer-rsa -algorithm RSA -pkeyopt rsa_keygen_bits:3072
issue signer-rsa "rades test signer RSA" "$(signer_ext)" intermediate

key signer-ecdsa -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue signer-ecdsa "rades test signer ECDSA" "$(signer_ext)" intermediate

key signer-ecdsa-p384 -algorithm EC -pkeyopt ec_paramgen_curve:P-384
issue signer-ecdsa-p384 "rades test signer ECDSA P-384" "$(signer_ext)" intermediate

key signer-ecdsa-p521 -algorithm EC -pkeyopt ec_paramgen_curve:P-521
issue signer-ecdsa-p521 "rades test signer ECDSA P-521" "$(signer_ext)" intermediate

key signer-ecdsa-brainpool -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP256r1
issue signer-ecdsa-brainpool "rades test signer ECDSA brainpoolP256r1" "$(signer_ext)" intermediate

for bits in 384 512; do
  key "signer-ecdsa-brainpool$bits" -algorithm EC -pkeyopt "ec_paramgen_curve:brainpoolP${bits}r1"
  issue "signer-ecdsa-brainpool$bits" "rades test signer ECDSA brainpoolP${bits}r1" "$(signer_ext)" intermediate
done

key signer-ed25519 -algorithm ED25519
issue signer-ed25519 "rades test signer Ed25519" "$(signer_ext)" intermediate

key intermediate-ed25519 -algorithm ED25519
issue intermediate-ed25519 "rades test intermediate CA Ed25519" "$(ca_ext 0)" root
key signer-ed25519-issued -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue signer-ed25519-issued "rades test signer issued with Ed25519" "$(signer_ext)" intermediate-ed25519

# The neutral element as its public key: of small order, and with no private key.
if [[ ! -e signer-ed25519-weak.crt ]]; then
  { printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00\x01'; head -c 31 /dev/zero; } >"$work/weak.der"
  openssl pkey -pubin -inform DER -in "$work/weak.der" -out "$work/weak.pub"
  signer_ext >"$work/weak.ext"
  not_before=$(openssl x509 -in intermediate.crt -noout -startdate -dateopt iso_8601 | sed 's/^notBefore=//; s/[-: ]//g')
  openssl x509 -new -force_pubkey "$work/weak.pub" -subj "$SUBJECT_BASE/CN=rades test signer Ed25519 weak key" \
    -CA intermediate.crt -CAkey intermediate.key -CAcreateserial -CAserial "$work/serial" -sha384 \
    -not_before "$not_before" -days "$DAYS" -extfile "$work/weak.ext" -out signer-ed25519-weak.crt
fi

# Outside their validity whenever the tests run.
key signer-expired -algorithm RSA -pkeyopt rsa_keygen_bits:3072
issue signer-expired "rades test signer expired" "$(signer_ext)" intermediate 20200101000000Z 20210101000000Z

key signer-not-yet-valid -algorithm RSA -pkeyopt rsa_keygen_bits:3072
issue signer-not-yet-valid "rades test signer not yet valid" "$(signer_ext)" intermediate 20900101000000Z 20910101000000Z

# Weak or legacy keys, and a certificate with a weak signature, for the validation findings.
for bits in 512 1024 2048; do
  key "signer-rsa-$bits" -algorithm RSA -pkeyopt "rsa_keygen_bits:$bits"
  issue "signer-rsa-$bits" "rades test signer RSA $bits" "$(signer_ext)" intermediate
done

key signer-sha1-issued -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue signer-sha1-issued "rades test signer issued with SHA-1" "$(signer_ext)" intermediate "" "" sha1

key tsa -algorithm RSA -pkeyopt rsa_keygen_bits:3072
issue tsa "rades test TSA" "$(tsa_ext)" intermediate

# TSAs `openssl ts` refuses to stamp with: the tests sign their tokens.
key tsa-expired -algorithm RSA -pkeyopt rsa_keygen_bits:3072
issue tsa-expired "rades test TSA expired" "$(tsa_ext)" intermediate 20200101000000Z 20210101000000Z

key tsa-no-purpose -algorithm RSA -pkeyopt rsa_keygen_bits:3072
issue tsa-no-purpose "rades test TSA with no purpose" "$(signer_ext)" intermediate

# A multi-valued RDN and every character RFC 4514 escapes, for the certificate accessors.
[[ -e dn.crt ]] || openssl req -new -x509 -key signer-ecdsa.key -sha256 -days "$DAYS" -utf8 \
  -subj '/C=ES/O= #rades, "test"; <ñ> \\ \+ /OU=#unit+serialNumber=TINES-00000000T/organizationIdentifier=VATES-00000000/CN=rades test DN' \
  -out dn.crt

signers=(signer-rsa signer-ecdsa signer-ecdsa-p384 signer-ecdsa-p521 signer-ecdsa-brainpool signer-ed25519)

cat intermediate.crt root.crt >"$work/chain.pem"

for signer in "${signers[@]}"; do
  [[ -e "$signer.p12" ]] || openssl pkcs12 -export -inkey "$signer.key" -in "$signer.crt" \
    -certfile "$work/chain.pem" -name "$signer" \
    -passout "pass:$P12_PASSWORD" -out "$signer.p12"
done

for signer in "${signers[@]}" signer-ecdsa-brainpool{384,512} signer-rsa-{512,1024,2048} signer-sha1-issued signer-ed25519-weak tsa tsa-no-purpose; do
  openssl verify -x509_strict -CAfile root.crt -untrusted intermediate.crt "$signer.crt" >/dev/null ||
    { echo "chain of $signer does not verify up to the root" >&2; exit 1; }
done

openssl verify -x509_strict -CAfile root.crt -untrusted intermediate-ed25519.crt signer-ed25519-issued.crt >/dev/null ||
  { echo "chain of signer-ed25519-issued does not verify up to the root" >&2; exit 1; }

for signer in signer-expired signer-not-yet-valid tsa-expired; do
  openssl verify -x509_strict -no_check_time -CAfile root.crt -untrusted intermediate.crt "$signer.crt" >/dev/null ||
    { echo "chain of $signer does not verify up to the root" >&2; exit 1; }
done

# Of the validity of the signers, whatever the clock says, and of that of `signer-not-yet-valid`.
crl() { # name issuer this-update
  [[ -e "$1.crl" ]] && return
  : >"$work/index"
  # `expiredCertsOnCRL`, since 2020-01-01: they still say the status of the expired signer and TSA.
  printf '[ca]\ndefault_ca=ca\ndatabase=%s\ndefault_md=%s\n[crl]\nauthorityKeyIdentifier=keyid\n2.5.29.60=DER:180f32303230303130313030303030305a\n' \
    "$work/index" "${4:-sha384}" >"$work/crl.cnf"
  openssl ca -gencrl -config "$work/crl.cnf" -crlexts crl -cert "$2.crt" -keyfile "$2.key" \
    -crl_lastupdate "$3" -crl_nextupdate 21260101000000Z -out "$work/crl.pem" 2>/dev/null
  openssl crl -in "$work/crl.pem" -outform DER -out "$1.crl"
}

crl root root 20261201000000Z
crl intermediate intermediate 20261201000000Z
crl intermediate-ed25519 intermediate-ed25519 20261201000000Z default
crl intermediate-2090 intermediate 20900601000000Z

for crl in *.crl; do
  issuer=${crl%.crl}
  issuer=${issuer%-2090}
  verified=$(openssl crl -inform DER -in "$crl" -noout -CAfile "$issuer.crt" 2>&1)
  [[ "$verified" == *"verify OK"* ]] || { echo "$crl does not verify" >&2; exit 1; }
done

[[ -e content.txt ]] || printf 'rades test content\n' >content.txt
[[ -e cades-bb.p7m ]] || openssl cms -sign -binary -cades -md sha256 -nodetach -outform DER \
  -in content.txt -signer signer-rsa.crt -inkey signer-rsa.key \
  -certfile "$work/chain.pem" -out cades-bb.p7m

# Streaming writes indefinite lengths and one chunk every 4096 bytes; the content is `content.txt` 500 times.
if [[ ! -e cades-bb-ber.p7m ]]; then
  for _ in {1..500}; do cat content.txt; done >"$work/long.txt"
  openssl cms -sign -binary -cades -md sha256 -nodetach -stream -outform DER \
    -in "$work/long.txt" -signer signer-rsa.crt -inkey signer-rsa.key \
    -certfile "$work/chain.pem" -out cades-bb-ber.p7m
fi

# A curve rades does not verify on, signed by OpenSSL since rades does not create on it.
[[ -e cades-bb-brainpool512.p7m ]] || openssl cms -sign -binary -cades -md sha512 -nodetach -outform DER \
  -in content.txt -signer signer-ecdsa-brainpool512.crt -inkey signer-ecdsa-brainpool512.key \
  -certfile "$work/chain.pem" -out cades-bb-brainpool512.p7m

for fixture in cades-bb.p7m cades-bb-ber.p7m cades-bb-brainpool512.p7m; do
  openssl cms -verify -binary -inform DER -in "$fixture" -CAfile root.crt -out /dev/null 2>/dev/null ||
    { echo "$fixture does not verify" >&2; exit 1; }
done

if [[ ! -e cades-bb-tampered.p7m ]]; then
  offset=$(LC_ALL=C grep -obUa 'rades test content' cades-bb.p7m | cut -d: -f1 | head -n1)
  cp cades-bb.p7m cades-bb-tampered.p7m
  printf 'X' | dd of=cades-bb-tampered.p7m bs=1 seek="$offset" conv=notrunc 2>/dev/null
fi

if openssl cms -verify -binary -inform DER -in cades-bb-tampered.p7m -CAfile root.crt -out /dev/null 2>/dev/null; then
  echo "the tampered fixture still verifies" >&2
  exit 1
fi

tsa_config() { # signing-certificate-digest clock-precision-digits
  cat <<EOF
[tsa]
serial = $work/tsa-serial
signer_digest = sha256
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.2
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_alg = $1
clock_precision_digits = $2
EOF
}

stamp() { # request response signing-certificate-digest clock-precision-digits options...
  local request=../tsa/$1.tsq response=../tsa/$2.tsr
  tsa_config "$3" "$4" >"$work/tsa.cnf"
  shift 4
  [[ -e "$response" ]] || openssl ts -reply -config "$work/tsa.cnf" -section tsa -queryfile "$request" \
    -signer tsa.crt -inkey tsa.key "$@" -out "$response" 2>/dev/null
}

openssl rand -hex 8 | tr a-f A-F >"$work/tsa-serial"
stamp content content sha256 0
stamp content content-v1 sha1 0
stamp policy policy sha512 3 -chain "$work/chain.pem"
stamp other other sha256 0
stamp refused refused sha256 0

responses=(content:content content:content-v1 policy:policy other:other)
for request in ../tsa/bt-*.tsq; do
  name=$(basename "$request" .tsq)
  stamp "$name" "$name" sha256 0
  responses+=("$name:$name")
done

for response in "${responses[@]}"; do
  openssl ts -verify -queryfile "../tsa/${response%:*}.tsq" -in "../tsa/${response#*:}.tsr" \
    -CAfile root.crt -untrusted intermediate.crt >/dev/null 2>&1 ||
    { echo "time stamp ${response#*:}.tsr does not verify" >&2; exit 1; }
done

echo "test PKI, CAdES B-B fixture and time stamps complete"
