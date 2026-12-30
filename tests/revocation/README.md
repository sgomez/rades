# Revocation cases

A fictitious root CA and its CAs, a CAdES B-B under each kind of CA, and the CRLs and OCSP responses that `cases.tsv` combines with them. DSS gives the verdict of each case; the format and the policy are in [`oracles/revocation.md`](../../oracles/revocation.md).

Certificates are valid from 2026-01-01, signatures claim 2026-06-01 and revocations are of 2026-07-01, unless the name of the file says otherwise. A CRL is named after its issuer (`root`, `ca`, `ca-other`, `ca-no-crl-sign`) and what sets it apart:

| CRL | What it is |
| --- | --- |
| `-good` | Revokes nothing, valid from 2026-12-01 to 2027-06-01, as every other but where noted |
| `-old` | Issued on 2026-11-01, not expired |
| `-expired` | Expired on 2026-12-01 |
| `-future` | Issued on 2027-01-15 |
| `-no-next-update` | Without `nextUpdate` |
| `-revoked`, `-on-hold` | Has the signer |
| `-revoked-later` | Revokes the signer on 2027-02-01 |
| `root-ca-revoked` | Revokes `ca` |
| `-bad-signature` | `ca-good` with a bit of its signature changed |

An OCSP response is named after who signs it and what sets it apart. All are about the signer, but `-other-certificate`; good, produced on 2026-12-01 and valid to 2027-06-01, where the name says nothing else:

| Signer | Certificate |
| --- | --- |
| `ca` | The CA itself |
| `responder-nocheck` | With `ocsp-nocheck` |
| `responder` | Without it |
| `responder-no-purpose` | With `ocsp-nocheck`, without `id-kp-OCSPSigning` |
| `responder-expired` | Expired on 2026-10-01 |

| Response | What it is |
| --- | --- |
| `-good-old` | Produced on 2026-11-01, but for `responder-expired`, whose one is of 2026-09-01 |
| `-revoked`, `-on-hold`, `-unknown` | The status of the signer |
| `-expired` | Expired on 2026-12-01 |
| `-no-next-update` | Without `nextUpdate` |
| `-other-certificate` | About `responder`, not the signer |
| `ca-bad-signature` | `ca-good` with a bit of its signature changed |

`../../oracles/dss/GenerateOcsp.java` writes them, run by hand with `jbang oracles/dss/GenerateOcsp.java tests/revocation`: `openssl ocsp` only writes the current time.

`./generate.sh` makes only what is missing with OpenSSL (3.4 or later) and changes nothing that exists; no other recipe runs it. `../integration/revocation.rs` makes the signatures: `just bless revocation::`.
