# Revocation cases

A fictitious root CA, its CAs and TSAs, signatures under them and the CRLs and OCSP responses that `cases.tsv` combines with them. DSS gives the verdict of each case; the format and the policy are in [`oracles/revocation.md`](../../oracles/revocation.md).

Certificates are valid from 2026-01-01, signatures claim and are stamped on 2026-06-01 and revocations are of 2026-07-01, unless the name of the file says otherwise. `-expired` certificates and `ca-lapsed` expire on 2026-10-01.

A signature is a CAdES B-B (`bb*.p7m`) or a CAdES B-T (`bt*.p7m`); `bt.pdf`, `bt.xml`, `bt.jws` and `bt.asics` are the B-T of the other formats. A `signer-` certificate is named after its CA or its fault, and all but `signer-no-crl-sign` have the key `signer.key`. `root-unknown` is not trusted.

A CRL is named after its issuer, a CA of this directory, and what sets it apart; without a suffix it is the CA's `-good` one.

| CRL | What it is |
| --- | --- |
| `-good` | Revokes nothing, valid from 2026-12-01 to 2027-06-01, as every other but where noted |
| `-old` | Issued on 2026-11-01, not expired |
| `-before-expiry`, `-before` after `ca-lapsed` | Issued on 2026-09-01 |
| `-expired` | Expired on 2026-12-01 |
| `-expired-early` | Expired on 2026-05-01 |
| `-future` | Issued on 2027-01-15 |
| `-no-next-update` | Without `nextUpdate` |
| `-revoked`, `-on-hold` | Has the signer |
| `-revoked-before`, `-on-hold-before` | The same, since 2026-05-01 |
| `-keeps-expired` | With `expiredCertsOnCRL` |
| `-revoked-later` | Revokes the signer on 2027-02-01 |
| `root-ca-revoked`, `root-tsa-revoked` | Revoke `ca` and `tsa`; with `-before`, on 2026-05-01 |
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

`./generate.sh` makes only what is missing with OpenSSL (3.4 or later) and changes nothing that exists; no other recipe runs it. `../integration/revocation*.rs` make the signatures, with their time stamps: `just bless revocation`.
