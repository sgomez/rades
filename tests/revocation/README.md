# Revocation cases

A fictitious root CA and its CAs, a CAdES B-B under each kind of CA, and the CRLs that `cases.tsv` combines with them. DSS gives the verdict of each case; the format and the policy are in [`oracles/revocation.md`](../../oracles/revocation.md).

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

`./generate.sh` makes only what is missing with OpenSSL (3.4 or later) and changes nothing that exists; no other recipe runs it. `../integration/revocation.rs` makes the signatures: `just bless revocation::`.
