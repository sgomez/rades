# DSS, revocation and time

`Dss.java` judges everything at 2026-12-31T00:00:00Z, the time of `manifest_agreement.rs`, by the process for signatures with long-term validation data (EN 319 102-1 §5.5, `LONG_TERM_DATA`).

It fails if the basic process (§5.3) gives another verdict and the file does not say so. In a manifest, a line `#dss-basic <file> <verdict>[,<verdict>]` gives the basic verdict of each signature where it differs.

## Cases

A directory with no manifest has a `cases.tsv`, as [`tests/revocation`](../tests/revocation/README.md): a file has one verdict in a manifest, and here one for each set of revocation data. A line has seven columns, separated by spaces:

| Column | Content |
| --- | --- |
| Case | Its name |
| Signature | The file |
| Revocation data | CRLs (`.crl`) and OCSP responses (`.ocsp`) in DER, separated by commas; `-` without any |
| Time | When it is judged, in ISO 8601 |
| Long-term verdict | `INDICATION[:SUB_INDICATION]`, compared whole |
| Basic verdict | The same; `-` if it is the long-term one |
| Token verdicts | One for each time stamp, separated by commas; `-` without any |

A line `#rades-verdict <case> <verdict> <reason>` gives what rades is to find where it differs from DSS on purpose.

DSS takes the data as material of the document, so it judges every item and picks the latest acceptable one. As an online source, it would see one item for each certificate and check its issuer by the system's clock.

## Policy

`tests/revocation` is judged by `dss/strict-policy.xml`. It differs from `policy.xml` in this:

- `FAIL` for missing or unacceptable revocation data, name constraints, policy tree, unknown critical extensions and expired algorithms.
- Freshness by `nextUpdate`, which DSS's default does not judge.

The other directories keep `policy.xml` until rades judges revocation.
