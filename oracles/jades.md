# DSS and JAdES

`dss/CompareJades.java compare tests/pki tests/jades` has DSS build each case of `tests/jades/cases*.tsv` (format, how DSS builds the same and the oracle limits in [`tests/jades/README.md`](../tests/jades/README.md)), co-signing, countersigning or augmenting rades' JWS where the case does, and compares both JWS field by field (`JadesFields.java`): each protected and unprotected header member, each `etsiU` component decoded with its encoding, the payload, the serialization and its members, and a `cSig` as a JWS of its own. Member order, whitespace and signature values are not fields. A case DSS cannot build fails, and so does any difference `JadesDifferences.java` does not accept; each entry there names the field, the reason and which values may differ:

| Field | DSS | rades | Why |
| --- | --- | --- | --- |
| `srCms` commitment | id with DSS's own `desc` | id alone | `desc` is optional; the id is checked by `Dss.java` through `#dss-commitment`. Any other difference in `srCms` fails |
| `sigPSt` `sigPolDoc` | padded base64 | unpadded base64url | the document is the same; TS 119 182-1 says base64url. Any other difference in `sigPSt` fails |
| `x5t#o` `digAlg` | DSS's short name (`S384`) | IANA registry name (`sha-384`) | TS 119 182-1 5.2.2.2 asks for the IANA "Named Information Hash Algorithm Registry"; `digVal` and the rest must match. DSS writes `x5t#S256` for SHA-256, which the TS reserves to it, so `x5t-o` cases use SHA-384 and SHA-512 |
| `sigD` `ctys` | the media type of each document, `octet-stream` for one it does not know | absent | `ctys` is optional and rades has no media type to give. Any other difference in `sigD` fails |

`Dss.java` validates each JWS of `tests/jades` through its `manifest*.tsv`, a `.json` or compact `.jws` file like any other signature.

`CompareJades.java selftest tests/pki oracles/dss/policy.xml`, in `just oracles`, checks the oracle without rades: DSS signs cases of its own covering every column and option, `Dss.java` validates them, and the comparison passes them against themselves, written again with other member order and whitespace, and with each accepted difference made; it fails one change for each column and option of every case (`JadesMutations.java`), a commitment id changed with its `desc` left out among them.

`just dss-jades <DSS checkout>` opens every JWS of the checkout's `dss-jades/src/test/resources/validation` (`tests/integration/dss_jades.rs`) and matches it with what DSS's own test of the file expects: open clean, open with the defects of a file DSS finds not ETSI or structurally invalid, refused, or without signatures (a JWS whose `signatures` is empty). It prints the totals and the reason of each mismatch; the floor is 61 of 62, the one mismatch a non-string payload, which DSS opens and rades refuses on purpose, and the 11 files above B-T open with their LT and LTA components raw. DSS reads `nbf` in `crit` as a header it does not understand, and rades as a claim no JAdES specification defines, a defect. DSS's files are never committed, so it is not part of `just oracles`.

The requirements matrix is [`docs/jades-bb-matrix.md`](../docs/jades-bb-matrix.md).
