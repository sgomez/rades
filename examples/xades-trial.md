# XAdES trial: how the pieces fit

Throwaway code of [Trial against DSS's XAdES cases](https://github.com/sgomez/rades/issues/244), never merged. DSS's code, tests and files stay in the checkout (`~/Developer/SideProjects/dss`, tag 6.5.1): only totals, reasons and our own cases come here.

Decisions to follow: ADR-0004 (`docs/adr/0004-private-insert-only-xml-engine.md` on branch `docs/xades-engine-adr`) and the resolutions of issues 242 and 243 (`gh issue view <n> --comments`).

## Pieces

| Piece | Where | Depends on |
| --- | --- | --- |
| XML engine: reader, the six C14N, fixed transforms | `src/xml.rs`, `src/xml/` (private) | nothing |
| DSS oracle: validate and compare | `oracles/dss/CompareXades.java` | this contract only |
| XAdES B-B and B-T signer | `src/xades.rs`, `src/xades/`, `examples/xades_cases/` | engine |
| DSS corpus reader | `examples/xades_corpus.rs` | engine |

## Case directory (signer → oracle)

`cargo run --release --example xades_cases <out>` writes into `<out>`:

- one signed file per case, `<name>.xml`;
- the inputs it signed, `<name>.input.xml` (or `.input.bin` for non-XML content), and for detached cases the detached files `<name>.detached-<i>.<ext>`;
- `cases.tsv`, one line per case, tab-separated, header line first:

```
name  packaging  level  signer  digest  c14n  time  input  options
```

- `packaging`: `enveloped`, `enveloping`, `detached`, `internally-detached`.
- `level`: `B` or `T`: what the file should reach.
- `signer`: `rsa`, `rsa-pss` or `ecdsa`: key and certificate `tests/pki/signer-<rsa|ecdsa>.{key,crt,p12}` (PKCS#12 password in `tests/pki/README.md`); `rsa-pss` uses the RSA key.
- `digest`: `SHA-256`, `SHA-384` or `SHA-512`, for references, properties and the signature.
- `c14n`: the canonicalization URI used for `ds:SignedInfo` and every same-document reference to content. What rades writes itself (`SignedProperties`, a signed `KeyInfo`, time stamps) always uses exclusive C14N 1.0 (resolution of issue 242).
- `time`: the signing time, Unix seconds (UTC).
- `input`: the input file name, or `-`; detached files are found by the `<name>.detached-` prefix.
- `options`: comma-separated, or `-`. Each is `key` or `key=value`:
  - `enveloped-form=alone|open`: `alone` uses `enveloped-signature`; `open` uses XPath Filter 2.0 subtract `/descendant::ds:Signature` (open to co-signatures).
  - `chain`: `ds:KeyInfo` also carries `tests/pki/intermediate.crt`.
  - `keyinfo-signed`: a reference covers `ds:KeyInfo`.
  - `policy=<oid>`: explicit signature policy with the hash given as `policy-hash=<base64 SHA-256>`.
  - `commitment=<proof-of-origin|proof-of-receipt|proof-of-delivery|proof-of-sender|proof-of-approval|proof-of-creation>`.
  - `role=<text>`: claimed role (`SignerRoleV2`).
  - `place=<city>/<country>`: `SignatureProductionPlaceV2`.
  - `content-time-stamp`: an `AllDataObjectsTimeStamp`.
  - `cosign-of=<name>`: signs the output of case `<name>` again (co-signature).
  - `countersign-of=<name>`: countersigns the (only, or last) signature of `<name>`.
  - `augment-of=<name>`: adds a signature time stamp to the output of `<name>` (B → T).
  - `parent=<id>`: the signature goes in the element whose identifier is `<id>`.
  - `target=<id>`: internally detached reference to the element with that identifier.

Time stamps come from the test TSA (`openssl ts` with `tests/pki/tsa.{crt,key}`, policy `1.2.3.4.1`, as in `examples/pades_cases/tsa.rs` on `origin/poc/dss-pades-bt`).

## Oracle

```sh
jbang oracles/dss/CompareXades.java validate tests/pki oracles/dss/policy.xml <out>
jbang oracles/dss/CompareXades.java compare  tests/pki <out>
```

`validate`: every signature in every `<name>.xml`, countersignatures included, with its DSS indication and level; a line per file and the total that pass at the expected level.

`compare` also leaves DSS's signatures in `<out>/dss`. `jbang oracles/dss/CompareXades.java selftest tests/pki oracles/dss/policy.xml <dir>` writes a case directory whose files DSS signs itself, with `Id` values of their own, then runs both modes over it.

`compare`: DSS signs each case of `cases.tsv` with the same key, time, input and options, then both signatures are compared field by field, ignoring `Id` values, values derived from them and the signature value. Prints every difference and the total of cases with none.

## Running it

```sh
cargo run --release --example xades_cases <out>
cargo run --release --example xades_corpus <DSS checkout>/dss-xades/src/test/resources
jbang oracles/dss/CompareXades.java validate tests/pki oracles/dss/policy.xml <out>
jbang oracles/dss/CompareXades.java compare tests/pki <out>
```

The output directory must exist. The test TSA needs `openssl`.
