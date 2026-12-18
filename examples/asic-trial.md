# ASiC trial: how the pieces fit

Throwaway code of [Trial against DSS's ASiC cases](https://github.com/sgomez/rades/issues/352), never merged. DSS's code, tests and files stay in the checkout (`~/Developer/SideProjects/dss`, tag 6.5.1): only totals, reasons and our own cases come here.

Decisions to follow: the resolution of [ZIP engine and two-phase ASiC API](https://github.com/sgomez/rades/issues/351) and the findings of issues 349, 350 and 354 (`gh issue view <n> --json comments --jq '.comments[].body'`; research files on branches `research/asic-standards`, `research/asic-rfirma`, `research/asic-dss`). Scope: B-B and B-T of ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES; creating, opening, adding a signature file (O-06) and augmenting B-B to B-T (O-11).

## Pieces

| Piece | Where | Depends on |
| --- | --- | --- |
| ZIP engine: reader, rewriting writer, CRC-32 | `src/zip.rs`, `src/zip/` (private) | nothing |
| DSS oracle: generate, validate, compare | `oracles/dss/CompareAsic.java` | this contract only |
| ASiC `Container` and the cases | `src/asic.rs`, `src/asic/`, `examples/asic_cases/` | engine |
| DSS corpus reader | `examples/asic_corpus.rs` | engine and `Container::open` |

## Case directory (signer → oracle)

`cargo run --release --example asic_cases <out>` writes into `<out>`:

- one container per case, `<name>.asics` or `<name>.asice`;
- each data object it signed, `<name>.data-<i>`, its bytes as given;
- `cases.tsv`, one line per case, tab-separated, header line first:

```
name  form  format  level  signer  digest  time  data  options
```

- `form`: `S` or `E`. `format`: `CAdES` or `XAdES`.
- `level`: `B` or `T`: what every signature in the container should reach.
- `signer`: `rsa` or `ecdsa`: `tests/pki/signer-<rsa|ecdsa>.{key,crt,p12}` (PKCS#12 password in `tests/pki/README.md`).
- `digest`: `SHA-256`, `SHA-384` or `SHA-512`.
- `time`: the signing time, Unix seconds (UTC).
- `data`: the data objects, `|`-separated, each `<name in the container>:<MIME type>:<file>`, with `<file>` a `<name>.data-<i>`; names are percent-encoded in this column only (`%7C`, `%3A`, `%25`, `%09`).
- `options`: comma-separated, or `-`:
  - `cosign-of=<case>`: adds a signature to the output of `<case>` (O-06): inside its signature file in ASiC-S, a new `META-INF/signatures<n>.xml` in ASiC-E.
  - `foreign=<file>`: the container started from is `<out>/foreign/<file>`, made by DSS (`generate` below), not a case of ours.
  - `add-data`: in ASiC-E, the co-signature also adds the data objects of `data` that the container lacked.
  - `augment-of=<case>`: adds a signature time stamp to every signature of the output of `<case>` (O-11).
  - `content-time-stamp`, `commitment=<proof-of-origin|…>`, `role=<text>`, `policy=<oid>` with `policy-hash=<base64 SHA-256>`: inner attributes, as in the CAdES and XAdES trials.

Time stamps come from the test TSA (`openssl ts` with `tests/pki/tsa.{crt,key}`, policy `1.2.3.4.1`, as in `examples/xades_cases/tsa.rs` on `origin/poc/dss-xades-bt`).

## Oracle

```sh
jbang oracles/dss/CompareAsic.java generate tests/pki <out>/foreign
jbang oracles/dss/CompareAsic.java validate tests/pki oracles/dss/policy.xml <out>
jbang oracles/dss/CompareAsic.java compare  tests/pki <out>
```

`generate`: DSS makes ASiC-S and ASiC-E containers of its own, B-B, with `tests/pki`, over data of ours, into `<out>/foreign`, one `.tsv` line each (`file form format data`), so that rades co-signs and augments what DSS made.

`validate`: every signature in every container, with its DSS indication, level and container type; a line per file and the total of containers whose every signature passes at the expected level.

`compare`: DSS builds each case of `cases.tsv` with the same key, time, data and options (for `cosign-of`, over rades's container; for `augment-of`, over rades's B-B with the same tokens), then both containers are compared: entry names and order, compression method of each entry, `mimetype`, `META-INF/manifest.xml` and `ASiCManifest` element by element, and the inner signature field by field as `Compare.java` and `XadesFields.java` do (identifiers, digests over them and the signature value left out). Prints every difference and the total of cases with none.

## Running it

```sh
cargo run --release --example asic_cases <out>
cargo run --release --example asic_corpus ~/Developer/SideProjects/dss
```

`asic_corpus` opens every ZIP under `dss-asic-cades`, `dss-asic-xades` and `dss-asic-common` test resources with `Container::open`, lists form, signature files and deviations, decodes each signature file with the existing CAdES or XAdES API, and prints the totals and the reason of each failure. It also rewrites each container through a no-op change and checks that every entry but `mimetype` keeps its bytes.
