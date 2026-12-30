# ASiC cases

The containers rades makes in the tests, for the oracles of `oracles/README.md`: `Dss.java` validates each one through its `manifest*.tsv`, and `CompareAsic.java` has DSS build each case of `cases.tsv` to compare both.

`cases.tsv` has a header line, then one line per case, tab-separated: `name form format level signer digest time data options`.

- `form` is `S` or `E`, `format` `CAdES` or `XAdES`, `level` `B` or `T`, what every signature of the container reaches. The container is `<name>.asics` or `<name>.asice`.
- `signer` names `tests/pki/signer-<signer>.p12` (`rsa`, `ecdsa`, `ecdsa-p384`, `ecdsa-p521`); `rsa-pss` signs with `signer-rsa.p12` and RSA-PSS. `digest` is `SHA-256`, `SHA-384` or `SHA-512`, and `time` the signing time in Unix seconds.
- `data` lists the data objects, `|`-separated, each `<name in the container>:<MIME type>:<file>`, the file relative to the directory; in this column only, the name escapes `%`, `|`, `:` and tab as `%25`, `%7C`, `%3A` and `%09`.
- `options` is `-` or comma-separated: `cosign-of=<case>` signs the container of an earlier case again (O-06), `add-data` with it adds the data objects that container lacks, `foreign=<file>` starts from `foreign/<file>`, made by DSS, `augment-of=<case>` (or `augment-of=foreign`) time-stamps every signature of that container (O-11), and `content-time-stamp`, `commitment=<proof-of-origin|…>`, `role=<text>`, `place=<locality>/<country>`, `policy=<oid>` with `policy-hash=<base64 SHA-256>` set the inner attributes.

`foreign/` holds the B-B containers of DSS that rades co-signs and augments, with `foreign.tsv`, made with `tests/pki` by `CompareAsic.java generate tests/pki tests/asic/foreign`, run by hand. `CompareAsic.java fields <container>` prints every field of a container.

`foreign/dss-e-cades-*.asice` are ASiC-E with CAdES that DSS signs with `tests/pki`, sound and faulty, judged by `manifest-e-cades.tsv`: `CompareAsic.java generate-cades tests/pki tests/asic/foreign`, run by hand. `AsicCadesContainers.java` says how each fault is made. A `#rades-verdict` line whose reason starts with `provisional:` says what rades finds until it judges that case.

`e-xades-tampered-manifest.asice` is `e-xades-two` without its `manifest.xml`, an oracle limit: DSS judges neither `mimetype` nor `manifest.xml` of an ASiC-E but for the manifest's absence. Any value of `mimetype`, and a manifest dropping, adding or retyping an entry, malformed or with another root type, all pass.

`autofirma-*-bt.asics` and `autofirma-*-cosign.asics` are AutoFirma's ASiC-S of `../autofirma` augmented and co-signed by rades; `CompareAsic.java` cannot start from them, so only `Dss.java` judges them. DSS fails AutoFirma's XAdES ASiC-S already at B-B (`The manifest entry object is not intact!`), and so its B-T, which it still reads at `XAdES-BASELINE-T`, and its signature in the co-signed container, where it passes rades'.

`s-cades-cosign-same-signer.asics`, a CAdES co-signature by the certificate that signed first, is not in `cases.tsv`: `Fields.java` keys a signer by its serial number (`oracles/README.md`).

`s-time-stamp-trailing-bytes.asics`, a time stamp of the data object with a line feed after its token, is not in `cases.tsv` either: rades reads it and does not make it.

How the oracle has DSS build the same:

- DSS writes a MIME type it does not know as `application/octet-stream`, so the oracle hands it the type as given.
- DSS takes either a container or data objects, never both: for `add-data`, the oracle adds the missing data objects to rades' container through DSS's ZIP writer, then co-signs that.
- Time stamps are the tokens of rades' container, looked up by imprint. The canonicalization of `SignedInfo` and `SignedProperties`, and the digest and canonicalization of the signature time stamp, are read from rades' container; the content time stamps DSS embeds are those rades' container adds.
