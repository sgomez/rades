# JAdES cases

The JWS rades makes in the tests, for the oracles of `oracles/README.md`: `Dss.java` validates each one through its `manifest*.tsv`, and `CompareJades.java` has DSS build each case of `cases.tsv` and `cases-*.tsv` to compare both.

Each `cases*.tsv` has a header line, then one line per case, tab-separated: `name serialization level packaging b64 signer digest time payload options`.

- The golden vector is `<name>.jws` for a compact JWS of its own, `<name>.json` for any other, a countersigned one included.
- `serialization` is `compact`, `flattened` or `general`: that of the case's own signature, for a countersignature the `cSig`'s. `level` is `B` or `T`.
- `packaging` is `attached`, `detached` (no `sigD`), `object-id-by-uri` or `object-id-by-uri-hash`; `b64` is `true` or `false`.
- `signer` names `tests/pki/signer-<signer>.p12` (`rsa`, `ecdsa`, `ecdsa-p384`, `ecdsa-p521`, `ed25519`); `rsa-pss` signs with `signer-rsa.p12` and RSA-PSS. `digest` is `SHA-256`, `SHA-384` or `SHA-512`, of the signature algorithm and of `hashV`, `SHA-512` for `ed25519`, as DSS names `EdDSA`; `time` is `iat`, in Unix seconds.
- `payload` is `-` or lists the signed data, `|`-separated, each `<name>:<MIME type>:<file>`, the file relative to the directory: one for `attached` and `detached`, one or more for `sigD`, whose `pars` and `ctys` are the names and types. The type of an attached payload is its `cty`, `-` for none; DSS writes `application/` types without the prefix. The name escapes `%`, `|`, `:` and tab as `%25`, `%7C`, `%3A` and `%09`. For `Dss.java`, a `sigD` name is the name of its file.
- `options` is `-` or comma-separated, a key given more than once for a list:
  - what the case starts from: `cosign-of=<case>` adds a signature to that case's JWS, `countersign-of=<case>` a `cSig` to its last signature, `augment-of=<case>` a `sigTst` to each of its signatures. A co-signature's `payload` is what it signs, as for a first signature; that of the other two is the detached content of the JWS they start from, or `-`.
  - protected header: `kid` (DSS's, the base64 of the DER `IssuerSerial`), `typ`, `x5t-o=<digest>` (`x5t#o` instead of `x5t#S256`), `commitment=<proof-of-origin|…>` (`srCms`), `role=<text>` (`srAts` claimed), `place=<locality>/<country>` (`sigPl`), `policy=<URI or urn:oid:…>` with `policy-hash=<base64 SHA-256>` and an optional `policy-uri=<SPURI>` (`sigPId`), and `content-time-stamp` (`adoTst`).
  - `x5c=protected|unprotected|etsiU|none`, `protected` by default, and `chain`, which adds the intermediate to it.
  - `etsiU`: `policy-store=<file>` with `policy-spec=<id>` (`sigPSt`), and `etsiu` to write every component in clear instead of base64url.

`dss-*.jws` and `dss-*.json` are JWS DSS made, for rades to co-sign, countersign or read: `compact-rsa`, `flattened-uri-hash`, `general-rsa-countersign` (a compact `cSig`) and `flattened-pss-countersign` (a flattened one) as `CompareJades.java selftest tests/pki oracles/dss/policy.xml <dir>` writes them, with the test keys, and `dss-hello.txt` and `data.bin` the content they sign.

`manifest-validate.tsv` has the reproductions of `Jws::validate`'s findings: `-other-certificate-digest` references another certificate than its `x5c`, `-no-certificate` has a digest and no certificate, `-other-kid` the `kid` of another certificate, `-es256-p384-key` has a key on another curve than its `alg` names, `-es256-ed25519-issued` a certificate an Ed25519 CA issued, which is sound, and the detached ones lack a content. The `#rades-verdict` lines are where rades differs from DSS on purpose.

`manifest-validate-time-stamps.tsv` has those of the findings of `adoTst` and `sigTst`, their tokens those of the test TSA changed and signed again; `-time-stamps-trailing-bytes` has a byte after each, which is no finding.

How the oracle has DSS build the same:

- Time stamps are the tokens of rades' JWS: DSS gets each signature time stamp by its imprint, at the digest algorithm of rades' first, and embeds as content time stamps those of rades' JWS that the JWS it starts from lacks.
- Each field is a protected or unprotected header member, an `etsiU` component decoded with its encoding, the payload as it stands, and the serialization and its members; a `cSig` is listed as a JWS of its own under its component. Member order, whitespace and signature values are not fields. `JadesDifferences.java` lists the accepted differences; any other fails.

Oracle limits, recorded, not worked around in rades:

- **A B-T is compared only through `augment-of`.** DSS writes its own protected header, so its signature value, and so the imprint, differ from rades'. `compare` fails any other by name.
- **DSS writes no unprotected header in a compact JWS**, and does not augment, co-sign into or countersign a compact one: `x5c=unprotected|etsiU`, `policy-store` and `etsiu` are refused there. A compact `cSig` is not countersigned in turn.
- **DSS co-signs only into `general`**, with the `b64` of the signatures already there, and refuses a countersignature in `general`.
- **DSS reads a compact JWS only if its unencoded payload is base64url text**, so the attached `compact-unencoded` case signs `token.txt` instead of `hello.txt`.
- **DSS signs a single attached payload, and one detached without `sigD`.** `HttpHeaders` it signs only with `b64` false; this format has no case for it. It refuses an implicit policy (`sigPId` without `id`), and writes `x5t#S256` whenever the digest is SHA-256.
- **`digest:` in a manifest works only for `object-id-by-uri-hash` with `b64` false**: with `b64` true `hashV` covers the base64url of the content, and without `sigD` DSS needs the content itself.
- **DSS cannot countersign two signatures at once or a countersignature, nor build a tampered copy**: those stay manifest-only, judged by `Dss.java` alone. A countersignature case is `flattened` and `detached`, as rades writes every `cSig`.
- **DSS time-stamps no countersignature**: `augment-of` a countersigned JWS adds a `sigTst` to the signature only.
- **A tampered `sigD` document is a copy in `tampered/`** under the name of the original, which DSS matches by name; a manifest line names it as `tampered/<name>`.
