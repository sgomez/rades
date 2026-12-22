# CAdES golden vectors

Signatures the integration tests produce with rades from fixed inputs and compare byte for byte; `just bless` rewrites them. Each `-tampered` copy has one signed-attribute byte changed.

`manifest.tsv` lists the verdict each signature expects from the oracles (`oracles/README.md`).

`-nocert` embeds no certificate: DSS finds no signing certificate in the test PKI's trusted source and reports `INDETERMINATE` `CAdES-BES`.

`cms-*` is AutoFirma's bare CMS (no ETSI attributes): DSS reports `CMS-NOT-ETSI`.

`-commitment` carries a `commitment-type-indication`; `-qualified` adds two qualifiers, one with a value. `-commitments` has two values in the attribute, which rades reads and does not make.
`*-policy-store` and `*-policy-uri-store` carry a `signature-policy-store`, added to a finished signature; `policy.txt` is its policy document, and the `autofirma-*` ones start from `../autofirma`. The `-altered` copy has a byte of the stored document changed: the attribute is unsigned, so the oracles still pass it.

`*-cosign*` are co-signatures: `bb-*` over another golden vector, `autofirma-*` over `../autofirma` and `openssl-ber-cosign` over `../pki/cades-bb-ber.p7m`. A `-tampered` copy changes one signer only.

`*-content-time-stamp*` carry a `content-time-stamp` with the token of `../tsa/content.tsr`. The `-other` one carries the token of `../tsa/other.tsr`, a time stamp of other content, which rades refuses to make: the tests swap it in before signing. DSS finds its imprint broken.

`*-countersign*` are countersignatures: of one signer, of a countersignature (`-nested`) and of several signers at once; the `autofirma-*` and `openssl-ber-*` ones countersign every signer of the file. A `-tampered` copy changes one countersignature; `-other-value` carries one made over another signature value.

`bt-*` are finished signatures with a `signature-time-stamp` of `../tsa`: `bt-cosign-of-*` stamp the co-signer of a B-T and of a B-B, `bt-countersign` a countersigner, `bt-autofirma-*` start from `../autofirma` and `bt-openssl-ber` from `../pki/cades-bb-ber.p7m`. `-twice` has two time stamps of the same signer; `-foreign` has that of another signature, so DSS does not give it B-T.

`-token-tampered`, `-tsa-*`, `-imprint-sha1` and `-not-token` are B-B with a token `../common/token.rs` changes and signs, to reproduce one finding on the time stamp each. `#rades-time-stamp` lines are where rades differs from DSS on purpose.

`-no-signing-time` has the attribute taken out and is signed again, and `-claimed-before-certificate` claims a time before its certificate's validity. `-expired` and `-not-yet-valid` are of signers outside their validity.

`*-sha1`, `*-sha224` and `*-md5` use hash functions rades reads and does not sign with, and `rsa-512`, `rsa-1024` and `rsa-2048` weak or legacy keys. `-issued-sha1` has a certificate signed with SHA-1, and `-reference-sha1` a `signing-certificate` (v1). The two `#rades-verdict` lines are where rades differs from DSS on purpose.

`-no-null` leaves out the NULL parameters of the PKCS#1 v1.5 `DigestInfo`, which rades verifies and does not make.

`-other-certificate-digest`, `-issuer-serial`, `-no-signing-certificate`, `-two-signing-certificates`, `-no-message-digest` and `-no-content-type` are signed again with their signed attributes edited, to reproduce one finding of `validate` each.

`-policy-hash`, `-policy-qualifier`, `-location-type` and `-trailing-bytes` each have one oddity that `decode` tolerates and reports as a `Defect`. So do two of a `signature-time-stamp`: `-two-values` has two tokens in one attribute, and `-token-trailing-bytes` a byte after the token, inside an `OCTET STRING`.

`decode/` holds signatures rades can read and no longer creates, outside the manifest so the oracles skip them: `bb-detached-rsa-sha256-implied.p7m` carries an implied signature policy.
