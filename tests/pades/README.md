# PAdES golden vectors

PDFs the integration tests build and sign with rades from fixed inputs and compare byte for byte; `just bless` rewrites them. `manifest.tsv` lists the verdict each one expects from the oracles (`oracles/README.md`).

The PDFs have a blank page. Where the name says nothing else, they start with no form, no fields and no annotations:

* `bb-form-no-fields`: the form is there, without `/Fields`.
* `bb-form-direct`: the form, `/Fields` and `/Annots` are direct.
* `bb-form-referenced`: the three are references.

`-extensions-other`, `-extensions-esic` and `-extensions-referenced` are PDF 1.7 files that already have an `/Extensions` of another developer, an `/ESIC` and an `/Extensions` that is an object of its own. `-version-1-4` and `-version-2-0` are signed with no extension added.

The next ones start with other structures than a cross-reference table:

* `bb-xref-stream`: a cross-reference stream, and no object in an object stream.
* `bb-object-stream`: the same, with the catalog, the form and the page in an object stream.
* `bb-hybrid`: a table with an `/XRefStm`, and the form and the page in an object stream.
* `bb-linearized`, `bb-linearized-xref-stream`: the newest section is at the front, a table or a stream.

`-predictor` encodes their streams with the PNG predictors.

`-chain` embeds the chain, and `-field-name` gives the new field a name of its own.

`field-after-lock` has a signature made by hand, with a certification and a lock that forbid any change, and a field added after it: DSS warns of it. Its CMS is that of CAdES, so DSS calls it `PAdES-BES`. rades finds the added field against both, where DSS only warns.

Each `-tampered-*` copy has one byte changed in what the name says: the page that was signed, or the signature dictionary, the field, the `/Extensions`, the trailer or the cross-reference stream (`section`) of the new revision.

`bb-options-*` set the texts of the signature dictionary (`texts`, with `-utf16` for text outside `PDFDocEncoding`) or one attribute of the CMS (`roles`, `commitment`, `policy`); `all` combines them without a reason, which cannot go with a policy or a commitment type.

`multi-two` and `multi-three` are signed in turn by an ECDSA and an RSA signer, each in a revision of its own. `multi-three-tampered-content` changes the page that every signature covers; `-tampered-second-field` the name of the second field, which the second and the third cover and the first does not.

`foreign-*` have a field `Foreign`, laid out by hand, with a signature that rades did not make, and a rades signature after it: `adbe-pkcs7-detached` and `adbe-pkcs7-sha1` (its CMS is a CAdES one, so DSS fails it), `unknown` (a `/SubFilter` rades does not read) and `undecodable` (bytes that are no CMS). They are tampered in the page.

`autofirma-*-then-rades` are the PDFs of `../autofirma` with a rades signature after AutoFirma's. AutoFirma verifies them in `just oracles`, which skips the files its PDF verifier cannot judge, each with its reason in the manifest.

`autofirma-rsa-then-rades-tampered-content` changes the page that rades' revision rewrites, so only its signature fails.

`bb-existing-field-*` sign a field that the PDF already has, by its full name: `simple` is a widget that is the field, `nested` sits under a parent (`Form.Sign`) and `widget` has a widget that is an object of its own. `-tampered-field` has one byte changed in the field of the new revision and `-tampered-form` the `/SigFlags`.

`certified-<P>` certify a PDF that has an empty field `Approval`, with that `/P`. `-then-new-field` and `-then-existing-field` add an ECDSA signature in a new field or in `Approval`; DSS must not warn of them. `-tampered-level` has the `/P` of the `DocMDP` changed and `-tampered-perms` the key in the `/Perms` of the catalog.

`lock-<action>` sign the field `Approval`, whose `/Lock` has that `/Action`, in a PDF that also has an empty field `Review` and a text field `Notes`; `lock-certified` also certifies the PDF. `-then-existing-field` and `-then-new-field` add an ECDSA signature in `Review` or in a new field, which the lock leaves free; DSS must not warn of them. `-tampered-reference` has a name changed in the `FieldMDP` of the signature and `-tampered-lock` in the `/Lock` of the field.

`bt-*` have a signature time stamp of the test TSA (`../tsa/bt-pades-*`) in the space the signature reserved, and the same revisions as before it:

* `bt-rsa` and `bt-ecdsa`, with `-twice` for a second token on the same signature.
* `bt-roles` and `bt-policy`: with a claimed role, and with a policy and a commitment type.
* `bt-certified`: the signature certifies the PDF against any change.
* `bt-multi`: two signatures, the last one time-stamped.
* `bt-autofirma` and `bt-adbe`: signatures rades did not make, of AutoFirma and laid out by hand (`adbe.pkcs7.detached`).

`bt-doc-*` have a document time stamp of the test TSA (`../tsa/bt-doc-*`) in a revision of its own, after the signature:

* `bt-doc-rsa` and `bt-doc-xref-stream`: over a cross-reference table and a cross-reference stream.
* `bt-doc-certified`: the signature certifies the PDF against any change.
* `bt-doc-locked-all`, `-include`, `-exclude` and `-first-name`: the signature locks all fields, the text field `Notes`, all but `Signature500`, or `Signature1`, which the time stamp then does not take as its name.
* `bt-doc-between`: another signature follows the time stamp.
* `bt-doc-both`: the signature also has a signature time stamp.

DSS warns of any new field after a lock of `All`, or an `Exclude` that does not name it, a document time stamp included, its own ones too. rades cannot avoid it, so the manifest expects the warning of `bt-doc-locked-all`; the verdict stays `TOTAL_PASSED`. `bt-doc-rsa-tampered-content` changes the page. rades has no finding: the field of a document time stamp breaks no lock.

`not-allowed-locked-*` are `lock-all`, `lock-include` and `lock-certified` with a value given to the locked field `Notes`, and `lock-all` with a signature in the locked field `Review`. DSS neither fails nor warns of them.

`bt-rsa-tampered-content` changes the page. `bt-rsa-tampered-token` changes the signature value of the TSA, so the signature still passes but at B-B.

`bb-content`, `bb-content-sha512` carry a `content-time-stamp` over the bytes of the `/ByteRange`, in SHA-256 and in SHA-512 (another digest than the signature's); `bt-content` and `bt-content-all` (roles, policy and commitment type) add a signature time stamp. `bb-content-tampered-content` changes the page and `-tampered-token` the token's signature value.

`bb-stamp-*` have a visible signature with a text, in two pages of 200 by 300:

* `bb-stamp-0`, `-90`, `-180` and `-270`: on the second page, which turns by that `/Rotate`, inherited from the tree. The text reads upright, and has accents, `€` and typographic quotes.
* `bb-stamp-word`: a size under 12 points keeps its only word whole.
* `bb-stamp-cut` and `bb-stamp-fixed`: a small box cuts the text, at 5 points and at a fixed size.

`bb-stamp-tampered-appearance` has a letter of the text changed.

`bb-rubric-*` have a visible signature with a JPEG, in the same pages as `bb-stamp-*`, with the pictures of `../jpeg` (generated gradients, gray and three-component):

* `bb-rubric-0`, `-90`, `-180` and `-270`: the rubric alone, on the second page, as large as the box allows and upright.
* `bb-rubric-text-0`, `-90`, `-180` and `-270`: the same with a text in front of the rubric.
* `bb-rubric-progressive`: a progressive JPEG, in the first page.

`bb-rubric-tampered-image` has the width of the image changed.

`bb-stamp-field-*` have a text in a field that the PDF already had, in a page of 200 by 200: `-0`, `-90`, `-180` and `-270` turn the page, and `-kid` has the widget in an object of its own. `bb-stamp-field-tampered-appearance` has a letter of the text changed.

`bb-encrypted-*` and `certified-encrypted-*` sign the PDFs `../encrypted/unsigned-*`, opened with the password of their owner, which the manifest gives to the oracles. Each name ends in that of the input:

* `bb-encrypted-*`: the four texts of the signature, in a new field. `-streams` starts with object streams.
* `certified-encrypted-*`: a certification with `/P` 2 in the field `Approval`, and `-then-new-field` an ECDSA signature after it.

`-tampered-reason` has the first byte of the encrypted `/Reason` changed, or that of its IV, which changes the same character.

`bt-encrypted-<cipher>` and `bt-doc-encrypted-<cipher>` reach B-T on the encrypted PDFs of `../encrypted`, signed by the owner, with a signature time stamp in the reserved space or a document time stamp in a revision of its own. Their lines, like those of every encrypted PDF, are in `manifest-encrypted.tsv`, which the oracles read next to `manifest.tsv`.

`changes-*` have a revision after rades' signature like those other programs append: an empty signature field, alone or with a structure tree and form resources, validation data added, replaced or removed, what a save updates, and a text field filled in, redrawn with the same value or added. Their lines are in `manifest-changes.tsv`.

`not-allowed-*` have a change that `pades::Document::validate` finds not allowed; their lines are in `manifest-not-allowed.tsv`:

* `certified-1-signature` and `-existing-field`: a signature laid out by hand, since rades refuses it, after a certification with `/P` 1.
* `certified-1-empty-field-tagged`: an empty signature field, with a structure tree and form resources, after the same.
* `certified-<P>-unrecognized`: an entry of the catalog that rades does not know, after each certification.
* `certified-<P>-field-filled`, `-field-redrawn` and `-field-added`: the text field of `changes-field-*`, where the certification forbids it.
* `certified-2-xfa`: other XFA data.
* `certified-<P>-script`, `-open-action`, `-attachment`, `-optional-content` and `-output-intent`: that added to the catalog, where the certification forbids it.
* `certified-3-action`: an annotation, which is allowed, with an `/AA`, which is not.
* `between-signatures`: the same entry between two signatures, of which only the first is affected.
* `then-time-stamped` and `then-augmented`: the same entry, with a document time stamp over it, or a co-signature with a signature time stamp.
* `certified-<P>-page-added`, `-removed` and `-altered`: another page between the two signed ones, the second one gone or with other content, after each certification. Their lines are in `manifest-pages.tsv`.
* `certified-2-annotation-<what>`: an annotation added after an approval signature that follows the certification, or one of the PDF hidden with its `/F` or removed after the certification.
* `certified-<P>-reason`: another `/Reason` in the certification itself, for each level.
* `certification-altered` and `-removed`: a `/P` raised from 1 to 3 in the signature, and a `/Perms` gone.
* `stamp-replaced`: another appearance in the field of an approval signature.
* `field-altered`: another name for the reader (`/TU`) in the field of the first of two signatures, and a third one after it.
* `signature-removed`: the first of two signatures gone from the form and the page.
* `time-stamp-altered`: the same `/TU` in the field of a document time stamp.

`not-analysed-*` have a revision after rades' signature that cannot be analysed; their lines are in `manifest-not-analysed.tsv`:

* `middle` and `two`: one or two revisions with a page cut short, and another that restores it and adds an entry to the catalog that rades does not know.
* `end`: only the page cut short.
* `trailing-bytes`: an object after the last revision and a `startxref` to the section of that one, so they form none.

`validate-*` are laid out by hand with a fault that `pades::Document::validate` finds, or an oddity it reads through, one signature or document time stamp (`validate-stamp*`) each; their lines are in `manifest-validation.tsv`:

* `byte-range-*`: a `/ByteRange` that is malformed or covers more or less than all but the `/Contents`.
* `dictionary-not-covered`: a later revision replaces the signature dictionary by a copy with another `/M`.
* `two-signers`: a CMS with two `SignerInfo`.
* `no-claimed-time`: neither `signing-time` nor `/M`.
* `adbe-pkcs7-sha1`: sound but for the SHA-1 that its `/SubFilter` asks for.
* `unknown-sub-filter`: sound, under a `/SubFilter` rades does not know.
* `trailing-bytes`: sound, with a byte that is no padding after its CMS.
* `time-stamp-two-values`: sound, with two tokens in one `signature-time-stamp`.
* `stamp`: a sound document time stamp in a PDF without signatures; `stamp-byte-range` leaves a byte out, `stamp-trailing-bytes` has a byte that is no padding after its token and `stamp-not-token` has a CMS that is no token.
