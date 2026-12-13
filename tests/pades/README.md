# PAdES golden vectors

PDFs the integration tests build and sign with rades from fixed inputs and compare byte for byte; `RADES_BLESS=1 cargo test` rewrites them. `manifest.tsv` lists the verdict each one expects from the oracles (`oracles/README.md`).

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

`field-after-lock` has a signature made by hand, with a certification and a lock that forbid any change, and a field added after it: DSS warns of it. Its CMS is that of CAdES, so DSS calls it `PAdES-BES`.

Each `-tampered-*` copy has one byte changed in what the name says: the page that was signed, or the signature dictionary, the field, the `/Extensions`, the trailer or the cross-reference stream (`section`) of the new revision.

`bb-options-*` set the texts of the signature dictionary (`texts`, with `-utf16` for text outside `PDFDocEncoding`) or one attribute of the CMS (`roles`, `commitment`, `policy`); `all` combines them without a reason, which cannot go with a policy or a commitment type.

`bb-existing-field-*` sign a field that the PDF already has, by its full name: `simple` is a widget that is the field, `nested` sits under a parent (`Form.Sign`) and `widget` has a widget that is an object of its own. `-tampered-field` has one byte changed in the field of the new revision and `-tampered-form` the `/SigFlags`.
