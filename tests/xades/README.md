# XAdES golden vectors

XAdES B-B signatures made by `tests/dss_xades_bb.rs` with the test PKI over `hello.txt` or every byte value, and enveloped in `document*.xml`, `empty-root.xml` and `xml-lang.xml`. `manifest.tsv` is what DSS says of each one; `oracles/dss/CompareXades.java` signs the same cases with DSS and compares the fields (`oracles/README.md`). The `-tampered` copies have the content or a signed property changed. DSS does not sign UTF-16, so the comparison gives it `document-utf16.xml` in UTF-8, which has the same canonical form.
