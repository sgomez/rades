# XAdES golden vectors

XAdES B-B signatures made by `tests/dss_xades_bb.rs` with the test PKI over `hello.txt` or every byte value; the `-policy-` ones sign under the AGE 1.9 policy and under a policy by URI with a SHA-1 hash. `manifest.tsv` is what DSS says of each one; `oracles/dss/CompareXades.java` signs the same cases with DSS and compares the fields (`oracles/README.md`). The `-tampered-` copies have one byte changed in the content or in a signed property.
