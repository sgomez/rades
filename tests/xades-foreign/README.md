# XAdES signatures made by DSS

XAdES B-B signatures made by DSS 6.5.1 with the test PKI, for `../integration/xades_read.rs` to read: an enveloped ECDSA signature with a policy by URI, commitment types, a production place, claimed roles and a signed assertion; an enveloping RSA signature under the AGE 1.9 policy identifier with a SHA-1 hash; and that one countersigned by the ECDSA signer. DSS's identifiers are random, so `oracles/dss/GenerateXades.java` changes every file it regenerates: `jbang oracles/dss/GenerateXades.java tests/pki tests/xades-foreign`.
