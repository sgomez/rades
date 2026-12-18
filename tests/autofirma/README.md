# AutoFirma fixtures

CAdES signatures made by AutoFirma 1.8.2 with the test PKI (`../pki`) over `../pki/content.txt`, committed because AutoFirma's output is not reproducible: attached and detached content, RSA and ECDSA, a co-signature and a countersignature. `attached-*-age.p7s` are made with `expPolicy=FirmaAGE`, expanded through AutoFirma's `ExtraParamsProcessor` as the application does.

`cosign-ecdsa-rsa.p7s` is the ECDSA signature co-signed by the RSA signer; `countersign-ecdsa-by-rsa.p7s` is the ECDSA signature countersigned by the RSA signer. AutoFirma's own `verify` rejects the same pair the other way round (RSA first, ECDSA second: its RSA verifier is applied to the ECDSA key), so that order is not here.

`oracles/autofirma/Generate.java` regenerates them (each run changes every file; commit only the ones that need it): `jbang oracles/autofirma/Generate.java tests/pki tests/autofirma`. It fails if AutoFirma does not verify its own output.

`manifest.tsv` lists the attached and co-signed signatures. The oracles judge the detached and countersigned ones through the co-signatures and countersignatures rades adds to them (`../cades`).

`pdf-rsa.pdf` and `pdf-rsa-ecdsa.pdf` are PDF signatures made by AutoFirma with its default options, over the first revision of `../pades/bb-rsa-sha256.pdf`: one by the RSA signer, and the same signed again by the ECDSA signer. rades signs after them in `../pades/autofirma-*-then-rades.pdf`. `oracles/autofirma/GeneratePdf.java` regenerates them: `jbang oracles/autofirma/GeneratePdf.java tests/pki tests/autofirma tests/pades/bb-rsa-sha256.pdf`.

`xades-*.xml` are XAdES signatures made by AutoFirma 1.8.2 with the RSA signer of the test PKI, with v1 properties under XAdES 1.3.2 as AutoFirma writes them: enveloping `../pki/content.txt`, enveloped in a small XML (with SHA-512, and under `expPolicy=FirmaAGE`), AutoFirma's internally detached `XAdES Detached`, its `XAdES Externally Detached` over `content.txt` (which AutoFirma cannot verify, since it does not resolve the content; DSS passes it with the content), and the enveloping one countersigned. AutoFirma does not verify its own ECDSA XAdES, so there is none. rades reads them in `../xades_read.rs` and co-signs the enveloped, enveloping and externally detached ones in `../xades/autofirma-*-cosign.xml`, which DSS validates and AutoFirma verifies, but for the detached one; they have no manifest line of their own. `oracles/autofirma/GenerateXades.java` regenerates them: `jbang oracles/autofirma/GenerateXades.java tests/pki tests/autofirma`.
