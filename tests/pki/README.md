# Test PKI

Fictitious PKI every rades test and oracle signs with: root CA, intermediate CA, and signers RSA 3072 and ECDSA P-256, P-384 and P-521, brainpoolP256r1 and brainpoolP384r1 signers, a brainpoolP512r1 one for the unsupported-curve tests, without PKCS#12 for the last two, and an Ed25519 signer, which only JAdES signs with (certificates, keys and PKCS#12 with password `rades`), signers with a weak or legacy key (RSA 512, 1024 and 2048) or a certificate signed with SHA-1 (`signer-sha1-issued`), without PKCS#12, for the validation findings, a TSA (certificate and key), an expired one and one without the `timeStamping` purpose, an expired and a not-yet-valid RSA 3072 signer (certificates and keys), and `dn.crt`, a self-signed certificate over the ECDSA key whose DN needs escaping, valid until 2126. No OCSP or CRL.

`cades-bb.p7m` is a CAdES B-B made with `openssl cms` (attached content in `content.txt`); `cades-bb-tampered.p7m` has one content byte changed. `cades-bb-ber.p7m` is another, streamed: BER with indefinite lengths and the content, `content.txt` 500 times, in chunks.

`./generate.sh` creates only what is missing and keeps every existing key and certificate, so a new signer lands under the committed root and intermediate; it fails if a chain, the fixture or a time stamp does not verify. It also answers the requests of `../tsa` that have no response yet. `./generate.sh --fresh` regenerates everything from scratch, which invalidates the times and serial numbers in `../integration/time_stamp_response.rs`, and `../autofirma`: regenerate that with `oracles/autofirma/Generate.java` (`../autofirma/README.md`).

`manifest.tsv` lists the verdict each signature here expects from the oracles (`oracles/README.md`).
