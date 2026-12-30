# Validation material comes from the caller, and rades says what is missing

A chain and its revocation status need certificates, CRLs and OCSP responses that a signature may not carry. rades never fetches them, as it never calls a TSA (ADR-0002). The caller gives trust anchors and validation material, and the report lists what is missing with the URLs its certificates name; the caller fetches it, adds it and validates again. The validation constraints are a few typed settings, strict by default.

## Consequences

- Anchors and material are separate inputs: a certificate from the signature or from a URL can complete a chain but is never trusted.
- An anchor is trusted without further proof: neither its issuer nor its revocation is checked. A signing certificate that is itself an anchor needs no chain.
- The report asks only for what could change a verdict, and for revocation data only once a chain reaches an anchor, so an untrusted chain causes no request for it.
- rades keeps no state between rounds and cannot know that a URL failed, so the caller also stops when a round adds nothing new.
- Material about the chain that cannot be accepted counts as missing and is a finding, so the caller knows why it is asked again.
- Validation is reproducible: the same input, material and time give the same report.

## Considered Options

- **A network client, or a trait the caller implements to fetch.** Rejected: the first picks an HTTP stack and an async runtime for every user; the second makes `validate` block on I/O, or be async, and its result depend on the network.
- **One pool for anchors and material.** Rejected: a downloaded certificate could become trusted by mistake.
- **A policy file, as DSS has.** Rejected: a format to define and keep, mostly for settings that nobody has asked for.
