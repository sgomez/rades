# Basic validation reports findings, never an indication

Without trust anchors, EN 319 102-1's basic validation cannot get past INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND, so an indication from rades would say nothing a caller can act on. Instead `validate` returns a validation report that mirrors the signer tree: each signature, countersignature and time stamp carries what was read of it and its own findings, each judged at a stated time (the injected current time, the claimed signing time or a `genTime`), with the EN 319 102-1 sub-indication where one exists. rades never aggregates: a broken countersignature adds nothing to its parent, and ranking findings is the consumer's.

## Consequences

- Reading is apart from validating: `Error` only means the input cannot be read. Anything that cannot be verified, an unsupported algorithm or missing detached content included, is a finding.
- Defects and ASiC deviations stay on the read object; they are not findings.
- What an XML signature covers and leaves uncovered is a fact of its report, not a finding: signing only a part is legitimate, and only the consumer knows which part it shows.
- When M16 brings chains and trusted lists, indications can be derived on top of the findings without changing them.

## Considered Options

- **Emitting DSS's indications** (TOTAL-PASSED, INDETERMINATE, TOTAL-FAILED). Rejected: without anchors every signature would be INDETERMINATE, and the useful facts would hide behind it.
- **A flat list of findings with a path into the signer tree.** Rejected: every consumer would rebuild the tree.
