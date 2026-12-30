# Validation reports findings and derives a verdict from them

`validate` returns a validation report that mirrors the signer tree: each signature, countersignature and time stamp carries what was read of it and its own findings, each judged at a stated time. Until chains could be built, rades stopped there. From M16a on, each node also has one verdict, EN 319 102-1's indication and sub-indication, derived from its findings by the process of §5.5. The findings stay as facts and are all reported, because the indication hides those that did not decide it.

## Consequences

- Reading is apart from validating: `Error` only means the input cannot be read. Anything that cannot be verified, an unsupported algorithm or missing detached content included, is a finding.
- There is always a verdict. With no trust anchor an intact signature is `INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND`, and an altered one is still `TOTAL-FAILED`.
- A verdict names the findings that caused it. `TOTAL-PASSED` can come with findings, such as a certificate revoked after a validated signature time stamp.
- Relaxing a constraint removes no finding: the verdict lists it as waived, so a relaxed `TOTAL-PASSED` never looks like a clean one.
- A finding has no sub-indication of its own: the same fact gives different ones depending on revocation data and time stamps.
- Each fact is one finding, judged at the current time whenever it can be, even if the best-signature-time makes up for it: the verdict decides whether it counts, and says who proved that time, a time stamp or the caller.
- What rades could not check is never `TOTAL-PASSED`, but `INDETERMINATE`.
- A PDF change that is not allowed (ADR-0009) is `INDETERMINATE/SIG_CONSTRAINTS_FAILURE`, not `TOTAL-FAILED`: the signature still holds over its own revision, and anyone can append another.
- Nodes are judged apart: a broken countersignature adds nothing to its parent, and a signature time stamp that does not pass is dropped, with its own verdict.
- Documents and containers have no verdict: only the consumer knows which signatures it expects.
- Defects and ASiC deviations stay on the read object; they are not findings and do not reach the verdict.
- What an XML signature covers and leaves uncovered is a fact of its report, not a finding: signing only a part is legitimate, and only the consumer knows which part it shows.

## Considered Options

- **Indications without findings**, as DSS's simple report. Rejected: a signature can be weak, expired and revoked at once, and §5.6 needs all three facts.
- **No verdict when no anchor is given.** Rejected: it would hide that an altered signature is `TOTAL-FAILED`, which needs no anchor.
- **A flat list of findings with a path into the signer tree.** Rejected: every consumer would rebuild the tree.
