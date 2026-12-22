# PDF revisions are judged by their changes, against a closed list

`validate` has to say whether what was added to a PDF after a signature was allowed. rades compares the objects of each revision with those of the one before, names each change (a field filled in, an annotation added, a page added) and holds it against a closed list of what the certification and field locks allow; a change it does not recognize is not allowed. Without a certification the list is that of `/P 3`. Every change is reported as a fact, and one that is not allowed is also a finding on each signature whose limits it breaks. Nothing is rendered: that would need a graphics engine of our own (ADR-0001).

## Consequences

- rades differs from DSS on purpose. DSS compares the signed revision with the last one only, takes a new `/Annots` array and any change under `/Names` for form filling, and only warns of most breaches. The oracle compares the kinds of change of each case, and each difference is recorded with its reason.
- An annotation over signed content is a change but no finding without a certification: the consumer sees it in the list of changes.
- An appearance that changes while its value does not is treated as an annotation change, so a program that redraws fields on saving can break a `/P 2`. In a signed field it is always a finding.
- A page added from a template is a finding, though ISO 32000-1 allows it from `/P 2` on.
- A revision that cannot be analysed is a finding on the earlier signatures, never an `Error`.
- Changes never stop a co-signature; only the certification and the field locks do, as before. The consumer asks for the changes first (O-24).

## Considered Options

- **Rendering and comparing pages**, as DSS and AutoFirma do. Rejected: it needs a renderer, and in DSS's own files it mostly reports filled forms and signatures.
- **Comparing the signed revision with the last one.** Rejected: it does not say which revision made a change, and misses one that was undone.
- **Reporting findings only.** Rejected: a form filled in after signing would go unmentioned.
