# Delivering a format level

How a format (CAdES, JAdES, PAdES…) reaches a level (B-B, B-T, B-LT, B-LTA), from "let's do PAdES" to the ⭐ in the README. CAdES B-B and B-T went this way: spec #90, its sub-issues and PR #117 are the worked example.

What counts as done is in [Done means](../roadmap.md#done-means); how each oracle works, in [`oracles/README.md`](../../oracles/README.md).

## 1. Scope: close something bounded

Propose the levels to close and get the maintainer's yes before writing anything.

- Take whole levels, so the result can be declared complete. If an optional part of one level needs what the next level builds, take both: B-B's content time stamp needs B-T's client.
- List what is left out, each item with its reason. From B-LT on, validating the level is never left out: its ⭐ asks for it.

Done when every creation case of the format's ETSI interoperability tests is either in scope or excluded by name. Where ETSI publishes none (JAdES), the list is the standard's own requirements table.

## 2. Trial: measure where we stand

On a branch `poc/<oracle>-<format>-<level>`, pushed and never merged, sign the cases of DSS's own tests for that format with the code rades already has. Read the cases in a DSS checkout, at the version the oracles use, and write ours from what they cover.

Report three numbers: signatures of ours DSS validates, cases where DSS signs the same fields, and DSS's test files rades decodes, with the reason for each failure. Creating and reading fail separately: CAdES created everything right and could not read BER.

For a format with no code yet, the trial is the list of DSS's cases and files.

## 3. Spec

`/to-spec`, read against the current ETSI text, not only the inventory: that is how the implied policy turned out to be forbidden. The spec carries:

- the exclusions of step 1 and the numbers of step 2;
- the trial branch and commit, as **a reference, not a requirement**: each builder decides what to reuse;
- any break of the public API, called out to the maintainer.

## 4. Tickets

`/to-tickets`, with the breakdown approved by the maintainer before publishing. The order that worked:

1. The comparison with DSS, so every later ticket adds its cases to it.
2. Reading foreign files, before anything that modifies an existing signature.
3. Optional attributes, independent of each other.
4. Operations on an existing signature; the first one sets how it is rewritten without altering what was signed.
5. Augmentation.
6. The conformance checker: one `ready-for-human` run for all the levels, blocked by everything above.
7. Declaring it complete, blocked by the run.

Every ticket brings its tests, its golden vectors with their manifest lines, a tampered copy for each new structure, its case in the DSS comparison and its rows of the requirements matrix.

For the checker, ask the tickets for **attached** golden vectors of every kind: its form takes only the signature, so a detached one always fails on `message-digest`.

## 5. Build and review

`/developer <spec>`. Sub-issues merge without review, so the spec PR's review is the only one and looks at what no ticket sees alone:

- **Operations combined**: sequences of them, starting from DER, from BER and from a signature with several signers. Earlier signers keep their bytes.
- **DSS's test files again**: how many decode, and that every file `main` decodes still does. This caught a regression that every ticket had passed.
- **Nothing lost in silence**: whatever rades reads and cannot represent is an error or comes back raw.
- **`just msrv`**, which `just check` does not include.

A review finding can take the ⭐ back; it stands only once the review is CLEAN.

## Limits on DSS's material

DSS is LGPL and its test files may hold real people's certificates. Its code, tests and files stay in the checkout; here come only our own cases, the totals and the reasons. Fixtures that reproduce a failure are made from `tests/pki`.
