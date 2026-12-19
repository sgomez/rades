# PAdES golden vectors of stamps on several pages, and of stamps with everything else

Like those of [`../pades`](../pades/README.md): `tests/integration/pades_stamp_copies.rs` builds, signs and compares them, and `manifest.tsv` has the verdicts of the oracles.

The PDF has four pages of 200 by 300, turned 0, 90, 180 and 270 degrees, and an empty field `Approval` in the second one. Every stamp is a text over a JPEG, and it is on the four pages:

* `new-field`: the signature is in a new field in the first page, and the others have copies.
* `existing-field`: the signature is in `Approval`, and the others have copies.
* `new-field-then-existing-field`: both, the second by an ECDSA signer and with only a text, below the stamps of the first. DSS must not warn of it.
* `certified-<P>`: `new-field` as a certification with that `/P`, and `certified-3-then-copies` an ECDSA signature with copies after it, which that level allows.
* `encrypted-existing-field`: `existing-field` in a PDF of two pages encrypted with AES-256, opened with the password of its user.

`new-field-tampered-copy` has the `/NM` of a stamp copy changed.

`manifest-combined.tsv` has those of `tests/integration/pades_combined.rs`. The encrypted ones are the `../encrypted/unsigned-*` with a second page, turned 90 degrees:

* `encrypted-stamp-<cipher>`: a text over a JPEG in a new field, with a copy in the second page. `-tampered-appearance` has a byte of the encrypted appearance changed.
* `bt-encrypted-stamp-<cipher>`: the same with a signature time stamp.
* `certified-2-then-stamp`: an ECDSA signature with a stamp in `Approval` after `certified-2`, which allows no copies.
* `bt-doc-<earlier>-then-<later>`: a visible signature, a certification or not, another visible signature, with copies if the first one allows them, and a document time stamp. `bt-doc-encrypted-<cipher>-*` do it on an encrypted PDF. DSS must not warn of any of them.
