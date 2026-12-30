# rades

AdES signatures built from the ETSI standards, with the signing key held by the caller.

## Signing

**Data to sign**:
The bytes a signature value covers (EN 319 102-1's DTBS), together with the signature algorithm that will cover them.
_Avoid_: pre, presignature, hash to sign

**Pending signature**:
A signature between its two phases: its data to sign is out, its signature values are not yet in.
_Avoid_: session, triphase

**Signature value**:
What the caller's key produces over the data to sign.
_Avoid_: PKCS#1, pk1

**Augmentation**:
Raising a finished signature to a higher level (B-T, B-LT, B-LTA) by adding material to it, never by re-signing.
_Avoid_: upgrade, extension, postsign

**Co-signature**:
A second, independent signature over the same content, parallel to the existing ones.
_Avoid_: multi-signature

**Countersignature**:
A signature over an existing signature value, not over the content.
_Avoid_: counter-sign

**Signer tree**:
The signers of a signature, each with the countersignatures over its signature value, which may have their own.
_Avoid_: signature hierarchy

**Defect**:
A fault of a read signature that its format's standard forbids but that does not stop it being read; such a signature cannot be co-signed, countersigned or augmented.
_Avoid_: fault, error, invalid

## Time stamps

**Content time stamp**:
A time stamp over the content, made before signing and covered by the signature.

**Signature time stamp**:
A time stamp over a signature value, kept inside that signature.

**Document time stamp**:
A time stamp over a whole PDF, in a revision of its own.
_Avoid_: archive time stamp

## PDF

**Revision**:
The PDF as it stood after one save: each signature or document time stamp appends one and leaves the earlier bytes as they were.
_Avoid_: version

**Change**:
What a revision did to the PDF since the revision before it, such as filling in a field or adding a page; a fact, whether allowed or not.
_Avoid_: modification, difference

**Signature field**:
The form field of a PDF that holds one signature or document time stamp, or waits empty for it.
_Avoid_: signature box

**Reserved space**:
The gap a revision leaves for its signature or token. It is fixed before signing and cannot grow.
_Avoid_: placeholder, padding

**Certification**:
The first signature of a PDF when it also states which later changes are allowed.
_Avoid_: author signature, DocMDP signature

**Field lock**:
The form fields that may not change once a given signature field is signed.

**Visible signature**:
A signature that shows a stamp on one or more pages. It is still one signature, however many pages show it.

**Stamp**:
What a visible signature draws inside a box on a page: the final text, over the rubric if there is one.
_Avoid_: seal, layer 2

**Stamp copy**:
A stamp on any page but that of the signature field. It belongs to no signature field.
_Avoid_: replicated widget

**Rubric**:
The picture of a handwritten signature, drawn behind the text of a stamp.
_Avoid_: logo, signature image

## ASiC

**Container**:
The ZIP file that holds the data objects and the signature files that cover them.
_Avoid_: package, zip, envelope

**Data object**:
A file inside a container that a signature or a time stamp covers.
_Avoid_: document, payload

**Signature file**:
A file under `META-INF/` that holds one CAdES or XAdES signature, with all its signers, or one time stamp.
_Avoid_: signature (alone)

**Deviation**:
Something in how a container is built that its standard does not allow but that does not stop it being read, such as a compressed `mimetype`. It belongs to the container and reaches no verdict; a defect belongs to a signature.
_Avoid_: defect, finding, warning

## Validation

**Finding**:
A fact that validation reports about one signature, countersignature or time stamp, judged at a stated time; the verdict is derived from it.
_Avoid_: result, indication, error, warning

**Verdict**:
What validation concludes of one signature, countersignature or time stamp from its findings: EN 319 102-1's indication, with a sub-indication unless it is `TOTAL-PASSED`. Documents and containers have none.
_Avoid_: result, status, valid

**Weak algorithm**:
A hash, signature algorithm or key size that TS 119 312's main tables no longer hold reliable at the time judged, whether broken or only past its end date, or that is past an earlier end date set by the caller.
_Avoid_: broken algorithm, deprecated algorithm, legacy algorithm

**Trust anchor**:
A certificate the caller trusts without further proof, where a certificate chain ends; it need not be a root.
_Avoid_: root, trusted certificate

**Validation material**:
The certificates, CRLs and OCSP responses that validation builds and checks a chain with; never the trust anchors.
_Avoid_: validation data, evidence

**Validation constraint**:
A condition that validation holds a signature to, such as how old revocation data may be; the default ones are strict, and only the caller relaxes them.
_Avoid_: policy, rule, option

**Waived finding**:
A finding that would have kept a verdict from `TOTAL-PASSED` but does not, because the caller relaxed the constraint behind it. It is still reported.
_Avoid_: ignored, suppressed, warning

**Validation report**:
What validation returns for a signature: its signer tree, each node with what was read of it, its findings and its verdict.
_Avoid_: result, verdict

**Coverage**:
What of a document or container the references of one signature reach, and so what that signature protects; a fact, whether or not it is all of it.
_Avoid_: scope

**Proof of existence**:
Evidence that something, such as a signature, already existed at a given time: a time stamp that passed validation, or the caller's word.
_Avoid_: POE, timestamp proof

**Best-signature-time**:
The earliest time at which a signature is proven to have existed; the current time if nothing proves an earlier one.
_Avoid_: signing time, signature date

**Claimed signing time**:
The time at which the signer says they signed; a claim, not a proof.
_Avoid_: signing date
