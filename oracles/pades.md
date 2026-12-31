# PAdES and encrypted PDFs

## Comparison with DSS

In `ComparePades.java`, an existing field is signed by its full name (`existing`). DSS makes the field invisible, with a zero rectangle and an empty appearance, and does the same to its widget; rades signs the field of the form's author as it was. Both are in `EXPECTED` (`field /Rect`, `field /Kids`).

The `bb-stamp-<rotate>` cases give DSS the same text and box, measured from the upper left corner of the page once turned. Only the appearance may differ (`field /AP`): DSS embeds a font and draws its own way. DSS puts a stamp on one page only, so for `tests/pades-copies` it signs without the stamp copies, and the signature and its field are what is compared.

A case named `bt-*` is signed by DSS at B-T, with the token of `tests/tsa/bt-pades-*.tsr` that rades added, so the `signature-time-stamp` has to be the same. DSS only adds one, and only while signing: the second token of `bt-*-twice` and the tokens on finished signatures of other programs (`bt-autofirma`, `bt-adbe`) have nothing to compare with, and `Dss.java` validates them.

## Encrypted PDFs

`pdfbox/Encrypt.java` judges nothing: it makes the inputs of `tests/encrypted` with PDFBox and OpenPDF, so that rades does not judge its own encryption.

`ComparePades.java` signs with DSS every encrypted PDF of the manifest of `tests/pades`, but the tampered ones and those that leave strings in clear (`-clear-strings`, `-attachments`): PDFBox, under DSS, encrypts strings there although `/StrF` is `Identity`. PDFBox also reads RC4 of revision 4 with keys of 128 bits only, so `v4-rc4-64` has no golden vector. `/Extensions` differs because the header of these files says 1.4 and their catalog 1.7.

AutoFirma's validator takes no password, so `AutoFirma.java` checks an encrypted PDF with AutoFirma's own PDF reader and signature classes, as the validator does: of a document time stamp, only the validity dates of the certificate. The manifest names the encryptions that this reader cannot open.
