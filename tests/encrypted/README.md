# Encrypted PDFs

PDFs that PDFBox 3.0.8 encrypted, and OpenPDF 1.3.43 for `v4-rc4-128-clear-metadata` and `aes-256-openpdf`, committed because neither output is reproducible. Their contents are those of `plain`, and those of `plain-streams` for the ones that end in `-streams`, which have their objects in object streams: an empty signature field, and one whose signature dictionary has texts and a `/Contents` that is no CMS.

The passwords are `user` and `owner`, except where the user password is another:

* `aes-128-empty`, `aes-256-empty`: the empty one.
* `rc4-128-accents`: `año €` in `PDFDocEncoding`.
* `aes-256-accents`: `contraseña única`.
* `aes-256-long`: 126 times `a` and `ñandú`, which is cut in the middle of the `ñ`.
* `aes-256-saslprep`: `1ª`, which PDFBox makes `1a`.

The `unsigned-*` files have the passwords `user` and `owner`, the empty field and neither the signature nor the note, so that a test can certify them.

The `unsigned-open-*` files, one for each cipher, have the empty user password and `owner` as the owner's. The stamps for the human run are made over them (`../pades-copies/open-stamp-*`).

Their ciphers:

* `rc4-40`, `rc4-40-r3`, `rc4-64`, `rc4-128`: `/V` 1 or 2, at revision 2 for `rc4-40` and 3 for the others.
* `v4-*`: RC4 through a crypt filter, at revision 4.
* `aes-128*`: revision 4.
* `aes-256*`: revision 6.
* `-clear-strings` and `-clear-streams` use `Identity` for them, and `-attachments` for both.
* `-clear-metadata`: `/EncryptMetadata false`.

`oracles/pdfbox/Encrypt.java` regenerates them (each run changes every file, so copy only the ones you need): `jbang oracles/pdfbox/Encrypt.java tests/encrypted`.
