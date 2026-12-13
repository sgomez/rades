# Encrypted PDFs

PDFs that PDFBox 3.0.8 encrypted, and OpenPDF 1.3.43 for `v4-rc4-128-clear-metadata`, committed because neither output is reproducible. Their contents are those of `plain`, and those of `plain-streams` for the ones that end in `-streams`, which have their objects in object streams: an empty signature field, and one whose signature dictionary has texts and a `/Contents` that is no CMS.

The passwords are `user` and `owner`, except in `aes-128-empty`, with an empty user password, and `rc4-128-accents`, with `año €` in `PDFDocEncoding`.

* `rc4-40`, `rc4-40-r3`, `rc4-64`, `rc4-128`: `/V` 1 or 2, at revision 2 for `rc4-40` and 3 for the others.
* `v4-*`: RC4 through a crypt filter, at revision 4.
* `aes-128*`: revision 4. `-clear-strings` and `-clear-streams` use `Identity` for them, and `-attachments` for both.
* `-clear-metadata`: `/EncryptMetadata false`.

`oracles/pdfbox/Encrypt.java` regenerates them (each run changes every file): `jbang oracles/pdfbox/Encrypt.java tests/encrypted`.
