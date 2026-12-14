# Permissions

Empty PDFs that PDFBox 3.0.8 encrypted, with an empty field `Approval` and the passwords `user` and `owner`. `rN-<bits>.pdf` is revision N with only these bits of `/P` among 4, 6 and 9 set (`none` for no one of them); revision 2 has no bit 9.

`oracles/pdfbox/Permissions.java` regenerates them: `jbang oracles/pdfbox/Permissions.java tests/permissions`.
