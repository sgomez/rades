///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.apache.pdfbox:pdfbox:3.0.8
//DEPS org.slf4j:slf4j-nop:2.0.17

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.encryption.AccessPermission;
import org.apache.pdfbox.pdmodel.encryption.StandardProtectionPolicy;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;

/**
 * Makes the PDFs of `tests/permissions`: one for each revision and each choice of bits 4, 6 and 9 of `/P`,
 * with an empty field "Approval" and the passwords `user` and `owner`. Run by hand, the output is committed.
 */
public class Permissions {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: Permissions <output directory>");
            System.exit(2);
        }
        Path out = Path.of(args[0]);
        Files.createDirectories(out);
        for (int revision : new int[] {2, 3, 4, 6}) {
            for (int mask = 0; mask < 8; mask++) {
                boolean modify = (mask & 1) != 0;
                boolean annotate = (mask & 2) != 0;
                boolean fill = (mask & 4) != 0;
                // Bit 9 does not exist at revision 2, and PDFBox cannot write it there.
                if (revision == 2 && fill) {
                    continue;
                }
                byte[] pdf = make(revision, modify, annotate, fill);
                String name = "r" + revision + "-" + (modify ? "4" : "") + (annotate ? "6" : "") + (fill ? "9" : "") + ".pdf";
                Files.write(out.resolve(name.replace("-.", "-none.")), pdf);
            }
        }
    }

    private static byte[] make(int revision, boolean modify, boolean annotate, boolean fill) throws IOException {
        try (PDDocument document = new PDDocument()) {
            document.setVersion(1.7f);
            document.addPage(new PDPage(new PDRectangle(200, 200)));
            PDAcroForm form = new PDAcroForm(document);
            document.getDocumentCatalog().setAcroForm(form);
            PDSignatureField field = new PDSignatureField(form);
            field.setPartialName("Approval");
            form.getFields().add(field);

            AccessPermission permissions = new AccessPermission();
            permissions.setCanModify(modify);
            permissions.setCanModifyAnnotations(annotate);
            permissions.setCanFillInForm(fill);
            if (revision == 2) {
                // PDFBox writes revision 2 only when none of the permissions of revision 3 is granted.
                permissions.setCanExtractForAccessibility(false);
                permissions.setCanAssembleDocument(false);
                permissions.setCanPrintFaithful(false);
            }
            var policy = new StandardProtectionPolicy("owner", "user", permissions);
            policy.setEncryptionKeyLength(revision == 6 ? 256 : revision == 4 ? 128 : 40);
            policy.setPreferAES(revision >= 4);
            document.protect(policy);
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            document.save(bytes);
            return bytes.toByteArray();
        }
    }
}
