///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.apache.pdfbox:pdfbox:3.0.5
//DEPS com.github.librepdf:openpdf:1.3.43
//DEPS org.bouncycastle:bcprov-jdk18on:1.81
//DEPS org.bouncycastle:bcpkix-jdk18on:1.81
//DEPS org.slf4j:slf4j-nop:2.0.17

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.RenderingHints;
import java.awt.geom.Path2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import javax.imageio.ImageIO;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdfwriter.compress.CompressParameters;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDMetadata;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.encryption.AccessPermission;
import org.apache.pdfbox.pdmodel.encryption.StandardProtectionPolicy;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;

/** Makes the PDFs and the rubrics that `examples/visible_encrypted` signs, with programs other than rades. */
public class Inputs {
    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        Files.createDirectories(out);
        for (int rotation : new int[] {0, 90, 180, 270}) {
            Files.write(out.resolve("plain-" + rotation + ".pdf"), plain(rotation, false, CompressParameters.NO_COMPRESSION));
        }
        Files.write(out.resolve("field.pdf"), plain(0, true, CompressParameters.NO_COMPRESSION));
        Files.write(out.resolve("streams.pdf"), plain(0, true, CompressParameters.DEFAULT_COMPRESSION));
        rubric(out.resolve("rubric-rgb.jpg"), BufferedImage.TYPE_INT_RGB, 600, 250);
        rubric(out.resolve("rubric-gray.jpg"), BufferedImage.TYPE_BYTE_GRAY, 250, 600);

        Map<String, AccessPermission> permissions = Map.of(
                "none", allow(false, false, false), "all", new AccessPermission(), "fill", allow(false, false, true),
                "annotate", allow(false, true, false), "modify", allow(true, false, false), "both", allow(true, true, false));
        for (var permission : permissions.entrySet()) {
            for (String cipher : List.of("rc4-40", "rc4-128", "aes-128", "aes-256")) {
                for (boolean streams : new boolean[] {false, true}) {
                    byte[] pdf = protect(plain(0, true, CompressParameters.NO_COMPRESSION), cipher, permission.getValue(), streams);
                    String name = "enc-" + cipher + "-" + permission.getKey() + (streams ? "-streams" : "") + ".pdf";
                    Files.write(out.resolve(name), pdf);
                }
            }
        }
        // A crypt filter with RC4 and metadata in clear, which only OpenPDF writes.
        Files.write(out.resolve("enc-v4rc4-all.pdf"), openPdf(com.lowagie.text.pdf.PdfWriter.STANDARD_ENCRYPTION_128));
        Files.write(out.resolve("enc-v4aes-all.pdf"), openPdf(com.lowagie.text.pdf.PdfWriter.ENCRYPTION_AES_128));
        // PDFBox, like rades without SASLprep, or not: a password that SASLprep changes.
        for (String password : List.of("contraseña", "1ª")) {
            try (PDDocument document = Loader.loadPDF(plain(0, true, CompressParameters.NO_COMPRESSION))) {
                var policy = new StandardProtectionPolicy(password, password, new AccessPermission());
                policy.setEncryptionKeyLength(256);
                document.protect(policy);
                document.save(out.resolve(password.equals("1ª") ? "pw-ordinal.pdf" : "pw-accent.pdf").toFile());
            }
        }
    }

    private static AccessPermission allow(boolean modify, boolean annotate, boolean fill) {
        AccessPermission permission = new AccessPermission(0);
        permission.setCanModify(modify);
        permission.setCanModifyAnnotations(annotate);
        permission.setCanFillInForm(fill);
        return permission;
    }

    private static byte[] protect(byte[] pdf, String cipher, AccessPermission permission, boolean streams) throws Exception {
        try (PDDocument document = Loader.loadPDF(pdf); ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            StandardProtectionPolicy policy = new StandardProtectionPolicy("owner", "user", permission);
            policy.setEncryptionKeyLength(Integer.parseInt(cipher.split("-")[1]));
            policy.setPreferAES(cipher.startsWith("aes"));
            document.protect(policy);
            document.save(bytes, streams ? CompressParameters.DEFAULT_COMPRESSION : CompressParameters.NO_COMPRESSION);
            return bytes.toByteArray();
        }
    }

    private static byte[] openPdf(int cipher) throws Exception {
        var reader = new com.lowagie.text.pdf.PdfReader(plain(0, true, CompressParameters.NO_COMPRESSION));
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        var stamper = new com.lowagie.text.pdf.PdfStamper(reader, bytes);
        stamper.setEncryption("user".getBytes(), "owner".getBytes(), -1,
                cipher | com.lowagie.text.pdf.PdfWriter.DO_NOT_ENCRYPT_METADATA);
        stamper.close();
        return bytes.toByteArray();
    }

    private static byte[] plain(int rotation, boolean field, CompressParameters compression) throws Exception {
        try (PDDocument document = new PDDocument(); ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            document.setVersion(1.7f);
            for (int number = 1; number <= 3; number++) {
                PDPage page = new PDPage(new PDRectangle(420, 595));
                page.setRotation(rotation);
                document.addPage(page);
                try (PDPageContentStream content = new PDPageContentStream(document, page)) {
                    content.setStrokingColor(Color.LIGHT_GRAY);
                    content.addRect(10, 10, 400, 575);
                    content.stroke();
                    content.beginText();
                    content.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 14);
                    switch (rotation) {
                        case 90 -> content.setTextMatrix(new org.apache.pdfbox.util.Matrix(0, 1, -1, 0, 40, 30));
                        case 180 -> content.setTextMatrix(new org.apache.pdfbox.util.Matrix(-1, 0, 0, -1, 390, 40));
                        case 270 -> content.setTextMatrix(new org.apache.pdfbox.util.Matrix(0, -1, 1, 0, 380, 565));
                        default -> content.newLineAtOffset(30, 555);
                    }
                    content.showText("Test page " + number + ", /Rotate " + rotation);
                    content.endText();
                }
            }
            PDMetadata metadata = new PDMetadata(document);
            metadata.importXMPMetadata("<?xpacket begin=''?><x:xmpmeta xmlns:x='adobe:ns:meta/'/><?xpacket end='w'?>".getBytes());
            document.getDocumentCatalog().setMetadata(metadata);
            document.getDocumentInformation().setTitle("Test (title)");
            if (field) {
                PDAcroForm form = new PDAcroForm(document);
                document.getDocumentCatalog().setAcroForm(form);
                PDSignatureField signature = new PDSignatureField(form);
                signature.setPartialName("Approval");
                var widget = signature.getWidgets().get(0);
                widget.setRectangle(new PDRectangle(30, 400, 200, 60));
                widget.setPage(document.getPage(1));
                widget.setPrinted(true);
                document.getPage(1).getAnnotations().add(widget);
                form.getFields().add(signature);
            }
            document.save(bytes, compression);
            return bytes.toByteArray();
        }
    }

    private static void rubric(Path file, int type, int width, int height) throws Exception {
        BufferedImage image = new BufferedImage(width, height, type);
        var pen = image.createGraphics();
        pen.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        pen.setColor(Color.WHITE);
        pen.fillRect(0, 0, width, height);
        pen.setColor(new Color(150, 180, 240));
        pen.setStroke(new BasicStroke(9));
        pen.drawRect(5, 5, width - 10, height - 10);
        pen.drawOval(width / 2 - 100, height / 2 - 100, 200, 200);
        Path2D line = new Path2D.Double();
        line.moveTo(width * 0.1, height * 0.7);
        line.curveTo(width * 0.3, 0, width * 0.4, height, width * 0.6, height * 0.4);
        line.curveTo(width * 0.7, height * 0.1, width * 0.7, height * 0.9, width * 0.9, height * 0.3);
        pen.draw(line);
        ImageIO.write(image, "jpg", file.toFile());
    }
}
