///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.apache.pdfbox:pdfbox:3.0.8
//DEPS com.github.librepdf:openpdf:1.3.43
//DEPS org.bouncycastle:bcprov-jdk18on:1.84
//DEPS org.bouncycastle:bcpkix-jdk18on:1.84
//DEPS org.slf4j:slf4j-nop:2.0.17

import com.lowagie.text.pdf.PdfDictionary;
import com.lowagie.text.pdf.PdfLiteral;
import com.lowagie.text.pdf.PdfName;
import com.lowagie.text.pdf.PdfReader;
import com.lowagie.text.pdf.PdfStamper;
import com.lowagie.text.pdf.PdfWriter;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import javax.crypto.spec.SecretKeySpec;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSInteger;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSStream;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdfwriter.compress.CompressParameters;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.common.PDMetadata;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.encryption.AccessPermission;
import org.apache.pdfbox.pdmodel.encryption.DecryptionMaterial;
import org.apache.pdfbox.pdmodel.encryption.PDCryptFilterDictionary;
import org.apache.pdfbox.pdmodel.encryption.PDEncryption;
import org.apache.pdfbox.pdmodel.encryption.ProtectionPolicy;
import org.apache.pdfbox.pdmodel.encryption.SecurityHandler;
import org.apache.pdfbox.pdmodel.encryption.StandardProtectionPolicy;
import org.apache.pdfbox.pdmodel.encryption.StandardSecurityHandler;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationText;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;

/** Makes the encrypted PDFs of `tests/encrypted` and their plain twins; run by hand, the output is committed. */
public class Encrypt {
    private static final byte[] CONTENTS = HexFormat.of().parseHex("30030201010000");

    private static Path out;
    /** Whether the PDFs have only the empty field, and no signature. */
    private static boolean unsigned;
    /** Whether the PDFs have an empty user password: the `open-` ones. */
    private static boolean open;

    private record Cipher(int bits, boolean aes, boolean revision3) {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: Encrypt <output directory>");
            System.exit(2);
        }
        out = Path.of(args[0]);
        Files.createDirectories(out);
        for (boolean streams : new boolean[] {false, true}) {
            unsigned = false;
            make(streams);
            unsigned = true;
            make(streams);
        }
        unsigned = true;
        open = true;
        makeOpen();
    }

    /** One file for each cipher that a stamp is tried on, with the empty user password and the owner's `owner`. */
    private static void makeOpen() throws IOException {
        String end = ".pdf";
        boolean streams = false;
        Cipher aes = new Cipher(128, true, true);
        pdfBox("open-rc4-40" + end, streams, new Handler(new Cipher(40, false, false), ""));
        pdfBox("open-rc4-40-r3" + end, streams, new Handler(new Cipher(40, false, true), ""));
        pdfBox("open-rc4-64" + end, streams, new Handler(new Cipher(64, false, true), ""));
        pdfBox("open-rc4-128" + end, streams, new Handler(new Cipher(128, false, true), ""));
        pdfBox("open-aes-128" + end, streams, new Handler(aes, ""));
        pdfBox("open-aes-256" + end, streams, new Handler(new Cipher(256, true, true), ""));
        // OpenPDF is the program that made `v4-rc4-128-clear-metadata`.
        openPdf("open-v4-rc4-128-clear-metadata" + end, streams, PdfWriter.STANDARD_ENCRYPTION_128 | PdfWriter.DO_NOT_ENCRYPT_METADATA);
    }

    private static void make(boolean streams) throws IOException {
        String end = streams ? "-streams.pdf" : ".pdf";
        if (!unsigned) {
            write("plain" + end, plain(streams));
        }

        Cipher rc4 = new Cipher(128, false, true);
        Cipher aes = new Cipher(128, true, true);
        pdfBox("rc4-40" + end, streams, new Handler(new Cipher(40, false, false), "user"));
        pdfBox("rc4-40-r3" + end, streams, new Handler(new Cipher(40, false, true), "user"));
        pdfBox("rc4-64" + end, streams, new Handler(new Cipher(64, false, true), "user"));
        pdfBox("rc4-128" + end, streams, new Handler(rc4, "user"));
        // PDFBox writes Latin-1, where 0xA0 is no euro sign as in PDFDocEncoding.
        pdfBox("rc4-128-accents" + end, streams, new Handler(rc4, "año \u00a0"));
        pdfBox("aes-128" + end, streams, new Handler(aes, "user"));
        pdfBox("aes-128-empty" + end, streams, new Handler(aes, ""));

        Handler filter = new Handler(new Cipher(64, false, true), "user");
        filter.asFilter = true;
        pdfBox("v4-rc4-64" + end, streams, filter);
        Handler clearStrings = new Handler(aes, "user");
        clearStrings.strings = false;
        pdfBox("aes-128-clear-strings" + end, streams, clearStrings);
        Handler clearStreams = new Handler(aes, "user");
        clearStreams.streams = false;
        pdfBox("aes-128-clear-streams" + end, streams, clearStreams);

        Handler attachments = new Handler(aes, "user");
        attachments.strings = false;
        attachments.streams = false;
        pdfBox("aes-128-attachments" + end, streams, attachments);
        Handler clearMetadata = new Handler(aes, "user");
        clearMetadata.metadata = false;
        pdfBox("aes-128-clear-metadata" + end, streams, clearMetadata);
        // With AES, OpenPDF takes this option for the one that encrypts only the attachments.
        openPdf("v4-rc4-128-clear-metadata" + end, streams, PdfWriter.STANDARD_ENCRYPTION_128 | PdfWriter.DO_NOT_ENCRYPT_METADATA);
        aes256(end, streams);
    }

    private static void aes256(String end, boolean streams) throws IOException {
        Cipher aes = new Cipher(256, true, true);
        pdfBox("aes-256" + end, streams, new Handler(aes, "user"));
        pdfBox("aes-256-empty" + end, streams, new Handler(aes, ""));
        pdfBox("aes-256-accents" + end, streams, new Handler(aes, "contraseña única"));
        pdfBox("aes-256-long" + end, streams, new Handler(aes, "a".repeat(126) + "ñandú"));
        // PDFBox applies SASLprep, which makes it "1a".
        pdfBox("aes-256-saslprep" + end, streams, new Handler(aes, "1ª"));
        Handler clearStrings = new Handler(aes, "user");
        clearStrings.strings = false;
        pdfBox("aes-256-clear-strings" + end, streams, clearStrings);
        Handler clearStreams = new Handler(aes, "user");
        clearStreams.streams = false;
        pdfBox("aes-256-clear-streams" + end, streams, clearStreams);
        Handler attachments = new Handler(aes, "user");
        attachments.strings = false;
        attachments.streams = false;
        pdfBox("aes-256-attachments" + end, streams, attachments);
        Handler clearMetadata = new Handler(aes, "user");
        clearMetadata.metadata = false;
        pdfBox("aes-256-clear-metadata" + end, streams, clearMetadata);
        openPdf("aes-256-openpdf" + end, streams, PdfWriter.ENCRYPTION_AES_256_V3);
    }

    /** PDFBox's handler, which by itself encrypts all strings and streams with keys of 40, 128 or 256 bits. */
    private static class Handler extends SecurityHandler<ProtectionPolicy> {
        private final StandardSecurityHandler standard;
        private final String user;
        boolean strings = true;
        boolean streams = true;
        boolean metadata = true;
        /** RC4 through a crypt filter, whose keys are those of revision 3. */
        boolean asFilter;

        Handler(Cipher cipher, String user) {
            super(policy(cipher, user));
            this.user = user;
            standard = new StandardSecurityHandler((StandardProtectionPolicy) getProtectionPolicy());
            standard.setKeyLength(cipher.bits());
        }

        private static StandardProtectionPolicy policy(Cipher cipher, String user) {
            AccessPermission permissions = new AccessPermission();
            if (!cipher.revision3()) {
                permissions.setCanFillInForm(false);
                permissions.setCanExtractForAccessibility(false);
                permissions.setCanAssembleDocument(false);
                permissions.setCanPrintFaithful(false);
            }
            var policy = new StandardProtectionPolicy("owner", user, permissions);
            policy.setPreferAES(cipher.aes());
            return policy;
        }

        @Override
        public void prepareDocumentForEncryption(PDDocument document) throws IOException {
            standard.prepareDocumentForEncryption(document);
            PDEncryption encryption = document.getEncryption();
            if (asFilter) {
                PDCryptFilterDictionary filter = new PDCryptFilterDictionary();
                filter.setCryptFilterMethod(COSName.getPDFName("V2"));
                filter.setLength(standard.getKeyLength() / 8);
                encryption.setVersion(4);
                encryption.setRevision(4);
                encryption.setStdCryptFilterDictionary(filter);
                encryption.setStringFilterName(COSName.STD_CF);
                encryption.setStreamFilterName(COSName.STD_CF);
            }
            if (!strings) {
                encryption.setStringFilterName(COSName.IDENTITY);
            }
            if (!streams) {
                encryption.setStreamFilterName(COSName.IDENTITY);
            }
            if (!strings && !streams) {
                encryption.getCOSObject().setItem(COSName.getPDFName("EFF"), COSName.STD_CF);
            }
            if (!metadata && encryption.getRevision() == 6) {
                encryption.getCOSObject().setBoolean(COSName.ENCRYPT_META_DATA, false);
                encryption.setPerms(clearMetadata(encryption.getPerms()));
            } else if (!metadata) {
                clearMetadata(encryption, ((COSString) document.getDocument().getDocumentID().get(0)).getBytes());
            }
        }

        /** Says in `/Perms` too that the metadata is in clear. */
        private byte[] clearMetadata(byte[] perms) throws IOException {
            try {
                SecretKeySpec key = new SecretKeySpec(standard.getEncryptionKey(), "AES");
                javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/ECB/NoPadding");
                cipher.init(javax.crypto.Cipher.DECRYPT_MODE, key);
                byte[] clear = cipher.doFinal(perms);
                clear[8] = 'F';
                cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key);
                return cipher.doFinal(clear);
            } catch (GeneralSecurityException e) {
                throw new IOException(e);
            }
        }

        /** Makes the key again, which depends on whether the metadata is encrypted. */
        private void clearMetadata(PDEncryption encryption, byte[] id) throws IOException {
            byte[] user = ((StandardProtectionPolicy) getProtectionPolicy()).getUserPassword().getBytes(StandardCharsets.ISO_8859_1);
            byte[] owner = encryption.getOwnerKey();
            int permissions = encryption.getPermissions();
            int length = standard.getKeyLength() / 8;
            byte[] hash = standard.computeUserPassword(user, owner, permissions, id, 4, length, false);
            encryption.getCOSObject().setBoolean(COSName.ENCRYPT_META_DATA, false);
            encryption.setUserKey(hash);
            standard.setEncryptionKey(standard.computeEncryptedKey(user, owner, hash, null, null, permissions, id, 4, length, false, false));
        }

        @Override
        public void prepareForDecryption(PDEncryption encryption, COSArray id, DecryptionMaterial material) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void encryptString(COSString string, long number, int generation) throws IOException {
            // PDFBox leaves in clear only the signature that it is writing.
            boolean signature = Arrays.equals(string.getBytes(), CONTENTS);
            if (strings && !signature) {
                standard.encryptString(string, number, generation);
            }
        }

        @Override
        public void encryptStream(COSStream stream, long number, int generation) throws IOException {
            if (streams && (metadata || !COSName.METADATA.equals(stream.getCOSName(COSName.TYPE)))) {
                standard.encryptStream(stream, number, generation);
            }
        }
    }

    private static void pdfBox(String file, boolean streams, Handler handler) throws IOException {
        if (unsigned && !open && !handler.user.equals("user")) {
            return;
        }
        try (PDDocument document = Loader.loadPDF(plain(streams))) {
            PDEncryption encryption = new PDEncryption();
            encryption.setSecurityHandler(handler);
            document.setEncryptionDictionary(encryption);
            write(file, save(document, streams));
        }
    }

    private static void openPdf(String file, boolean streams, int encryption) throws IOException {
        PdfReader reader = new PdfReader(plain(streams));
        for (int number = 1; number < reader.getXrefSize(); number++) {
            if (reader.getPdfObject(number) instanceof PdfDictionary dict && dict.contains(PdfName.BYTERANGE)) {
                dict.put(PdfName.CONTENTS, new PdfLiteral("<" + HexFormat.of().formatHex(CONTENTS) + ">"));
            }
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PdfStamper stamper = new PdfStamper(reader, bytes);
        if (streams) {
            stamper.setFullCompression();
        }
        stamper.setEncryption((open ? "" : "user").getBytes(), "owner".getBytes(), -1, encryption);
        stamper.close();
        write(file, bytes.toByteArray());
    }

    private static byte[] save(PDDocument document, boolean streams) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        document.save(bytes, streams ? CompressParameters.DEFAULT_COMPRESSION : CompressParameters.NO_COMPRESSION);
        return bytes.toByteArray();
    }

    private static void write(String file, byte[] pdf) throws IOException {
        Path path = out.resolve(unsigned ? "unsigned-" + file : file);
        Files.write(path, pdf);
        System.out.println("wrote " + path);
    }

    private static byte[] plain(boolean streams) throws IOException {
        try (PDDocument document = new PDDocument()) {
            document.setVersion(1.7f);
            PDPage page = new PDPage(new PDRectangle(200, 200));
            document.addPage(page);
            PDAnnotationText note = new PDAnnotationText();
            note.setRectangle(new PDRectangle(10, 10, 20, 20));
            note.setContents("An ordinary note");
            if (!unsigned) {
                // DSS warns of a note without an appearance, which PDFBox moves when it draws it.
                page.getAnnotations().add(note);
            }
            PDMetadata metadata = new PDMetadata(document);
            metadata.importXMPMetadata("<x:xmpmeta xmlns:x='adobe:ns:meta/'/>".getBytes(StandardCharsets.UTF_8));
            document.getDocumentCatalog().setMetadata(metadata);

            PDAcroForm form = new PDAcroForm(document);
            document.getDocumentCatalog().setAcroForm(form);
            for (String name : unsigned ? List.of("Approval") : List.of("Approval", "Compañía Ж")) {
                PDSignatureField field = new PDSignatureField(form);
                field.setPartialName(name);
                form.getFields().add(field);
                if (!name.equals("Approval")) {
                    field.getCOSObject().setItem(COSName.V, signature());
                }
            }
            return save(document, streams);
        }
    }

    /** A signature dictionary whose `/Contents` is DER but no CMS. */
    private static COSDictionary signature() {
        COSDictionary signature = new COSDictionary();
        signature.setItem(COSName.TYPE, COSName.SIG);
        signature.setItem(COSName.FILTER, COSName.getPDFName("Adobe.PPKLite"));
        signature.setItem(COSName.SUB_FILTER, COSName.getPDFName("ETSI.CAdES.detached"));
        signature.setItem(COSName.BYTERANGE, COSArray.ofCOSIntegers(List.of(0, 20, 30, 10)));
        signature.setItem(COSName.CONTENTS, new COSString(CONTENTS));
        signature.setString(COSName.NAME, "Test Signer");
        signature.setString(COSName.REASON, "Razón Ж");
        signature.setString(COSName.LOCATION, "A (nested) place");
        signature.setString(COSName.CONTACT_INFO, "");
        signature.setString(COSName.M, "D:20261021120000Z");
        COSDictionary parameters = new COSDictionary();
        parameters.setItem(COSName.P, COSInteger.TWO);
        COSDictionary reference = new COSDictionary();
        reference.setItem(COSName.getPDFName("TransformMethod"), COSName.DOCMDP);
        reference.setItem(COSName.getPDFName("TransformParams"), parameters);
        signature.setItem(COSName.getPDFName("Reference"), new COSArray(List.of(reference)));
        return signature;
    }
}
