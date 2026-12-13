import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.spi.DSSUtils;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSBoolean;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSNumber;
import org.apache.pdfbox.cos.COSObject;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.util.encoders.Hex;

/** What the newest signature of a PDF has, by name, to compare two of them. */
class PdfFields {
    private static final String MESSAGE_DIGEST = "signedAttrs " + CMSAttributes.messageDigest.getId() + " ";

    /** The signature dictionary, the field, what the form tells of them and the CMS but its signature value. */
    static Map<String, String> of(byte[] pdf) throws Exception {
        return of(pdf, "");
    }

    static Map<String, String> of(byte[] pdf, String password) throws Exception {
        try (PDDocument document = Loader.loadPDF(pdf, password)) {
            PDSignatureField field = document.getSignatureFields().stream().filter(f -> f.getSignature() != null)
                    .max(Comparator.comparingInt(f -> f.getSignature().getByteRange()[2])).orElseThrow();
            PDSignature signature = field.getSignature();
            Map<String, String> fields = new TreeMap<>();
            entries(fields, "dictionary", signature.getCOSObject(), document);
            entries(fields, "field", field.getCOSObject(), document);
            // Without `null`, PDFBox adds its defaults to the form.
            COSDictionary form = document.getDocumentCatalog().getAcroForm(null).getCOSObject();
            for (String entry : List.of("Extensions", "Perms")) {
                COSBase value = document.getDocumentCatalog().getCOSObject().getDictionaryObject(COSName.getPDFName(entry));
                if (value != null) {
                    fields.put("catalog /" + entry, text(value, document));
                }
            }
            fields.put("form /Fields", text(form.getItem(COSName.FIELDS), document));
            fields.put("form /SigFlags", text(form.getItem(COSName.SIG_FLAGS), document));
            fields.put("dictionary /ByteRange", byteRange(signature.getByteRange(), pdf));
            if ("ETSI.RFC3161".equals(signature.getSubFilter())) {
                // The token differs by its time, serial number and signature; the check that it stamps the range is Dss's.
                fields.put("dictionary /Contents", "the token");
            } else {
                fields.put("dictionary /Contents", "the CMS");
                cms(fields, signature, pdf);
            }
            return fields;
        }
    }

    private static void entries(Map<String, String> fields, String of, COSDictionary dictionary, PDDocument document) {
        dictionary.entrySet().forEach(
                e -> fields.put(of + " /" + e.getKey().getName(), text(e.getValue(), document)));
    }

    /** The offsets differ between two PDFs; what they leave out does not. */
    private static String byteRange(int[] range, byte[] pdf) {
        boolean contents = range.length == 4 && range[0] == 0 && range[2] + range[3] == pdf.length
                && new String(pdf, range[1], range[2] - range[1]).matches("<[0-9A-Fa-f]*>");
        return contents ? "all but /Contents" : Arrays.toString(range);
    }

    private static void cms(Map<String, String> fields, PDSignature signature, byte[] pdf) throws Exception {
        byte[] cms;
        try (ASN1InputStream padded = new ASN1InputStream(signature.getContents(pdf))) {
            cms = padded.readObject().getEncoded();
        }
        SignedData data = SignedData.getInstance(ContentInfo.getInstance(cms).getContent());
        SignerInfo signer = SignerInfo.getInstance(data.getSignerInfos().getObjectAt(0));
        DigestAlgorithm algorithm = DigestAlgorithm.forOID(signer.getDigestAlgorithm().getAlgorithm().getId());
        byte[] digest = DSSUtils.digest(algorithm, signature.getSignedContent(pdf));
        String covered = Hex.toHexString(new DERSet(new DEROctetString(digest)).getEncoded());
        // The digest differs between two PDFs, but each one has to be that of its own bytes.
        Fields.of(cms).forEach((name, value) -> fields.put("cms " + name,
                name.startsWith(MESSAGE_DIGEST) && value.equals(covered) ? "digest of the /ByteRange" : value));
    }

    /** A value, with `ref` before what is an indirect object; a page, a field or the signature is not written out. */
    private static String text(COSBase value, PDDocument document) {
        if (value instanceof COSObject reference) {
            return "ref " + text(reference.getObject(), document);
        }
        if (value instanceof COSDictionary dictionary) {
            COSName type = dictionary.getCOSName(COSName.TYPE);
            if (COSName.PAGE.equals(type)) {
                return "page " + document.getPages().indexOf(new PDPage(dictionary));
            }
            if (COSName.CATALOG.equals(type)) {
                return "catalog";
            }
            if (dictionary.containsKey(COSName.BYTERANGE)) {
                return "signature";
            }
            if (dictionary.containsKey(COSName.FT)) {
                return "field " + text(dictionary.getItem(COSName.T), document);
            }
            return dictionary.entrySet().stream()
                    .map(e -> "/" + e.getKey().getName() + " " + text(e.getValue(), document)).sorted().toList().toString();
        }
        if (value instanceof COSArray array) {
            List<String> items = new ArrayList<>();
            array.forEach(item -> items.add(text(item, document)));
            return items.toString();
        }
        if (value instanceof COSString string) {
            return "(" + string.getString() + ")";
        }
        if (value instanceof COSName name) {
            return "/" + name.getName();
        }
        if (value instanceof COSNumber number) {
            return String.valueOf(number.floatValue());
        }
        return value instanceof COSBoolean bool ? String.valueOf(bool.getValue()) : String.valueOf(value);
    }
}
