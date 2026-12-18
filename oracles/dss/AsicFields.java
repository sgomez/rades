import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import eu.europa.esig.dss.xml.utils.DomUtils;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.encoders.Hex;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/** The fields of an ASiC container, by name, to compare two of them; and the time stamps it holds. */
class AsicFields {
    static final String XADES = "http://uri.etsi.org/01903/v1.3.2#";
    private static final String COMMENT = "(archive comment)";

    /** The entries of a container, in central directory order, with their bytes; `methods` gets each one's and the comment. */
    static Map<String, byte[]> entries(byte[] container, Map<String, String> methods) throws Exception {
        Path file = Files.createTempFile("asic", ".zip");
        try {
            Files.write(file, container);
            Map<String, byte[]> entries = new LinkedHashMap<>();
            try (ZipFile zip = new ZipFile(file.toFile(), StandardCharsets.UTF_8)) {
                for (ZipEntry entry : Collections.list(zip.entries())) {
                    entries.put(entry.getName(), zip.getInputStream(entry).readAllBytes());
                    if (methods != null) {
                        methods.put(entry.getName(), entry.getMethod() == ZipEntry.STORED ? "stored" : "deflated");
                    }
                }
                if (methods != null && zip.getComment() != null) {
                    methods.put(COMMENT, zip.getComment());
                }
            }
            return entries;
        } finally {
            Files.delete(file);
        }
    }

    /**
     * Every field: the entry names in order, each entry's compression method, `mimetype`, the manifests element by
     * element, the inner signatures as `Fields` and `XadesFields` list them, and the digest of every other entry.
     */
    static Map<String, String> of(byte[] container) throws Exception {
        Map<String, String> methods = new LinkedHashMap<>();
        Map<String, byte[]> entries = entries(container, methods);
        Map<String, String> aliases = aliases(entries.keySet());
        Map<String, String> fields = new TreeMap<>();
        fields.put("entries", String.join(" | ", entries.keySet().stream().map(aliases::get).toList()));
        fields.put("signature file names", String.join(" | ", entries.keySet().stream()
                .filter(n -> !aliases.get(n).equals(n)).toList()));
        methods.forEach((name, method) -> fields.put(name.equals(COMMENT) ? name : aliases.get(name) + " method", method));
        for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
            String name = aliases.get(entry.getKey());
            byte[] bytes = entry.getValue();
            String prefix = name + " ";
            if (name.equals("mimetype")) {
                fields.put("mimetype", new String(bytes, StandardCharsets.UTF_8));
            } else if (name.matches("META-INF/(manifest|ASiCManifest.*|ASiCArchiveManifest.*)\\.xml")) {
                Document doc = DomUtils.buildDOM(bytes);
                XadesFields.walk(doc.getDocumentElement(), doc.getDocumentElement(), XadesFields.ids(doc), fields, prefix);
            } else if (name.matches("META-INF/.*\\.(p7s|tst)")) {
                Fields.of(bytes).forEach((k, v) -> fields.put(prefix + k, v));
            } else if (name.matches("META-INF/(.*signatures.*\\.xml|XAdES signature file \\d+)")) {
                XadesFields.of(bytes).forEach((k, v) -> fields.put(prefix + k, v));
            } else if (!name.endsWith("/")) {
                fields.put(prefix + "SHA-256", Hex.toHexString(DSSUtils.digest(DigestAlgorithm.SHA256, bytes)));
            }
        }
        return fields;
    }

    /**
     * Each XAdES signature file of an ASiC-E as `META-INF/XAdES signature file <n>`, counted in archive order, so that
     * files EN 319 162-1 lets each side name its own way are compared; every other entry as itself.
     */
    private static Map<String, String> aliases(Iterable<String> names) {
        Map<String, String> aliases = new LinkedHashMap<>();
        boolean extended = false;
        for (String name : names) {
            extended |= name.equals("META-INF/manifest.xml");
        }
        int n = 0;
        for (String name : names) {
            boolean xades = extended && name.matches("META-INF/[^/]*signatures[^/]*\\.xml");
            aliases.put(name, xades ? "META-INF/XAdES signature file " + ++n : name);
        }
        aliases.put(COMMENT, COMMENT);
        return aliases;
    }

    /**
     * The differences between DSS' fields and rades' for the case `name` that no regular expression of `expected`
     * over `<case>: <field>` accepts, printed.
     */
    static int compare(String name, Map<String, String> dss, Map<String, String> rades, Map<String, String> expected) {
        TreeSet<String> names = new TreeSet<>(dss.keySet());
        names.addAll(rades.keySet());
        int unexpected = 0;
        for (String field : names) {
            String a = dss.getOrDefault(field, "absent");
            String b = rades.getOrDefault(field, "absent");
            if (a.equals(b)) {
                continue;
            }
            String reason = expected.entrySet().stream().filter(e -> (name + ": " + field).matches(e.getKey()))
                    .map(Map.Entry::getValue).findFirst().orElse(null);
            if (reason != null) {
                System.out.println("EXPECTED " + name + ": " + field + " (" + reason + ")");
            } else {
                unexpected++;
                System.out.println("DIFFERS  " + name + ": " + field + "\n  DSS   " + a + "\n  rades " + b);
            }
        }
        if (unexpected == 0) {
            System.out.println("ok       " + name + ": " + names.size() + " fields");
        }
        return unexpected;
    }

    /** The time stamps of a container's signatures, and how the signature time stamps were made. */
    record Stamps(Map<String, byte[]> byImprint, DigestAlgorithm digest, String c14n, List<TimestampToken> content) {
        /** The content time stamps of this container that `earlier` lacks. */
        List<TimestampToken> newContent(Stamps earlier) {
            List<String> old = earlier.content().stream().map(t -> Base64.getEncoder().encodeToString(t.getEncoded())).toList();
            return content.stream().filter(t -> !old.contains(Base64.getEncoder().encodeToString(t.getEncoded()))).toList();
        }
    }

    static Stamps stamps(byte[] container) throws Exception {
        Map<String, byte[]> tokens = new LinkedHashMap<>();
        List<TimestampToken> content = new ArrayList<>();
        DigestAlgorithm[] digest = {null};
        String c14n = null;
        for (Map.Entry<String, byte[]> entry : entries(container, null).entrySet()) {
            String name = entry.getKey();
            if (name.matches("META-INF/.*\\.p7s")) {
                for (SignerInformation signer : new CMSSignedData(entry.getValue()).getSignerInfos().getSigners()) {
                    for (byte[] token : values(signer.getUnsignedAttributes(),
                            PKCSObjectIdentifiers.id_aa_signatureTimeStampToken.getId())) {
                        put(tokens, digest, token);
                    }
                    for (byte[] token : values(signer.getSignedAttributes(), "1.2.840.113549.1.9.16.2.20")) {
                        content.add(new TimestampToken(token, TimestampType.CONTENT_TIMESTAMP));
                    }
                }
            } else if (name.matches("META-INF/.*signatures.*\\.xml")) {
                Document doc = DomUtils.buildDOM(entry.getValue());
                for (Element stamp : elements(doc, "SignatureTimeStamp")) {
                    put(tokens, digest, encapsulated(stamp));
                    c14n = c14n(stamp);
                }
                for (Element stamp : elements(doc, "AllDataObjectsTimeStamp")) {
                    TimestampToken token = new TimestampToken(encapsulated(stamp), TimestampType.ALL_DATA_OBJECTS_TIMESTAMP);
                    token.setCanonicalizationMethod(c14n(stamp));
                    content.add(token);
                }
            }
        }
        return new Stamps(tokens, digest[0], c14n, content);
    }

    /** The canonicalization method of the last signature's `SignedInfo`, or null. */
    static String signedInfoC14n(byte[] container) throws Exception {
        String c14n = null;
        for (Map.Entry<String, byte[]> entry : entries(container, null).entrySet()) {
            if (entry.getKey().matches("META-INF/.*signatures.*\\.xml")) {
                Document doc = DomUtils.buildDOM(entry.getValue());
                var methods = doc.getElementsByTagNameNS(XadesFields.DS, "SignedInfo");
                for (int i = 0; i < methods.getLength(); i++) {
                    c14n = ((Element) ((Element) methods.item(i))
                            .getElementsByTagNameNS(XadesFields.DS, "CanonicalizationMethod").item(0)).getAttribute("Algorithm");
                }
            }
        }
        return c14n;
    }

    private static void put(Map<String, byte[]> tokens, DigestAlgorithm[] digest, byte[] encoded) throws Exception {
        TimeStampToken token = new TimeStampToken(new CMSSignedData(encoded));
        tokens.put(Hex.toHexString(token.getTimeStampInfo().getMessageImprintDigest()), encoded);
        digest[0] = DigestAlgorithm.forOID(token.getTimeStampInfo().getMessageImprintAlgOID().getId());
    }

    private static List<byte[]> values(AttributeTable table, String oid) throws Exception {
        List<byte[]> values = new ArrayList<>();
        if (table == null) {
            return values;
        }
        for (Attribute attribute : table.toASN1Structure().getAttributes()) {
            if (attribute.getAttrType().getId().equals(oid)) {
                for (ASN1Encodable value : attribute.getAttrValues()) {
                    values.add(value.toASN1Primitive().getEncoded());
                }
            }
        }
        return values;
    }

    private static List<Element> elements(Document doc, String local) {
        List<Element> found = new ArrayList<>();
        var list = doc.getElementsByTagNameNS(XADES, local);
        for (int i = 0; i < list.getLength(); i++) {
            found.add((Element) list.item(i));
        }
        return found;
    }

    private static byte[] encapsulated(Element stamp) {
        String text = stamp.getElementsByTagNameNS(XADES, "EncapsulatedTimeStamp").item(0).getTextContent();
        return Base64.getDecoder().decode(text.replaceAll("\\s", ""));
    }

    private static String c14n(Element stamp) {
        var method = stamp.getElementsByTagNameNS(XadesFields.DS, "CanonicalizationMethod");
        return method.getLength() == 0 ? null : ((Element) method.item(0)).getAttribute("Algorithm");
    }
}
