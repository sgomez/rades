import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESService;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/** The ASiC-E with CAdES containers of `tests/asic/foreign`, sound and faulty, all signed by DSS with `tests/pki`. */
class AsicCadesContainers {
    private static final long TIME = AsicSelftest.SIGNING_TIME;
    private static final String SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    private static final String SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1";
    private static final String UNKNOWN = "http://example.org/rades/unknown-digest";
    private static final String OBJECT = "hello.txt";
    private static final String OTHER = "other.txt";
    private static final String MANIFEST = "META-INF/ASiCManifest001.xml";
    private static final byte[] HELLO = "rades ASiC: hello.txt\n".getBytes(StandardCharsets.UTF_8);
    private static final byte[] MORE = "rades ASiC: other.txt\n".getBytes(StandardCharsets.UTF_8);
    private static final byte[] ALTERED = "rades ASiC: altered\n".getBytes(StandardCharsets.UTF_8);

    private final Path pki;
    private final Path out;
    private final Path work;

    private AsicCadesContainers(Path pki, Path out) throws Exception {
        this.pki = pki;
        this.out = out;
        this.work = Files.createTempDirectory("asic-cades");
        Files.write(work.resolve(OBJECT), HELLO);
        Files.write(work.resolve(OTHER), MORE);
    }

    static void generate(Path pki, Path out) throws Exception {
        Files.createDirectories(out);
        new AsicCadesContainers(pki, out).all();
    }

    private void all() throws Exception {
        byte[] b = dss("b", "B", null, OBJECT);
        save("b", b);
        save("bt", dss("bt", "T", null, OBJECT));
        save("two", dss("two", "B", "b", OBJECT));
        byte[] objects = dss("objects", "B", null, OBJECT, OTHER);

        save("uncovered", edit(b, files -> files.put(OTHER, MORE)));
        save("altered-object", edit(b, files -> files.put(OBJECT, ALTERED)));
        save("altered-manifest", edit(b, files -> {
            String name = only(files, "META-INF/ASiCManifest");
            String xml = new String(files.get(name), StandardCharsets.UTF_8);
            files.put(name, replace(xml, "text/plain", "text/other").getBytes(StandardCharsets.UTF_8));
        }));
        save("missing-object", edit(objects, files -> files.remove(OTHER)));
        save("no-manifest", edit(b, files -> files.remove(only(files, "META-INF/ASiCManifest"))));

        save("not-xml", signed(Map.of(OBJECT, HELLO), "not an XML manifest\n"));
        save("sha1", signed(Map.of(OBJECT, HELLO), manifest(1, reference(OBJECT, SHA1, digest(DigestAlgorithm.SHA1, HELLO)))));
        save("leading-slash", signed(Map.of(OBJECT, HELLO), manifest(1, sha256("/" + OBJECT, HELLO))));
        save("no-reference", signed(Map.of(OBJECT, HELLO), manifest(1, "")));
        save("unknown-digest", signed(Map.of(OBJECT, HELLO),
                manifest(1, reference(OBJECT, UNKNOWN, digest(DigestAlgorithm.SHA256, HELLO)))));
        String notes = "META-INF/notes.txt";
        save("no-data-object", signed(Map.of(notes, HELLO), manifest(1, sha256(notes, HELLO))));

        Map<String, byte[]> wrong = new LinkedHashMap<>();
        wrong.put(OBJECT, HELLO);
        wrong.put(OTHER, MORE);
        add(wrong, 1, manifest(1, sha256(OBJECT, HELLO)));
        add(wrong, 2, manifest(2, sha256(OTHER, ALTERED)));
        save("two-wrong-digest", zip(wrong));

        // The second names the first's signature, which is not over it.
        save("two-manifests", edit(signed(Map.of(OBJECT, HELLO), manifest(1, sha256(OBJECT, HELLO))), files ->
                files.put("META-INF/ASiCManifest002.xml",
                        manifest(1, sha256(OBJECT, ALTERED)).getBytes(StandardCharsets.UTF_8))));
    }

    private void save(String name, byte[] container) throws Exception {
        Path file = out.resolve("dss-e-cades-" + name + ".asice");
        Files.write(file, container);
        System.out.println("wrote    " + file);
    }

    /** A container as DSS's ASiC service writes it, co-signing that of `cosigned` if not null. */
    private byte[] dss(String name, String level, String cosigned, String... objects) throws Exception {
        List<AsicData> data = Arrays.stream(objects).map(o -> new AsicData(o, "text/plain", o)).toList();
        Map<String, List<String>> options = cosigned == null ? Map.of() : Map.of("cosign-of", List.of(cosigned));
        AsicCase c = new AsicCase(name, "E", "CAdES", level, "rsa", "SHA-256", cosigned == null ? TIME : TIME + 3600,
                data, options);
        byte[] container = AsicSigner.build(pki, work, c, AsicSelftest.live(pki, c.time()));
        Files.write(work.resolve(c.file()), container);
        return container;
    }

    /** A container of `files` and one manifest, which DSS's CAdES service signs as it is. */
    private byte[] signed(Map<String, byte[]> files, String manifest) throws Exception {
        Map<String, byte[]> all = new LinkedHashMap<>(files);
        add(all, 1, manifest);
        return zip(all);
    }

    private void add(Map<String, byte[]> files, int number, String manifest) throws Exception {
        byte[] bytes = manifest.getBytes(StandardCharsets.UTF_8);
        files.put("META-INF/ASiCManifest00" + number + ".xml", bytes);
        files.put("META-INF/signature00" + number + ".p7s", sign(bytes));
    }

    private byte[] sign(byte[] data) throws Exception {
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(pki.resolve("signer-rsa.p12").toFile(),
                new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            CAdESSignatureParameters p = new CAdESSignatureParameters();
            p.setSignatureLevel(SignatureLevel.CAdES_BASELINE_B);
            p.setSignaturePackaging(SignaturePackaging.DETACHED);
            p.setDigestAlgorithm(DigestAlgorithm.SHA256);
            p.setSigningCertificate(key.getCertificate());
            p.setCertificateChain(key.getCertificate(), DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile()));
            p.bLevel().setSigningDate(new Date(TIME * 1000));
            CAdESService service = new CAdESService(new CommonCertificateVerifier());
            InMemoryDocument document = new InMemoryDocument(data);
            ToBeSigned tbs = service.getDataToSign(document, p);
            return DSSUtils.toByteArray(
                    service.signDocument(document, p, token.sign(tbs, p.getSignatureAlgorithm(), key)));
        }
    }

    private static String manifest(int number, String references) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\""
                + " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\n"
                + "  <asic:SigReference URI=\"META-INF/signature00" + number + ".p7s\""
                + " MimeType=\"application/pkcs7-signature\"/>\n"
                + references
                + "</asic:ASiCManifest>\n";
    }

    private static String sha256(String uri, byte[] content) {
        return reference(uri, SHA256, digest(DigestAlgorithm.SHA256, content));
    }

    private static String reference(String uri, String algorithm, String digest) {
        return "  <asic:DataObjectReference URI=\"" + uri + "\">\n"
                + "    <ds:DigestMethod Algorithm=\"" + algorithm + "\"/>\n"
                + "    <ds:DigestValue>" + digest + "</ds:DigestValue>\n"
                + "  </asic:DataObjectReference>\n";
    }

    private static String digest(DigestAlgorithm algorithm, byte[] content) {
        return Base64.getEncoder().encodeToString(DSSUtils.digest(algorithm, content));
    }

    private interface Edit {
        void apply(Map<String, byte[]> files);
    }

    private static byte[] edit(byte[] container, Edit edit) throws Exception {
        Map<String, byte[]> files = new LinkedHashMap<>();
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(container))) {
            for (ZipEntry e = zip.getNextEntry(); e != null; e = zip.getNextEntry()) {
                files.put(e.getName(), zip.readAllBytes());
            }
        }
        files.remove("mimetype");
        edit.apply(files);
        return zip(files);
    }

    private static String only(Map<String, byte[]> files, String prefix) {
        List<String> names = files.keySet().stream().filter(n -> n.startsWith(prefix)).toList();
        if (names.size() != 1) {
            throw new IllegalStateException("not one " + prefix + ": " + names);
        }
        return names.get(0);
    }

    private static String replace(String text, String from, String to) {
        if (!text.contains(from)) {
            throw new IllegalStateException("no " + from + " in " + text);
        }
        return text.replace(from, to);
    }

    /** `mimetype` first and stored (EN 319 162-1, A.1), then `files` in their order. */
    private static byte[] zip(Map<String, byte[]> files) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            byte[] mimetype = "application/vnd.etsi.asic-e+zip".getBytes(StandardCharsets.US_ASCII);
            ZipEntry first = entry("mimetype");
            CRC32 crc = new CRC32();
            crc.update(mimetype);
            first.setMethod(ZipEntry.STORED);
            first.setSize(mimetype.length);
            first.setCrc(crc.getValue());
            zip.putNextEntry(first);
            zip.write(mimetype);
            for (var file : files.entrySet()) {
                zip.putNextEntry(entry(file.getKey()));
                zip.write(file.getValue());
            }
        }
        return bytes.toByteArray();
    }

    private static ZipEntry entry(String name) {
        ZipEntry entry = new ZipEntry(name);
        entry.setTimeLocal(LocalDateTime.ofEpochSecond(TIME, 0, ZoneOffset.UTC));
        return entry;
    }
}
