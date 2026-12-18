import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Copies of a DSS container rewritten as rades writes it, which the comparison accepts, and with one other change
 * each, which it fails: the accepted differences are shown to accept no more than they list.
 */
class AsicMutations {
    private static final String SIGNATURES = "META-INF/signatures001.xml";
    private static final String MANIFEST = "META-INF/manifest.xml";
    private static final String NAME = "café%20notes.txt";

    /** An ASiC-E written in its entries' order, every entry deflated but `mimetype` and those in `stored`. */
    private static byte[] zip(Map<String, byte[]> entries, Set<String> stored) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(out, StandardCharsets.UTF_8)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                ZipEntry entry = new ZipEntry(e.getKey());
                if (e.getKey().equals("mimetype") || stored.contains(e.getKey())) {
                    CRC32 crc = new CRC32();
                    crc.update(e.getValue());
                    entry.setMethod(ZipEntry.STORED);
                    entry.setSize(e.getValue().length);
                    entry.setCrc(crc.getValue());
                }
                zip.putNextEntry(entry);
                zip.write(e.getValue());
                zip.closeEntry();
            }
        }
        return out.toByteArray();
    }

    private static Map<String, byte[]> edited(Map<String, byte[]> entries, String name, UnaryOperator<String> edit) {
        Map<String, byte[]> copy = new LinkedHashMap<>(entries);
        String text = new String(copy.get(name), StandardCharsets.UTF_8);
        String changed = edit.apply(text);
        if (changed.equals(text)) {
            throw new IllegalStateException("the mutation changes nothing in " + name);
        }
        copy.put(name, changed.getBytes(StandardCharsets.UTF_8));
        return copy;
    }

    /** Entries in rades' order: `mimetype`, the data objects, `manifest.xml`, then the signature files renamed. */
    private static Map<String, byte[]> radesOrder(Map<String, byte[]> entries) {
        Map<String, byte[]> ordered = new LinkedHashMap<>();
        entries.forEach((name, bytes) -> {
            if (!name.startsWith("META-INF/")) {
                ordered.put(name, bytes);
            }
        });
        ordered.put(MANIFEST, entries.get(MANIFEST));
        ordered.put("META-INF/signatures1.xml", entries.get(SIGNATURES));
        return ordered;
    }

    /** Compares the mutations of `case`'s container, which has `NAME` and `SIGNATURES`; the number of failures. */
    static int run(Path dir, AsicCase c) throws Exception {
        byte[] dss = Files.readAllBytes(dir.resolve(c.file()));
        Map<String, byte[]> entries = AsicFields.entries(dss, null);
        Map<String, byte[]> rades = edited(entries, SIGNATURES, xml -> xml
                .replace(" standalone=\"no\"", "")
                .replace("URI=\"" + NAME + "\"", "URI=\"caf%C3%A9%20notes.txt\"")
                .replaceAll("<xades:IssuerSerialV2>[^<]*</xades:IssuerSerialV2>", ""));
        int failures = 0;
        System.out.println("rewritten as rades writes " + c.name() + ":");
        if (AsicFields.compare(c, AsicFields.of(dss), AsicFields.of(zip(radesOrder(rades), Set.of()))) != 0) {
            failures++;
            System.out.println("FAILED   the comparison does not accept the differences it lists");
        }
        Map<String, Map<String, byte[]>> others = new LinkedHashMap<>();
        others.put("a reference to another name, percent-encoded",
                edited(rades, SIGNATURES, xml -> xml.replace("caf%C3%A9%20notes.txt", "caf%C3%A9%20notez.txt")));
        others.put("another MIME type", edited(rades, SIGNATURES,
                xml -> xml.replaceFirst("<xades:MimeType>text/plain<", "<xades:MimeType>text/html<")));
        others.put("another media type in manifest.xml",
                edited(rades, MANIFEST, xml -> xml.replace("\"text/plain\"", "\"text/html\"")));
        for (Map.Entry<String, Map<String, byte[]>> other : others.entrySet()) {
            failures += fails(c, dss, other.getKey(), zip(radesOrder(other.getValue()), Set.of()));
        }
        failures += fails(c, dss, "a data object stored", zip(radesOrder(rades), Set.of("docs/data.bin")));
        Map<String, byte[]> late = new LinkedHashMap<>(radesOrder(rades));
        late.put("mimetype", late.remove("mimetype"));
        failures += fails(c, dss, "mimetype last", zip(late, Set.of()));
        System.out.println("the comparison accepts its listed differences and fails " + (others.size() + 2 - failures)
                + " of " + (others.size() + 2) + " other changes");
        return failures;
    }

    /** Zero if the comparison fails the container, one if it lets it through. */
    private static int fails(AsicCase c, byte[] dss, String change, byte[] container) throws Exception {
        System.out.println("rewritten as rades writes " + c.name() + ", with " + change + ":");
        if (AsicFields.compare(c, AsicFields.of(dss), AsicFields.of(container)) > 0) {
            return 0;
        }
        System.out.println("FAILED   the comparison accepts " + change);
        return 1;
    }
}
