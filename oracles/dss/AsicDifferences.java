import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/** The differences with DSS that `CompareAsic` accepts, the accepted differences of #358; any other fails. */
class AsicDifferences {
    /** Whether a difference in a field holds for a case, given what DSS and rades have there. */
    private interface Holds {
        boolean test(AsicCase c, String dss, String rades);
    }

    /** A regular expression over the field, when the difference holds, and why. */
    private record Expected(String field, Holds holds, String reason) {}

    private static final String MANIFEST = "META-INF/manifest.xml";

    private static final List<Expected> EXPECTED = List.of(
            new Expected("signature file names",
                    (c, dss, rades) -> c.form().equals("E") && numberless(dss).equals(numberless(rades)),
                    "EN 319 162-1 takes any META-INF/*signatures*.xml: DSS numbers them signatures001.xml, rades "
                            + "signatures1.xml"),
            new Expected("entries",
                    (c, dss, rades) -> c.form().equals("E") && without(dss, MANIFEST).equals(without(rades, MANIFEST))
                            && entries(dss).contains(MANIFEST) && entries(rades).contains(MANIFEST),
                    "EN 319 162-1 orders only mimetype: DSS writes the signature file before manifest.xml, rades "
                            + "manifest.xml first"),
            new Expected(".* xml declaration", (c, dss, rades) -> true,
                    "DSS serializes the signature file again, with standalone=\"no\"; rades writes its own, as in the "
                            + "XAdES comparison"),
            new Expected(".*/xades:IssuerSerialV2\\[\\d+\\].*", (c, dss, rades) -> rades.equals("absent"),
                    "EN 319 132-1 says IssuerSerialV2 should not be present"),
            new Expected(".*/xades:CommitmentTypeId\\[\\d+\\]/xades:Description\\[\\d+\\].*",
                    (c, dss, rades) -> rades.equals("absent"), "rades writes the commitment type's URI only"),
            new Expected(".*/ds:SignedInfo\\[1\\]/ds:Reference\\[\\d+\\]",
                    (c, dss, rades) -> !ascii(dss) && ascii(rades) && decoded(dss).equals(decoded(rades)),
                    "rades percent-encodes the UTF-8 octets of a non-ASCII name, as a URI needs (RFC 3986); DSS "
                            + "leaves them as an IRI. Both name the same entry, and the digests are compared apart"),
            new Expected(MANIFEST + " .*/\\{[^}]*\\}file-entry\\[\\d+\\]",
                    (c, dss, rades) -> c.options().containsKey("add-data") && dss.equals("absent"),
                    "DSS co-signs a container given new data objects without listing them in manifest.xml; rades lists "
                            + "them, as ODF asks of every file in the package"),
            new Expected(".*/xades:DataObjectFormat\\[\\d+\\]/xades:MimeType\\[1\\]",
                    (c, dss, rades) -> c.form().equals("E") && !c.augments()
                            && (c.option("cosign-of") != null || c.option("foreign") != null),
                    "co-signing a container, DSS guesses the MIME type of each data object from its extension; rades "
                            + "takes the one manifest.xml lists"));

    /** Why DSS and rades may differ in `field` for the case, or null if they may not. */
    static String reason(AsicCase c, String field, String dss, String rades) {
        return EXPECTED.stream().filter(e -> field.matches(e.field()) && e.holds().test(c, dss, rades))
                .map(Expected::reason).findFirst().orElse(null);
    }

    private static String numberless(String names) {
        return names.replaceAll("signatures\\d*\\.xml", "signatures<n>.xml");
    }

    private static List<String> entries(String field) {
        return Arrays.asList(field.split(" \\| "));
    }

    private static List<String> without(String field, String entry) {
        return entries(field).stream().filter(e -> !e.equals(entry)).toList();
    }

    private static boolean ascii(String value) {
        return value.chars().allMatch(ch -> ch < 0x80);
    }

    /** The value with every `%XX` decoded, as UTF-8. */
    private static String decoded(String value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == '%' && i + 2 < bytes.length && hex(bytes[i + 1]) && hex(bytes[i + 2])) {
                out.write(Integer.parseInt(new String(bytes, i + 1, 2, StandardCharsets.US_ASCII), 16));
                i += 2;
            } else {
                out.write(bytes[i]);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static boolean hex(byte b) {
        return Character.digit(b, 16) >= 0;
    }
}
