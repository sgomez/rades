///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS es.gob.afirma:afirma-crypto-validation:1.8.2
//DEPS es.gob.afirma:afirma-crypto-cades:1.8.2

import com.aowagie.text.pdf.AcroFields;
import com.aowagie.text.pdf.PdfName;
import com.aowagie.text.pdf.PdfPKCS7;
import com.aowagie.text.pdf.PdfReader;
import es.gob.afirma.signvalidation.SignValidity;
import es.gob.afirma.signvalidation.SignValiderFactory;
import es.gob.afirma.signvalidation.ValidateBinarySignature;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Verifies every signature in a manifest with AutoFirma and fails on any verdict the manifest does not expect. */
public class AutoFirma {
    private static final String SKIP_PREFIX = "#autofirma-skip ";
    private static final String PASSWORD_PREFIX = "#password ";

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: AutoFirma <signature directory>...");
            System.exit(2);
        }
        List<String> mismatches = new ArrayList<>();
        int checked = 0;
        for (String arg : args) {
            Path dir = Path.of(arg);
            List<String> lines = manifest(dir);
            Set<String> unjudged = new HashSet<>();
            Map<String, String> passwords = new HashMap<>();
            for (String line : lines) {
                if (line.startsWith(SKIP_PREFIX)) {
                    unjudged.add(line.substring(SKIP_PREFIX.length()).trim().split("\\s+")[0]);
                } else if (line.startsWith(PASSWORD_PREFIX)) {
                    String[] entry = line.trim().split("\\s+");
                    passwords.put(entry[1], entry[2]);
                }
            }
            for (String line : lines) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] entry = line.trim().split("\\s+");
                if (entry.length != 3 && entry.length != 4) {
                    throw new IllegalArgumentException("manifest line is not `file indication level [content]`: " + line);
                }
                Path signature = dir.resolve(entry[0]);
                if (unjudged.contains(entry[0])) {
                    System.out.println("skipped  " + signature + ": the manifest records AutoFirma cannot judge it");
                    continue;
                }
                // One failing signature of a list fails the file.
                List<String> indications = Arrays.stream(entry[1].split(",")).map(i -> i.replaceFirst(":.*", "")).toList();
                String indication = indications.contains("TOTAL_FAILED") ? "TOTAL_FAILED" : indications.get(0);
                SignValidity.SIGN_DETAIL_TYPE expected = switch (indication) {
                    case "TOTAL_PASSED" -> SignValidity.SIGN_DETAIL_TYPE.OK;
                    case "TOTAL_FAILED" -> SignValidity.SIGN_DETAIL_TYPE.KO;
                    default -> null;
                };
                if (expected == null) {
                    System.out.println("skipped  " + signature + ": AutoFirma has no verdict for " + indication);
                    continue;
                }
                byte[] bytes = Files.readAllBytes(signature);
                SignValidity validity;
                try {
                    validity = entry.length == 4
                            ? ValidateBinarySignature.validate(bytes, Files.readAllBytes(dir.resolve(entry[3].replaceFirst("^digest:[^:]*:", ""))))
                            : passwords.containsKey(entry[0])
                                    ? validate(bytes, passwords.get(entry[0]))
                                    : SignValiderFactory.getSignValider(bytes).validate(bytes);
                } catch (Exception e) {
                    System.out.println("MISMATCH " + signature + ": AutoFirma fails with " + e);
                    mismatches.add(signature.toString());
                    continue;
                }
                checked++;
                if (validity.getValidity() == expected) {
                    System.out.println("ok       " + signature + ": " + validity.getValidity());
                } else {
                    System.out.println("MISMATCH " + signature + ": expected " + expected + ", got "
                            + validity.getValidity() + " (" + validity.getError() + ")");
                    mismatches.add(signature.toString());
                }
            }
        }
        if (!mismatches.isEmpty()) {
            System.err.println("AutoFirma disagrees with the manifest on: " + String.join(", ", mismatches));
            System.exit(1);
        }
        System.out.println("AutoFirma agrees with the manifest on " + checked + " signatures");
    }

    /** AutoFirma's validator takes no password, so this does as it does over its own reader, document time stamps included: only their certificate counts. */
    private static SignValidity validate(byte[] pdf, String password) throws Exception {
        AcroFields fields = new PdfReader(pdf, password.getBytes(StandardCharsets.UTF_8)).getAcroFields();
        List<?> names = fields.getSignatureNames();
        if (names.isEmpty()) {
            return new SignValidity(SignValidity.SIGN_DETAIL_TYPE.KO, SignValidity.VALIDITY_ERROR.NO_SIGN);
        }
        for (Object name : names) {
            PdfPKCS7 signature = fields.verifySignature((String) name);
            boolean timeStamp = new PdfName("ETSI.RFC3161").equals(fields.getSignatureDictionary((String) name).get(PdfName.SUBFILTER));
            if (!timeStamp && !signature.verify()) {
                return new SignValidity(SignValidity.SIGN_DETAIL_TYPE.KO, SignValidity.VALIDITY_ERROR.NO_MATCH_DATA);
            }
            signature.getSigningCertificate().checkValidity();
        }
        return new SignValidity(SignValidity.SIGN_DETAIL_TYPE.OK, null);
    }

    /** The lines of every `manifest*.tsv` of `dir`. */
    private static List<String> manifest(Path dir) throws java.io.IOException {
        List<String> lines = new ArrayList<>();
        try (var files = Files.list(dir)) {
            for (Path file : files.filter(f -> f.getFileName().toString().matches("manifest.*\\.tsv")).sorted().toList()) {
                lines.addAll(Files.readAllLines(file));
            }
        }
        return lines;
    }
}
