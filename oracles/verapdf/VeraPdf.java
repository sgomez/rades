///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.verapdf:validation-model:1.28.2
//DEPS org.slf4j:slf4j-nop:2.0.17

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import org.verapdf.gf.foundry.VeraGreenfieldFoundryProvider;
import org.verapdf.pdfa.Foundries;
import org.verapdf.pdfa.PDFAParser;
import org.verapdf.pdfa.PDFAValidator;
import org.verapdf.pdfa.flavours.PDFAFlavour;
import org.verapdf.pdfa.results.TestAssertion;
import org.verapdf.pdfa.results.ValidationResult;

/**
 * Checks what veraPDF says of every PDF/A file in a manifest: `file flavour PASS` or `file flavour FAIL <rule>[,<rule>]`,
 * a rule being `<clause>-<test>`. Anything else fails, so a regression in conformance and a fix are both seen.
 */
public class VeraPdf {
    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: VeraPdf <directory with manifest.tsv>...");
            System.exit(2);
        }
        VeraGreenfieldFoundryProvider.initialise();
        List<String> mismatches = new ArrayList<>();
        int checked = 0;
        for (String arg : args) {
            Path dir = Path.of(arg);
            for (String line : Files.readAllLines(dir.resolve("manifest.tsv"))) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] entry = line.trim().split("\\s+");
                String verdict = entry[2] + (entry.length > 3 ? " " + entry[3] : "");
                String got = judge(dir.resolve(entry[0]), PDFAFlavour.byFlavourId(entry[1]));
                checked++;
                if (got.equals(verdict)) {
                    System.out.println("ok       " + entry[0] + ": " + got);
                } else {
                    System.out.println("MISMATCH " + entry[0] + ": expected " + verdict + ", got " + got);
                    mismatches.add(entry[0]);
                }
            }
        }
        if (!mismatches.isEmpty()) {
            System.err.println("veraPDF disagrees with the manifest on: " + String.join(", ", mismatches));
            System.exit(1);
        }
        System.out.println("veraPDF agrees with the manifest on " + checked + " files");
    }

    private static String judge(Path file, PDFAFlavour flavour) throws Exception {
        try (InputStream in = Files.newInputStream(file);
                PDFAParser parser = Foundries.defaultInstance().createParser(in, flavour);
                PDFAValidator validator = Foundries.defaultInstance().createValidator(flavour, false)) {
            ValidationResult result = validator.validate(parser);
            if (result.isCompliant()) {
                return "PASS";
            }
            TreeSet<String> rules = new TreeSet<>();
            for (TestAssertion assertion : result.getTestAssertions()) {
                rules.add(assertion.getRuleId().getClause() + "-" + assertion.getRuleId().getTestNumber());
            }
            return "FAIL " + String.join(",", rules);
        }
    }
}
