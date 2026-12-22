///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17

import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.DigestMatcherType;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.xades.validation.XMLDocumentValidator;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Which signatures of DSS's XAdES test files DSS verifies, offline and with no detached content, for
 * `just dss-xades` to compare with rades. Writes one line per signature, `file value verified
 * references`: the file relative to the directory, the signature value in Base64, and whether the
 * value and every reference given verify.
 */
public class CorpusXades {
    public static void main(String[] args) throws Exception {
        Path corpus = Path.of(args[0], "dss-xades/src/test/resources");
        Path out = Path.of(args[1]).toAbsolutePath();
        List<Path> files;
        try (Stream<Path> walked = Files.walk(corpus)) {
            files = walked.filter(Files::isRegularFile).sorted().toList();
        }
        List<String> lines = new ArrayList<>();
        CommonCertificateVerifier verifier = new CommonCertificateVerifier();
        // The default fetches the issuers the certificates name.
        verifier.setAIASource(null);
        for (Path path : files) {
            if (isMarkup(Files.readAllBytes(path))) {
                signatures(path.toFile(), corpus.relativize(path).toString(), verifier, lines);
            }
        }
        Files.createDirectories(out.getParent());
        Files.write(out, lines, StandardCharsets.UTF_8);
    }

    private static boolean isMarkup(byte[] bytes) {
        int at = bytes.length > 3 && bytes[0] == (byte) 0xEF && bytes[1] == (byte) 0xBB ? 3 : 0;
        return bytes.length > at && bytes[at] == '<';
    }

    private static void signatures(File file, String name, CommonCertificateVerifier verifier,
            List<String> lines) {
        List<SignatureWrapper> signatures;
        try {
            XMLDocumentValidator validator = new XMLDocumentValidator(new FileDocument(file));
            validator.setCertificateVerifier(verifier);
            signatures = validator.validateDocument().getDiagnosticData().getSignatures();
        } catch (Exception e) {
            System.out.println("not validated by DSS: " + name);
            return;
        }
        for (SignatureWrapper signature : signatures) {
            byte[] value = signature.getSignatureValue();
            if (value == null) {
                continue;
            }
            lines.add(String.join("\t", name, Base64.getEncoder().encodeToString(value),
                    Boolean.toString(verified(signature)), references(signature)));
        }
    }

    /** A manifest member DSS did not find only warns. */
    private static boolean verified(SignatureWrapper signature) {
        return signature.isSignatureIntact() && signature.getDigestMatchers().stream()
                .allMatch(m -> m.isDataFound() ? m.isDataIntact()
                        : m.getType() == DigestMatcherType.MANIFEST_ENTRY);
    }

    private static String references(SignatureWrapper signature) {
        return "value " + (signature.isSignatureIntact() ? "intact" : "not intact") + "; "
                + signature.getDigestMatchers().stream().map(CorpusXades::reference)
                        .collect(Collectors.joining(", "));
    }

    private static String reference(XmlDigestMatcher matcher) {
        String state = !matcher.isDataFound() ? "not found"
                : matcher.isDataIntact() ? "intact" : "not intact";
        return matcher.getType() + " " + state;
    }
}
