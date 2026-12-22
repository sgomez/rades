import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.XAdESTimestampParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.encoders.Hex;

/**
 * A B-B signature rades time-stamped in `tests/integration/dss_xades_bt.rs`, which DSS extends to B-T with the same `tokens` of
 * `tests/tsa`, named without `bt-xades-`: several of them cover the same digest.
 */
record XadesExtension(String name, String input, String c14n, List<String> detached, List<String> tokens) {
    private static final String EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
    private static final String C14N10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

    /** The B-T cases DSS can make the same: it time-stamps every signature, and no countersignature. */
    static final List<XadesExtension> CASES = List.of(
            extension("enveloping", "xades/enveloping-rsa-sha256.xml", EXCLUSIVE),
            extension("enveloping-c14n10", "xades/enveloping-rsa-sha256.xml", C14N10),
            extension("enveloped", "xades/enveloped-open.xml", EXCLUSIVE),
            new XadesExtension("bt-detached-digest", "xades/detached-digest.xml", EXCLUSIVE,
                    List.of("xades/hello.txt"), List.of("detached-digest")),
            extension("enveloped-latin2", "xades/enveloped-latin2.xml", EXCLUSIVE),
            extension("enveloped-latin9", "xades/enveloped-latin9.xml", EXCLUSIVE),
            extension("enveloped-windows1252", "xades/enveloped-windows1252.xml", EXCLUSIVE),
            extension("place-roles", "xades/enveloping-place-roles.xml", EXCLUSIVE),
            extension("enveloping-individual-time-stamp", "xades/enveloping-individual-time-stamp.xml", EXCLUSIVE),
            extension("enveloping-individual-all-time-stamps", "xades/enveloping-individual-all-time-stamps.xml",
                    EXCLUSIVE),
            new XadesExtension("bt-cosign", "xades/enveloped-open-cosign.xml", EXCLUSIVE, List.of(),
                    List.of("cosign-first", "cosign-second")),
            extension("autofirma-enveloping-rsa", "autofirma/xades-enveloping-rsa.xml", EXCLUSIVE),
            extension("autofirma-enveloped-rsa-sha512", "autofirma/xades-enveloped-rsa-sha512.xml", EXCLUSIVE),
            extension("autofirma-enveloped-rsa-age", "autofirma/xades-enveloped-rsa-age.xml", EXCLUSIVE),
            extension("autofirma-detached-rsa", "autofirma/xades-detached-rsa.xml", EXCLUSIVE),
            new XadesExtension("bt-autofirma-externally-detached-rsa", "autofirma/xades-externally-detached-rsa.xml",
                    EXCLUSIVE, List.of("pki/content.txt"), List.of("autofirma-externally-detached-rsa")),
            extension("dss-enveloped-ecdsa", "xades-foreign/dss-enveloped-ecdsa.xml", EXCLUSIVE),
            extension("dss-enveloping-rsa", "xades-foreign/dss-enveloping-rsa.xml", EXCLUSIVE));

    /** The case `bt-<name>`, stamped by the token `bt-xades-<name>`. */
    private static XadesExtension extension(String name, String input, String c14n) {
        return new XadesExtension("bt-" + name, input, c14n, List.of(), List.of(name));
    }

    /** DSS extends the B-B file `input`, under `tests/`, to B-T; `detached` are its contents, under `tests/`. */
    byte[] extend(Path tests) throws Exception {
        XAdESSignatureParameters parameters = new XAdESSignatureParameters();
        parameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_T);
        parameters.setSignatureTimestampParameters(new XAdESTimestampParameters(DigestAlgorithm.SHA256, c14n));
        List<DSSDocument> contents = new java.util.ArrayList<>();
        for (String file : detached) {
            contents.add(new InMemoryDocument(Files.readAllBytes(tests.resolve(file)), Path.of(file).getFileName().toString()));
        }
        if (!contents.isEmpty()) {
            parameters.setDetachedContents(contents);
        }
        XAdESService service = new XAdESService(new CommonCertificateVerifier());
        service.setTspSource(recorded(tests.resolve("tsa"), tokens));
        DSSDocument document = new InMemoryDocument(Files.readAllBytes(tests.resolve(input)));
        return DSSUtils.toByteArray(service.extendDocument(document, parameters));
    }

    /** Answers each request with the token of `tests/tsa` over the same digest. */
    private static TSPSource recorded(Path responses, List<String> names) throws Exception {
        Map<String, byte[]> tokens = new HashMap<>();
        for (String name : names) {
            Path file = responses.resolve("bt-xades-" + name + ".tsr");
            TimeStampToken token = new TimeStampResponse(Files.readAllBytes(file)).getTimeStampToken();
            tokens.put(Hex.toHexString(token.getTimeStampInfo().getMessageImprintDigest()), token.getEncoded());
        }
        return (algorithm, digest) -> {
            byte[] token = tokens.get(Hex.toHexString(digest));
            if (token == null) {
                throw new IllegalStateException("no recorded token over " + Hex.toHexString(digest));
            }
            return new TimestampBinary(token);
        };
    }
}
