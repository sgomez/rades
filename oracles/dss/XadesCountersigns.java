import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import eu.europa.esig.dss.xades.signature.XAdESCounterSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import eu.europa.esig.dss.xml.utils.DomUtils;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.w3c.dom.Element;

/**
 * The countersignature cases of `CompareXades`: DSS countersigns the last signature of the same input, three hours
 * later, as `tests/dss_xades_countersign.rs` does; it has no detached countersignature.
 */
class XadesCountersigns {
    /** A regular expression over `<case>: <field>`, to the reason rades and DSS may differ there. */
    static final Map<String, String> EXPECTED = Map.of(
            "(enveloped-open-countersign|enveloped-open-countersign-c14n10|autofirma-countersigned-rsa-countersign"
                    + "|dss-countersigned-countersign): #\\d+ ds:Signature\\[1\\]/ds:SignedInfo\\[1\\]/ds:Reference\\[1\\]/ds:DigestValue\\[1\\]",
            "DSS 6.5.1 digests an inclusive canonicalization of the countersigned SignatureValue without the namespaces"
                    + " in scope other than ds; its own countersignature fails its own validation (HASH_FAILURE)",
            "(autofirma-enveloping-rsa-countersign: #1|autofirma-countersigned-rsa-countersign: #[12]) ds:Signature\\[1\\]"
                    + "(/.*/(ds:Signature|xades:QualifyingProperties)\\[1\\])?",
            "AutoFirma declares ds again inside its own signatures; DSS serializes the document again without it, rades"
                    + " keeps the input's bytes (ADR-0004)");

    /** The reason `field`, as `<case>: <field>`, may differ, from `expected` or these cases' own; null for none. */
    static String reason(Map<String, String> expected, String field) {
        return Stream.concat(expected.entrySet().stream(), EXPECTED.entrySet().stream())
                .filter(e -> field.matches(e.getKey())).map(Map.Entry::getValue).findFirst().orElse(null);
    }

    static List<Case> cases(Path dir) throws Exception {
        SignatureAlgorithm ecdsa = SignatureAlgorithm.ECDSA_SHA256;
        Object[][] countersigned = {
            {"enveloped-open-countersign", "enveloped-open.xml", CompareXades.C14N11, ecdsa},
            {"enveloped-open-countersign-exclusive", "enveloped-open.xml", CompareXades.EXCLUSIVE, ecdsa},
            {"enveloped-open-countersign-c14n10", "enveloped-open.xml", CompareXades.C14N10, ecdsa},
            {"enveloped-open-countersign-nested", "enveloped-open-countersign-exclusive.xml", CompareXades.EXCLUSIVE,
                    SignatureAlgorithm.RSA_SHA384},
            {"enveloping-rsa-sha256-countersign", "enveloping-rsa-sha256.xml", CompareXades.EXCLUSIVE, ecdsa},
            {"autofirma-enveloping-rsa-countersign", "../autofirma/xades-enveloping-rsa.xml", CompareXades.C14N11, ecdsa},
            {"autofirma-countersigned-rsa-countersign", "../autofirma/xades-countersigned-rsa.xml", CompareXades.C14N11,
                    ecdsa},
            {"dss-enveloping-rsa-countersign", "../xades-foreign/dss-enveloping-rsa.xml", CompareXades.C14N11, ecdsa},
            {"dss-countersigned-countersign", "../xades-foreign/dss-countersigned.xml", CompareXades.C14N11, ecdsa},
        };
        List<Case> cases = new ArrayList<>();
        for (Object[] e : countersigned) {
            byte[] input = Files.readAllBytes(dir.resolve((String) e[1]));
            cases.add(new Case((String) e[0], SignaturePackaging.ENVELOPED,
                    List.of(new Doc((String) e[1], input, MimeTypeEnum.XML, false)), (SignatureAlgorithm) e[3],
                    CompareXades.EXCLUSIVE, "countersign", (String) e[2]));
        }
        return cases;
    }

    static byte[] sign(XAdESService service, XAdESCounterSignatureParameters parameters, DSSDocument document, Case c,
            Pkcs12SignatureToken token, DSSPrivateKeyEntry key) {
        List<Element> all = XadesFields.signatures(DomUtils.buildDOM(document));
        parameters.setSignatureIdToCounterSign(all.get(all.size() - 1).getAttribute("Id"));
        parameters.setCounterSignatureCanonicalizationMethod(c.contentC14n());
        ToBeSigned data = service.getDataToBeCounterSigned(document, parameters);
        return DSSUtils.toByteArray(service.counterSignSignature(document, parameters, token.sign(data, c.algorithm(), key)));
    }
}
