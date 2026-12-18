import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.Policy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;

/** The FacturaE recipe of `tests/dss_xades_facturae.rs`: enveloped alone, inclusive C14N 1.0 everywhere, a signed KeyInfo. */
class XadesFacturae {
    static final String POLICY =
            "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf";

    static List<Case> cases(Path dir) throws Exception {
        Policy policy = new Policy();
        policy.setId(POLICY);
        policy.setDigestAlgorithm(DigestAlgorithm.SHA1);
        policy.setDigestValue(Base64.getDecoder().decode("Ohixl6upD6av8N7pEvDABhEL6hM="));
        Doc invoice = new Doc("invoice-3.2.2.xml", Files.readAllBytes(dir.resolve("invoice-3.2.2.xml")), MimeTypeEnum.XML, false);
        return List.of(new Case("facturae-3.2.2", SignaturePackaging.ENVELOPED, List.of(invoice), SignatureAlgorithm.RSA_SHA256,
                CompareXades.C14N10, List.of(), policy, "alone", CompareXades.C14N10, false, false, null));
    }
}
