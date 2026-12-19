import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignaturePolicyStore;
import eu.europa.esig.dss.model.SpDocSpecification;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.xades.signature.XAdESService;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * A signature rades gave a `SignaturePolicyStore` in `tests/integration/dss_xades_policy_store.rs`, to which DSS adds the same store.
 * DSS adds it to every signature with the policy, so the co-signature and the countersignature, whose signers share one,
 * are not compared; and it refuses a document whose SHA-1 digest it computes, so the AGE ones carry a local URI only.
 */
record XadesPolicyStores(String name, String input, boolean localUri) {
    private static final String SPECIFICATION = "urn:oid:1.2.3.4.5.6";
    private static final String LOCAL_URI = "file:///policy.txt";

    static final List<XadesPolicyStores> CASES = List.of(
            new XadesPolicyStores("policy-store", "xades/policy-store-base.xml", false),
            new XadesPolicyStores("policy-store-uri", "xades/policy-store-base.xml", true),
            new XadesPolicyStores("policy-store-age", "xades/age-enveloped-open.xml", true));

    /** DSS adds the store to the signature `input`, under `tests/`. */
    byte[] add(Path tests) throws Exception {
        SignaturePolicyStore store = new SignaturePolicyStore();
        SpDocSpecification specification = new SpDocSpecification();
        specification.setId(SPECIFICATION);
        store.setSpDocSpecification(specification);
        if (localUri) {
            store.setSigPolDocLocalURI(LOCAL_URI);
        } else {
            store.setSignaturePolicyContent(new InMemoryDocument(Files.readAllBytes(tests.resolve("xades/hello.txt"))));
        }
        DSSDocument document = new InMemoryDocument(Files.readAllBytes(tests.resolve(input)));
        return DSSUtils.toByteArray(new XAdESService(new CommonCertificateVerifier()).addSignaturePolicyStore(document, store));
    }
}
