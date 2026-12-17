///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17

import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.ObjectIdentifierQualifier;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.CommonCommitmentType;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESCounterSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.function.Consumer;

/** Makes the DSS XAdES signatures rades reads, with the test PKI; run by hand, the output is committed. */
public class GenerateXades {
    /** 2026-11-02T03:04:05Z. */
    private static final long SIGNING_TIME = 1793588645L;
    private static final byte[] XML = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document><text>rades test content</text></document>\n"
            .getBytes(StandardCharsets.UTF_8);

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: GenerateXades <test PKI directory> <output directory>");
            System.exit(2);
        }
        Path pki = Path.of(args[0]);
        Path out = Path.of(args[1]);
        byte[] content = Files.readAllBytes(pki.resolve("content.txt"));
        Files.createDirectories(out);

        byte[] enveloped = sign(pki, "signer-ecdsa", new InMemoryDocument(XML), SignaturePackaging.ENVELOPED, p -> {
            Policy policy = new Policy();
            policy.setId("http://example.org/rades/policy");
            policy.setDigestAlgorithm(DigestAlgorithm.SHA256);
            byte[] hash = new byte[32];
            Arrays.fill(hash, (byte) 0x5a);
            policy.setDigestValue(hash);
            policy.setSpuri("http://example.org/rades/policy.pdf");
            p.bLevel().setSignaturePolicy(policy);
            CommonCommitmentType other = new CommonCommitmentType();
            other.setUri("http://example.org/rades/commitment");
            p.bLevel().setCommitmentTypeIndications(List.of(CommitmentTypeEnum.ProofOfApproval, other));
            SignerLocation location = new SignerLocation();
            location.setLocality("Testville");
            location.setStreetAddress("1 Test Street");
            location.setStateOrProvince("Test Province");
            location.setPostalCode("00000");
            location.setCountry("ES");
            p.bLevel().setSignerLocation(location);
            p.bLevel().setClaimedSignerRoles(List.of("supplier", "tester"));
            p.bLevel().setSignedAssertions(List.of("<assertion xmlns=\"urn:rades:test\">signed</assertion>"));
        });
        Files.write(out.resolve("dss-enveloped-ecdsa.xml"), enveloped);

        byte[] enveloping = sign(pki, "signer-rsa", new InMemoryDocument(content), SignaturePackaging.ENVELOPING, p -> {
            Policy policy = new Policy();
            policy.setId("urn:oid:2.16.724.1.3.1.1.2.1.9");
            policy.setQualifier(ObjectIdentifierQualifier.OID_AS_URN);
            policy.setDigestAlgorithm(DigestAlgorithm.SHA1);
            policy.setDigestValue(java.util.Base64.getDecoder().decode("G7roucf600+f03r/o0bAOQ6WAs0="));
            p.bLevel().setSignaturePolicy(policy);
        });
        Files.write(out.resolve("dss-enveloping-rsa.xml"), enveloping);
        Files.write(out.resolve("dss-countersigned.xml"), countersign(pki, "signer-ecdsa", enveloping));
        System.out.println("wrote " + out);
    }

    private static XAdESSignatureParameters parameters(XAdESSignatureParameters p, DSSPrivateKeyEntry key, Path pki) {
        CertificateToken intermediate = DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile());
        p.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
        p.setSigningCertificate(key.getCertificate());
        p.setCertificateChain(key.getCertificate(), intermediate);
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.bLevel().setSigningDate(new Date(SIGNING_TIME * 1000));
        return p;
    }

    private static byte[] sign(Path pki, String signer, DSSDocument document, SignaturePackaging packaging,
            Consumer<XAdESSignatureParameters> options) throws Exception {
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(
                pki.resolve(signer + ".p12").toFile(), new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            XAdESSignatureParameters p = parameters(new XAdESSignatureParameters(), key, pki);
            p.setSignaturePackaging(packaging);
            options.accept(p);
            XAdESService service = new XAdESService(new CommonCertificateVerifier());
            ToBeSigned data = service.getDataToSign(document, p);
            return DSSUtils.toByteArray(service.signDocument(document, p, token.sign(data, p.getDigestAlgorithm(), key)));
        }
    }

    private static byte[] countersign(Path pki, String signer, byte[] signature) throws Exception {
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(
                pki.resolve(signer + ".p12").toFile(), new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            DSSDocument document = new InMemoryDocument(signature);
            XAdESCounterSignatureParameters p = (XAdESCounterSignatureParameters) parameters(new XAdESCounterSignatureParameters(), key, pki);
            p.setSignatureIdToCounterSign(SignedDocumentValidator.fromDocument(document).getSignatures().get(0).getId());
            XAdESService service = new XAdESService(new CommonCertificateVerifier());
            ToBeSigned data = service.getDataToBeCounterSigned(document, p);
            return DSSUtils.toByteArray(service.counterSignSignature(document, p, token.sign(data, p.getDigestAlgorithm(), key)));
        }
    }
}
