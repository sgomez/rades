import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.ObjectIdentifierQualifier;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.reference.Base64Transform;
import eu.europa.esig.dss.xades.reference.CanonicalizationTransform;
import eu.europa.esig.dss.xades.reference.DSSReference;
import eu.europa.esig.dss.xades.reference.DSSTransform;
import eu.europa.esig.dss.xades.reference.EnvelopedSignatureTransform;
import eu.europa.esig.dss.xades.reference.XPath2FilterEnvelopedSignatureTransform;
import eu.europa.esig.dss.xades.signature.XAdESCounterSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import eu.europa.esig.dss.xml.utils.DomUtils;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.w3c.dom.Element;

/** DSS signs a case of the trial; and writes the cases of the self-test. */
class XadesSigner extends XadesCases {
    static final String TSA_CONFIG = """
            signer_digest = sha256
            default_policy = 1.2.3.4.1
            digests = sha256, sha384, sha512
            accuracy = secs:1
            ordering = no
            tsa_name = yes
            ess_cert_id_alg = sha256
            """;
    static final Map<String, CommitmentTypeEnum> COMMITMENTS = Map.of(
            "proof-of-origin", CommitmentTypeEnum.ProofOfOrigin,
            "proof-of-receipt", CommitmentTypeEnum.ProofOfReceipt,
            "proof-of-delivery", CommitmentTypeEnum.ProofOfDelivery,
            "proof-of-sender", CommitmentTypeEnum.ProofOfSender,
            "proof-of-approval", CommitmentTypeEnum.ProofOfApproval,
            "proof-of-creation", CommitmentTypeEnum.ProofOfCreation);

    static TSPSource tsa(Path pki) throws Exception {
        Path work = Files.createTempDirectory("xades-tsa");
        Path serial = work.resolve("tsa.serial");
        Files.writeString(serial, "01\n");
        Files.writeString(work.resolve("tsa.cnf"), "[tsa]\nserial = " + serial + "\n" + TSA_CONFIG);
        return (algorithm, digest) -> {
            try {
                TimeStampRequestGenerator generator = new TimeStampRequestGenerator();
                generator.setCertReq(true);
                TimeStampRequest request = generator.generate(new ASN1ObjectIdentifier(algorithm.getOid()), digest,
                        BigInteger.valueOf(System.nanoTime()));
                Files.write(work.resolve("tsa.tsq"), request.getEncoded());
                Process process = new ProcessBuilder("openssl", "ts", "-reply", "-section", "tsa",
                        "-config", work.resolve("tsa.cnf").toString(), "-queryfile", work.resolve("tsa.tsq").toString(),
                        "-signer", pki.resolve("tsa.crt").toString(), "-inkey", pki.resolve("tsa.key").toString(),
                        "-out", work.resolve("tsa.tsr").toString()).redirectErrorStream(true).start();
                String output = new String(process.getInputStream().readAllBytes());
                if (process.waitFor() != 0) {
                    throw new IllegalStateException("openssl ts: " + output);
                }
                TimeStampResponse response = new TimeStampResponse(Files.readAllBytes(work.resolve("tsa.tsr")));
                response.validate(request);
                return new TimestampBinary(response.getTimeStampToken().getEncoded());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
    }

    static String byId(String id) {
        return "//*[@*[(local-name()='id' or local-name()='Id') and (namespace-uri()='' or namespace-uri()='http://www.w3.org/XML/1998/namespace')]='"
                + id + "']";
    }

    /** DSS's signature of the case, with `Id` values derived from `idSeed`. */
    static byte[] sign(Path pki, Path dir, Map<String, Case> cases, Case c, String idSeed, TSPSource tsa) throws Exception {
        for (String option : c.options().keySet()) {
            if (!Set.of("enveloped-form", "chain", "keyinfo-signed", "policy", "policy-hash", "commitment", "role", "place",
                    "content-time-stamp", "cosign-of", "countersign-of", "augment-of", "parent", "target").contains(option)) {
                throw new NotComparable("unknown option " + option);
            }
        }
        Map<String, String> o = c.options();
        if (o.containsKey("cosign-of") && !c.packaging().equals("enveloped") && !c.packaging().equals("internally-detached")) {
            throw new NotComparable(c.packaging()
                    + " co-signature: rades wraps both signatures in a new root, which DSS cannot do");
        }
        DigestAlgorithm digest = DigestAlgorithm.forName(c.digest().replace("-", ""));
        EncryptionAlgorithm encryption = switch (c.signer()) {
            case "rsa" -> EncryptionAlgorithm.RSA;
            case "rsa-pss" -> EncryptionAlgorithm.RSASSA_PSS;
            case "ecdsa" -> EncryptionAlgorithm.ECDSA;
            default -> throw new NotComparable("unknown signer " + c.signer());
        };
        SignatureAlgorithm algorithm = SignatureAlgorithm.getAlgorithm(encryption, digest);
        Path store = pki.resolve(c.signer().equals("ecdsa") ? "signer-ecdsa.p12" : "signer-rsa.p12");
        XAdESService service = new XAdESService(new CommonCertificateVerifier());
        service.setTspSource(tsa);
        byte[] input = input(dir, c);
        DSSDocument document = input == null ? null : new InMemoryDocument(input, c.input().endsWith(".bin") ? c.input() : c.name() + ".xml");
        if (document != null && c.input().endsWith(".bin")) {
            document.setMimeType(eu.europa.esig.dss.enumerations.MimeTypeEnum.BINARY);
        }
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(store.toFile(), new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            boolean counter = o.containsKey("countersign-of");
            XAdESSignatureParameters p = counter ? new XAdESCounterSignatureParameters() : new XAdESSignatureParameters();
            p.setSignatureLevel(c.level().equals("T") ? SignatureLevel.XAdES_BASELINE_T : SignatureLevel.XAdES_BASELINE_B);
            p.setSigningCertificate(key.getCertificate());
            CertificateToken intermediate = DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile());
            p.setCertificateChain(o.containsKey("chain") ? List.of(key.getCertificate(), intermediate) : List.of(key.getCertificate()));
            p.bLevel().setTrustAnchorBPPolicy(false);
            p.bLevel().setSigningDate(new Date(c.time() * 1000));
            p.setDigestAlgorithm(digest);
            p.setEncryptionAlgorithm(encryption);
            p.setSigningCertificateDigestMethod(digest);
            p.setSignedInfoCanonicalizationMethod(c.c14n());
            p.setSignedPropertiesCanonicalizationMethod("http://www.w3.org/2001/10/xml-exc-c14n#");
            p.setKeyInfoCanonicalizationMethod("http://www.w3.org/2001/10/xml-exc-c14n#");
            p.setSignKeyInfo(o.containsKey("keyinfo-signed"));
            p.getSignatureTimestampParameters().setDigestAlgorithm(digest);
            p.getSignatureTimestampParameters().setCanonicalizationMethod("http://www.w3.org/2001/10/xml-exc-c14n#");
            p.getContentTimestampParameters().setDigestAlgorithm(digest);
            p.getContentTimestampParameters().setCanonicalizationMethod("http://www.w3.org/2001/10/xml-exc-c14n#");
            p.getContext().setDeterministicId("id-" + idSeed + "-" + c.name());
            if (o.containsKey("policy")) {
                Policy policy = new Policy();
                policy.setId("urn:oid:" + o.get("policy"));
                policy.setQualifier(ObjectIdentifierQualifier.OID_AS_URN);
                policy.setDigestAlgorithm(DigestAlgorithm.SHA256);
                policy.setDigestValue(Base64.getDecoder().decode(o.getOrDefault("policy-hash", "")));
                p.bLevel().setSignaturePolicy(policy);
            }
            if (o.containsKey("commitment")) {
                CommitmentTypeEnum commitment = COMMITMENTS.get(o.get("commitment"));
                if (commitment == null) {
                    throw new NotComparable("unknown commitment " + o.get("commitment"));
                }
                p.bLevel().setCommitmentTypeIndications(List.of(commitment));
            }
            if (o.containsKey("role")) {
                p.bLevel().setClaimedSignerRoles(List.of(o.get("role")));
            }
            if (o.containsKey("place")) {
                String[] place = o.get("place").split("/", 2);
                SignerLocation location = new SignerLocation();
                location.setLocality(place[0]);
                if (place.length == 2) {
                    location.setCountry(place[1]);
                }
                p.bLevel().setSignerLocation(location);
            }
            if (o.containsKey("parent")) {
                p.setXPathLocationString(byId(o.get("parent")));
            }

            if (o.containsKey("augment-of")) {
                p.setSignatureLevel(SignatureLevel.XAdES_BASELINE_T);
                List<Path> files = detached(dir, cases, c);
                if (!files.isEmpty()) {
                    p.setDetachedContents(detachedDocuments(files, input));
                }
                return DSSUtils.toByteArray(service.extendDocument(document, p));
            }
            if (counter) {
                XAdESCounterSignatureParameters cp = (XAdESCounterSignatureParameters) p;
                List<Element> all = elements(DomUtils.buildDOM(input), DS, "Signature");
                cp.setSignatureIdToCounterSign(all.get(all.size() - 1).getAttribute("Id"));
                cp.setCounterSignatureCanonicalizationMethod(c.c14n());
                ToBeSigned data = service.getDataToBeCounterSigned(document, cp);
                return DSSUtils.toByteArray(service.counterSignSignature(document, cp, token.sign(data, algorithm, key)));
            }

            List<DSSDocument> documents;
            List<DSSReference> references = new ArrayList<>();
            String refId = "r-" + idSeed + "-" + c.name() + "-";
            switch (c.packaging()) {
                case "enveloped", "internally-detached" -> {
                    p.setSignaturePackaging(SignaturePackaging.ENVELOPED);
                    documents = List.of(document);
                    DSSReference r = reference(refId + 1, document, digest);
                    if (o.containsKey("target")) {
                        r.setUri("#" + o.get("target"));
                        r.setTransforms(List.of(new CanonicalizationTransform(p.getXmldsigNamespace(), c.c14n())));
                    } else {
                        r.setUri("");
                        DSSTransform form = switch (o.getOrDefault("enveloped-form", "alone")) {
                            case "alone" -> new EnvelopedSignatureTransform(p.getXmldsigNamespace());
                            case "open" -> new XPath2FilterEnvelopedSignatureTransform(p.getXmldsigNamespace());
                            default -> throw new NotComparable("unknown enveloped-form " + o.get("enveloped-form"));
                        };
                        r.setTransforms(List.of(form, new CanonicalizationTransform(p.getXmldsigNamespace(), c.c14n())));
                    }
                    references.add(r);
                }
                case "enveloping" -> {
                    p.setSignaturePackaging(SignaturePackaging.ENVELOPING);
                    documents = List.of(document);
                    DSSReference r = reference(refId + 1, document, digest);
                    r.setUri("#o-" + idSeed + "-" + c.name());
                    r.setType("http://www.w3.org/2000/09/xmldsig#Object");
                    if (c.input().endsWith(".xml")) {
                        p.setEmbedXML(true);
                        r.setTransforms(List.of(new CanonicalizationTransform(p.getXmldsigNamespace(), c.c14n())));
                    } else {
                        r.setTransforms(List.of(new Base64Transform(p.getXmldsigNamespace())));
                    }
                    references.add(r);
                }
                case "detached" -> {
                    p.setSignaturePackaging(SignaturePackaging.DETACHED);
                    Path ours = dir.resolve(c.name() + ".xml");
                    documents = detachedDocuments(detached(dir, cases, c), Files.exists(ours) ? Files.readAllBytes(ours) : null);
                    for (int i = 0; i < documents.size(); i++) {
                        DSSReference r = reference(refId + (i + 1), documents.get(i), digest);
                        r.setUri(documents.get(i).getName());
                        references.add(r);
                    }
                }
                default -> throw new NotComparable("unknown packaging " + c.packaging());
            }
            p.setReferences(references);
            if (o.containsKey("content-time-stamp")) {
                p.setContentTimestamps(List.of(service.getContentTimestamp(documents, p)));
            }
            ToBeSigned data = service.getDataToSign(documents, p);
            return DSSUtils.toByteArray(service.signDocument(documents, p, token.sign(data, algorithm, key)));
        }
    }

    static DSSReference reference(String id, DSSDocument contents, DigestAlgorithm digest) {
        DSSReference r = new DSSReference();
        r.setId(id);
        r.setContents(contents);
        r.setDigestMethodAlgorithm(digest);
        return r;
    }

    static final String C14N11 = "http://www.w3.org/2006/12/xml-c14n11";
    static final String EXC = "http://www.w3.org/2001/10/xml-exc-c14n#";

    /** Writes a case directory whose "rades" signatures DSS makes, with `Id` values of their own. */
    static void makeCases(Path pki, Path dir) throws Exception {
        Files.createDirectories(dir);
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<doc xmlns=\"urn:rades:test\">\n"
                + "  <data id=\"d1\">hello</data>\n  <signatures id=\"s1\"></signatures>\n</doc>\n";
        Files.writeString(dir.resolve("doc.input.xml"), xml);
        Files.write(dir.resolve("blob.input.bin"), "binary content\u0000\u0001".getBytes(StandardCharsets.UTF_8));
        Files.writeString(dir.resolve("detached.detached-1.txt"), "first detached file\n");
        Files.writeString(dir.resolve("detached.detached-2.txt"), "second detached file\n");
        long now = System.currentTimeMillis() / 1000 - 120;
        String hash = Base64.getEncoder().encodeToString(DSSUtils.digest(DigestAlgorithm.SHA256, "rades test policy".getBytes()));
        List<String> lines = List.of(
                "enveloped-alone\tenveloped\tB\trsa\tSHA-256\t" + C14N11 + "\t" + now + "\tdoc.input.xml\tenveloped-form=alone",
                "enveloped-open\tenveloped\tB\tecdsa\tSHA-384\t" + C14N11 + "\t" + now + "\tdoc.input.xml\tenveloped-form=open,chain,keyinfo-signed,"
                        + "policy=1.2.3.4.5.6,policy-hash=" + hash + ",commitment=proof-of-origin,role=tester,place=Madrid/ES",
                "enveloping-bin\tenveloping\tB\trsa-pss\tSHA-512\t" + EXC + "\t" + now + "\tblob.input.bin\tchain",
                "enveloping-xml\tenveloping\tB\trsa\tSHA-256\t" + EXC + "\t" + now + "\tdoc.input.xml\t-",
                "detached\tdetached\tB\tecdsa\tSHA-256\t" + EXC + "\t" + now + "\t-\t-",
                "internal\tinternally-detached\tB\tecdsa\tSHA-256\t" + C14N11 + "\t" + now + "\tdoc.input.xml\ttarget=d1,parent=s1",
                "t-enveloped\tenveloped\tT\trsa\tSHA-256\t" + EXC + "\t" + now + "\tdoc.input.xml\tenveloped-form=open,content-time-stamp",
                "cosigned\tenveloped\tB\trsa\tSHA-256\t" + C14N11 + "\t" + (now + 1) + "\t-\tenveloped-form=open,cosign-of=enveloped-open",
                "countersigned\tenveloped\tB\tecdsa\tSHA-256\t" + EXC + "\t" + (now + 1) + "\t-\tcountersign-of=enveloped-alone",
                "augmented\tenveloped\tT\trsa\tSHA-256\t" + EXC + "\t" + now + "\t-\taugment-of=enveloped-alone",
                "cosigned-enveloping\tenveloping\tB\trsa\tSHA-256\t" + EXC + "\t" + (now + 1) + "\t-\tcosign-of=enveloping-xml");
        List<String> all = new ArrayList<>();
        all.add("name\tpackaging\tlevel\tsigner\tdigest\tc14n\ttime\tinput\toptions");
        all.addAll(lines);
        Files.write(dir.resolve("cases.tsv"), all);
        Map<String, Case> cases = cases(dir);
        TSPSource tsa = tsa(pki);
        for (Case c : cases.values()) {
            try {
                Files.write(dir.resolve(c.name() + ".xml"), sign(pki, dir, cases, c, "self", tsa));
            } catch (NotComparable e) {
                System.out.println("selftest: DSS cannot make " + c.name() + ": " + e.getMessage());
            }
        }
    }
}
