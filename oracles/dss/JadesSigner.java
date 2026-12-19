import eu.europa.esig.dss.enumerations.CommitmentType;
import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.JWSSerializationType;
import eu.europa.esig.dss.enumerations.MimeType;
import eu.europa.esig.dss.enumerations.SigDMechanism;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.jades.JAdESSigningTimeType;
import eu.europa.esig.dss.jades.JAdESTimestampParameters;
import eu.europa.esig.dss.jades.signature.JAdESCounterSignatureParameters;
import eu.europa.esig.dss.jades.signature.JAdESService;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.SignaturePolicyStore;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.model.SpDocSpecification;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.signature.AdvancedSignature;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;

/** DSS signs, co-signs, countersigns or augments a case as rades did (`tests/jades/README.md`). */
class JadesSigner {
    /** The TSA DSS asks, the digest of its signature time stamps, and the content time stamps to embed (null: ask). */
    record Hints(TSPSource tsa, DigestAlgorithm stampDigest, List<TimestampToken> contentStamps) {}

    static byte[] build(Path pki, Path dir, JadesCase c, Hints hints) throws Exception {
        JAdESService service = new JAdESService(new CommonCertificateVerifier());
        service.setTspSource(hints.tsa());
        List<DSSDocument> payload = new ArrayList<>();
        for (JadesPayload p : c.payload()) {
            payload.add(document(Files.readAllBytes(dir.resolve(p.file())), p.name(), p.mimeType()));
        }
        DSSDocument base = c.base() == null ? null : new InMemoryDocument(Files.readAllBytes(dir.resolve(file(dir, c.base()))));
        if (c.has("augment-of")) {
            JAdESSignatureParameters p = new JAdESSignatureParameters();
            p.setSignatureLevel(SignatureLevel.JAdES_BASELINE_T);
            p.setJwsSerializationType(serialization(c));
            p.setBase64UrlEncodedEtsiUComponents(!c.has("etsiu"));
            p.setSignatureTimestampParameters(new JAdESTimestampParameters(hints.stampDigest()));
            if (!payload.isEmpty()) {
                p.setDetachedContents(payload);
            }
            return DSSUtils.toByteArray(service.extendDocument(base, p));
        }
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(pki.resolve(c.keyFile()).toFile(),
                new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            if (c.has("countersign-of")) {
                JAdESCounterSignatureParameters p = new JAdESCounterSignatureParameters();
                common(p, c, key);
                p.setSignaturePackaging(c.detached() ? SignaturePackaging.DETACHED : SignaturePackaging.ENVELOPING);
                p.setSignatureIdToCounterSign(lastSignature(base).getId());
                ToBeSigned data = service.getDataToBeCounterSigned(base, p);
                return DSSUtils.toByteArray(service.counterSignSignature(base, p,
                        token.sign(data, p.getSignatureAlgorithm(), key)));
            }
            JAdESSignatureParameters p = new JAdESSignatureParameters();
            common(p, c, key);
            p.setSignaturePackaging(c.detached() ? SignaturePackaging.DETACHED : SignaturePackaging.ENVELOPING);
            if (c.detached()) {
                p.setSigDMechanism(switch (c.packaging()) {
                    case "detached" -> SigDMechanism.NO_SIG_D;
                    case "object-id-by-uri" -> SigDMechanism.OBJECT_ID_BY_URI;
                    case "object-id-by-uri-hash" -> SigDMechanism.OBJECT_ID_BY_URI_HASH;
                    default -> throw new IllegalArgumentException("unknown packaging " + c.packaging());
                });
            } else if (!c.payload().isEmpty() && !c.payload().get(0).mimeType().equals("-")) {
                p.setContentType(c.payload().get(0).mimeType());
            }
            if (c.has("content-time-stamp")) {
                p.setContentTimestamps(hints.contentStamps() != null ? hints.contentStamps()
                        : List.of(service.getContentTimestamp(payload, p)));
            }
            List<DSSDocument> toSign = payload;
            if (base != null) {
                toSign = List.of(base);
                if (c.detached()) {
                    p.setDetachedContents(payload);
                }
            }
            ToBeSigned data = service.getDataToSign(toSign, p);
            DSSDocument signed = service.signDocument(toSign, p, token.sign(data, p.getSignatureAlgorithm(), key));
            if (c.has("policy-store")) {
                SignaturePolicyStore store = new SignaturePolicyStore();
                store.setSignaturePolicyContent(new InMemoryDocument(Files.readAllBytes(dir.resolve(c.option("policy-store")))));
                store.setSpDocSpecification(new SpDocSpecification());
                store.getSpDocSpecification().setId(c.option("policy-spec"));
                signed = service.addSignaturePolicyStore(signed, store, !c.has("etsiu"));
            }
            return DSSUtils.toByteArray(signed);
        }
    }

    /** The file of the case `name` in `dir`: `.json`, or `.jws` if only that exists. */
    static String file(Path dir, String name) {
        return Files.exists(dir.resolve(name + ".jws")) ? name + ".jws" : name + ".json";
    }

    private static AdvancedSignature lastSignature(DSSDocument document) {
        List<AdvancedSignature> signatures = SignedDocumentValidator.fromDocument(document).getSignatures();
        return signatures.get(signatures.size() - 1);
    }

    private static JWSSerializationType serialization(JadesCase c) {
        return switch (c.serialization()) {
            case "compact" -> JWSSerializationType.COMPACT_SERIALIZATION;
            case "flattened" -> JWSSerializationType.FLATTENED_JSON_SERIALIZATION;
            case "general" -> JWSSerializationType.JSON_SERIALIZATION;
            default -> throw new IllegalArgumentException("unknown serialization " + c.serialization());
        };
    }

    private static DSSDocument document(byte[] bytes, String name, String mimeType) {
        InMemoryDocument document = new InMemoryDocument(bytes, name);
        document.setMimeType(mimeType.equals("-") ? null : mimeType(mimeType));
        return document;
    }

    /** DSS takes a MIME type it does not know for `application/octet-stream`. */
    private static MimeType mimeType(String name) {
        MimeType known = MimeType.fromMimeTypeString(name);
        if (known.getMimeTypeString().equals(name)) {
            return known;
        }
        return new MimeType() {
            @Override
            public String getMimeTypeString() {
                return name;
            }

            @Override
            public String getExtension() {
                return null;
            }
        };
    }

    private static void common(JAdESSignatureParameters p, JadesCase c, DSSPrivateKeyEntry key) {
        DigestAlgorithm digest = DigestAlgorithm.forName(c.digest().replace("-", ""));
        p.setSignatureLevel(SignatureLevel.JAdES_BASELINE_B);
        p.setJwsSerializationType(serialization(c));
        p.setBase64UrlEncodedPayload(c.b64());
        p.setBase64UrlEncodedEtsiUComponents(!c.has("etsiu"));
        p.setSigningCertificate(key.getCertificate());
        p.setDigestAlgorithm(digest);
        p.setEncryptionAlgorithm(c.pss() ? EncryptionAlgorithm.RSASSA_PSS : key.getEncryptionAlgorithm());
        p.setJadesSigningTimeType(JAdESSigningTimeType.IAT);
        p.bLevel().setSigningDate(new Date(c.time() * 1000));
        p.setIncludeKeyIdentifier(c.has("kid"));
        p.setIncludeSignatureType(c.has("typ"));
        p.setSigningCertificateDigestMethod(c.has("x5t-o")
                ? DigestAlgorithm.forName(c.option("x5t-o").replace("-", "")) : DigestAlgorithm.SHA256);
        String x5c = c.has("x5c") ? c.option("x5c") : "protected";
        p.setIncludeCertificateChain(!x5c.equals("none"));
        if (!x5c.equals("none")) {
            p.setX5CHeaderPlacement(JAdESSignatureParameters.X5CHeaderPlacement.valueOf(x5c.equals("etsiU") ? "etsiU"
                    : x5c + "Header"));
        }
        if (c.has("chain")) {
            p.setCertificateChain(key.getCertificateChain());
        }
        List<CommitmentType> commitments = new ArrayList<>();
        for (String commitment : c.options().getOrDefault("commitment", List.of())) {
            StringBuilder name = new StringBuilder();
            for (String word : commitment.split("-")) {
                name.append(Character.toUpperCase(word.charAt(0))).append(word.substring(1));
            }
            commitments.add(CommitmentTypeEnum.valueOf(name.toString()));
        }
        if (!commitments.isEmpty()) {
            p.bLevel().setCommitmentTypeIndications(commitments);
        }
        if (c.has("role")) {
            p.bLevel().setClaimedSignerRoles(c.options().get("role"));
        }
        if (c.has("place")) {
            String[] place = c.option("place").split("/", 2);
            SignerLocation location = new SignerLocation();
            location.setLocality(place[0]);
            location.setCountry(place[1]);
            p.bLevel().setSignerLocation(location);
        }
        if (c.has("policy")) {
            Policy policy = new Policy();
            policy.setId(c.option("policy"));
            policy.setDigestAlgorithm(DigestAlgorithm.SHA256);
            policy.setDigestValue(Base64.getDecoder().decode(c.option("policy-hash")));
            policy.setSpuri(c.option("policy-uri"));
            p.bLevel().setSignaturePolicy(policy);
        }
    }
}
