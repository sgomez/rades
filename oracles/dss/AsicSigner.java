import eu.europa.esig.dss.asic.cades.ASiCWithCAdESSignatureParameters;
import eu.europa.esig.dss.asic.cades.signature.ASiCWithCAdESService;
import eu.europa.esig.dss.asic.common.ASiCContent;
import eu.europa.esig.dss.asic.common.ZipUtils;
import eu.europa.esig.dss.asic.xades.ASiCWithXAdESSignatureParameters;
import eu.europa.esig.dss.asic.xades.extract.ASiCWithXAdESContainerExtractor;
import eu.europa.esig.dss.asic.xades.signature.ASiCWithXAdESService;
import eu.europa.esig.dss.enumerations.ASiCContainerType;
import eu.europa.esig.dss.enumerations.CommitmentType;
import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.MimeType;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import eu.europa.esig.dss.xades.XAdESTimestampParameters;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.bouncycastle.util.encoders.Hex;

/** Builds a case of `cases.tsv` with DSS. */
class AsicSigner {
    /**
     * What DSS cannot read from the case: the time stamp authority, how its tokens are made, the content time stamps
     * to embed (null to have DSS ask the authority) and the canonicalization of `SignedInfo` (null for DSS' default).
     */
    record Hints(TSPSource tsa, DigestAlgorithm stampDigest, String stampC14n, List<TimestampToken> contentStamps,
            String c14n) {}

    /** Hints that answer each request with the token over the same imprint in `stamps`, from rades' container. */
    static Hints recorded(AsicFields.Stamps stamps, List<TimestampToken> contentStamps, String c14n) {
        Map<String, byte[]> tokens = stamps.byImprint();
        TSPSource tsa = (algorithm, digest) -> {
            byte[] token = tokens.get(Hex.toHexString(digest));
            if (token == null) {
                throw new IllegalStateException("rades' container has no time stamp over " + Hex.toHexString(digest));
            }
            return new TimestampBinary(token);
        };
        return new Hints(tsa, stamps.digest(), stamps.c14n(), contentStamps, c14n);
    }

    static byte[] build(Path pki, Path dir, AsicCase c, Hints hints) throws Exception {
        Path start = c.start(dir);
        List<DSSDocument> data = new ArrayList<>();
        for (AsicData d : c.data()) {
            data.add(new InMemoryDocument(Files.readAllBytes(dir.resolve(d.file())), d.name(), mimeType(d.mimeType())));
        }
        List<DSSDocument> toSign = data;
        if (start != null) {
            DSSDocument container = new FileDocument(start.toFile());
            toSign = List.of(c.options().containsKey("add-data") ? withData(container, data, c.time()) : container);
        }
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(pki.resolve(c.keyFile()).toFile(),
                new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            DigestAlgorithm digest = DigestAlgorithm.forName(c.digest().replace("-", ""));
            ASiCContainerType type = c.form().equals("S") ? ASiCContainerType.ASiC_S : ASiCContainerType.ASiC_E;
            SignatureLevel level = SignatureLevel.valueByName(c.format() + "-BASELINE-" + c.level());
            if (c.cades()) {
                ASiCWithCAdESSignatureParameters p = new ASiCWithCAdESSignatureParameters();
                p.aSiC().setContainerType(type);
                common(p, c, key, level, digest);
                p.setCertificateChain(key.getCertificate(), DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile()));
                if (hints.stampDigest() != null) {
                    p.getSignatureTimestampParameters().setDigestAlgorithm(hints.stampDigest());
                }
                ASiCWithCAdESService service = new ASiCWithCAdESService(new CommonCertificateVerifier());
                service.setTspSource(hints.tsa());
                if (c.augments()) {
                    return DSSUtils.toByteArray(service.extendDocument(toSign.get(0), p));
                }
                if (c.options().containsKey("content-time-stamp")) {
                    p.setContentTimestamps(hints.contentStamps() != null ? hints.contentStamps()
                            : List.of(service.getContentTimestamp(toSign, p)));
                }
                ToBeSigned tbs = service.getDataToSign(toSign, p);
                return DSSUtils.toByteArray(service.signDocument(toSign, p, token.sign(tbs, p.getSignatureAlgorithm(), key)));
            }
            ASiCWithXAdESSignatureParameters p = new ASiCWithXAdESSignatureParameters();
            p.aSiC().setContainerType(type);
            common(p, c, key, level, digest);
            p.setSigningCertificateDigestMethod(digest);
            if (hints.c14n() != null) {
                p.setSignedInfoCanonicalizationMethod(hints.c14n());
                p.setSignedPropertiesCanonicalizationMethod(hints.c14n());
            }
            if (hints.stampDigest() != null) {
                p.setSignatureTimestampParameters(new XAdESTimestampParameters(hints.stampDigest(), hints.stampC14n()));
            }
            ASiCWithXAdESService service = new ASiCWithXAdESService(new CommonCertificateVerifier());
            service.setTspSource(hints.tsa());
            if (c.augments()) {
                return DSSUtils.toByteArray(service.extendDocument(toSign.get(0), p));
            }
            if (c.options().containsKey("content-time-stamp")) {
                p.setContentTimestamps(hints.contentStamps() != null ? hints.contentStamps()
                        : List.of(service.getContentTimestamp(toSign, p)));
            }
            ToBeSigned tbs = service.getDataToSign(toSign, p);
            return DSSUtils.toByteArray(service.signDocument(toSign, p, token.sign(tbs, p.getSignatureAlgorithm(), key)));
        }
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

    private static void common(AbstractSignatureParameters<?> p, AsicCase c, DSSPrivateKeyEntry key, SignatureLevel level,
            DigestAlgorithm digest) {
        p.setSignatureLevel(level);
        p.setSigningCertificate(key.getCertificate());
        p.setDigestAlgorithm(digest);
        p.setEncryptionAlgorithm(c.pss() ? EncryptionAlgorithm.RSASSA_PSS : key.getEncryptionAlgorithm());
        p.bLevel().setSigningDate(new Date(c.time() * 1000));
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
        if (c.option("role") != null) {
            p.bLevel().setClaimedSignerRoles(c.options().get("role"));
        }
        if (c.option("place") != null) {
            String[] place = c.option("place").split("/", 2);
            SignerLocation location = new SignerLocation();
            location.setLocality(place[0]);
            location.setCountry(place[1]);
            p.bLevel().setSignerLocation(location);
        }
        if (c.option("policy") != null) {
            Policy policy = new Policy();
            policy.setId(c.cades() ? c.option("policy") : "urn:oid:" + c.option("policy"));
            policy.setDigestAlgorithm(DigestAlgorithm.SHA256);
            policy.setDigestValue(Base64.getDecoder().decode(c.option("policy-hash")));
            p.bLevel().setSignaturePolicy(policy);
        }
    }

    /**
     * The container with the data objects it lacks, which DSS then co-signs with the rest: DSS takes either a container
     * or data objects, never both.
     */
    private static DSSDocument withData(DSSDocument container, List<DSSDocument> data, long time) {
        ASiCContent content = new ASiCWithXAdESContainerExtractor(container).extract();
        List<String> names = DSSUtils.getDocumentNames(content.getSignedDocuments());
        for (DSSDocument d : data) {
            if (!names.contains(d.getName())) {
                content.getSignedDocuments().add(d);
            }
        }
        return ZipUtils.getInstance().createZipArchive(content, new Date(time * 1000));
    }
}
