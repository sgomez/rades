import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

/** Checks the JAdES oracle without rades: DSS signs a case directory of its own, which is validated and compared. */
class JadesSelftest {
    private static final long SIGNING_TIME = 1_792_584_000L;

    private static final Map<String, byte[]> FILES = files();

    private static Map<String, byte[]> files() {
        byte[] binary = new byte[256];
        for (int i = 0; i < binary.length; i++) {
            binary[i] = (byte) i;
        }
        return Map.of(
                "hello.txt", "rades JAdES: hello\n".getBytes(StandardCharsets.UTF_8),
                "compact.txt", "rades JAdES compact payload".getBytes(StandardCharsets.UTF_8),
                "notes.json", "{\"note\": \"rades JAdES\"}".getBytes(StandardCharsets.UTF_8),
                "data.bin", binary,
                "policy.txt", "rades JAdES signature policy\n".getBytes(StandardCharsets.UTF_8));
    }

    /** The cases DSS signs, in the order they build on each other: `name serialization level packaging b64 signer digest payload options`. */
    private static String[][] rows() {
        String hello = "hello.txt:text/plain:hello.txt";
        String two = hello + "|data.bin:application/octet-stream:data.bin";
        String policy = "policy=urn:oid:1.2.3.4.5.6,policy-hash=" + Base64.getEncoder().encodeToString(
                DSSUtils.digest(DigestAlgorithm.SHA256, FILES.get("policy.txt")));
        return new String[][] {
            {"compact-rsa", "compact", "B", "attached", "true", "rsa", "SHA-256", hello, "-"},
            {"compact-detached", "compact", "B", "detached", "true", "ecdsa", "SHA-256", "hello.txt:-:hello.txt", "kid,typ"},
            {"compact-unencoded", "compact", "B", "attached", "false", "ecdsa-p384", "SHA-384",
                "compact.txt:text/plain:compact.txt", "-"},
            {"flattened-pss", "flattened", "B", "attached", "true", "rsa-pss", "SHA-384",
                "notes.json:application/json:notes.json", "x5t-o=SHA-512"},
            {"flattened-unencoded", "flattened", "B", "attached", "false", "ecdsa-p521", "SHA-512", hello, "-"},
            {"general-rsa", "general", "B", "attached", "true", "rsa", "SHA-256", hello, "-"},
            {"general-uri", "general", "B", "object-id-by-uri", "true", "ecdsa", "SHA-256", two, "-"},
            {"general-uri-hash-unencoded", "general", "B", "object-id-by-uri-hash", "false", "rsa", "SHA-512",
                hello + "|notes.json:application/json:notes.json", "-"},
            {"flattened-uri-hash", "flattened", "B", "object-id-by-uri-hash", "true", "rsa", "SHA-256",
                "data.bin:application/octet-stream:data.bin", "-"},
            {"general-attributes", "general", "B", "attached", "true", "rsa", "SHA-256", hello,
                "kid,typ,x5t-o=SHA-384,commitment=proof-of-origin,commitment=proof-of-approval,role=supplier,role=tester,"
                    + "place=Testville/ES," + policy + ",policy-uri=https://example.test/policy,content-time-stamp"},
            {"flattened-policy-store", "flattened", "B", "attached", "true", "ecdsa", "SHA-256", hello,
                policy + ",policy-store=policy.txt,policy-spec=urn:oid:1.2.3.4.5.7"},
            {"flattened-x5c-unprotected", "flattened", "B", "attached", "true", "rsa", "SHA-256", hello,
                "x5c=unprotected,chain"},
            {"general-x5c-etsiu-clear", "general", "B", "attached", "true", "rsa", "SHA-256", hello, "x5c=etsiU,chain,etsiu"},
            {"general-rsa-cosign", "general", "B", "attached", "true", "ecdsa", "SHA-256", hello, "cosign-of=general-rsa"},
            {"general-uri-cosign", "general", "B", "object-id-by-uri", "true", "rsa", "SHA-256", two, "cosign-of=general-uri"},
            {"general-rsa-countersign", "compact", "B", "attached", "true", "ecdsa", "SHA-256", "-",
                "countersign-of=general-rsa"},
            {"flattened-pss-countersign", "flattened", "B", "detached", "true", "rsa", "SHA-256", "-",
                "countersign-of=flattened-pss"},
            {"general-rsa-t", "general", "T", "attached", "true", "rsa", "SHA-256", "-", "augment-of=general-rsa"},
            {"compact-rsa-t", "flattened", "T", "attached", "true", "rsa", "SHA-256", "-", "augment-of=compact-rsa"},
            {"general-x5c-etsiu-clear-t", "general", "T", "attached", "true", "rsa", "SHA-256", "-",
                "augment-of=general-x5c-etsiu-clear,etsiu"},
            {"general-rsa-cosign-t", "general", "T", "attached", "true", "rsa", "SHA-256", "-",
                "augment-of=general-rsa-cosign"},
            {"general-uri-t", "general", "T", "object-id-by-uri", "true", "rsa", "SHA-256", two, "augment-of=general-uri"},
        };
    }

    /**
     * Writes DSS' own case directory into `dir`, validates it with `Dss.java`'s policy, compares it with itself, and
     * checks that the comparison refuses a mutation for each option; the number of failures.
     */
    static int run(Path pki, Path policy, Path dir) throws Exception {
        Files.createDirectories(dir);
        for (Map.Entry<String, byte[]> f : FILES.entrySet()) {
            Files.write(dir.resolve(f.getKey()), f.getValue());
        }
        StringBuilder tsv = new StringBuilder(JadesCase.HEADER).append('\n');
        String[][] rows = rows();
        for (int i = 0; i < rows.length; i++) {
            String[] r = rows[i];
            tsv.append(String.join("\t", r[0], r[1], r[2], r[3], r[4], r[5], r[6], String.valueOf(SIGNING_TIME + 3600L * i),
                    r[7], r[8])).append('\n');
        }
        Files.writeString(dir.resolve("cases.tsv"), tsv);
        List<JadesCase> cases = JadesCase.read(dir);
        int failures = 0;
        for (JadesCase c : cases) {
            try {
                Files.write(dir.resolve(c.file()), JadesSigner.build(pki, dir, c, new JadesSigner.Hints(live(pki, c.time()),
                        DigestAlgorithm.SHA256, null)));
                System.out.println("wrote    " + dir.resolve(c.file()));
            } catch (Exception | Error e) {
                failures++;
                System.out.println("FAILED   " + c.name() + ": DSS cannot build it: " + e);
            }
        }
        if (failures > 0) {
            return failures;
        }
        Files.write(dir.resolve("manifest.tsv"), manifest(cases));
        return Dss.judge(policy.toFile(), pki.resolve("root.crt"), pki.resolve("intermediate.crt"), List.of(dir))
                + CompareJades.compare(pki, dir) + JadesMutations.run(dir, cases);
    }

    /** What DSS should find in each file: every signature passes at the case's level, countersignatures included. */
    private static List<String> manifest(List<JadesCase> cases) {
        Map<String, Integer> signatures = new HashMap<>();
        Map<String, String> content = new HashMap<>();
        List<String> lines = new ArrayList<>();
        for (JadesCase c : cases) {
            int count = (c.base() == null ? 0 : signatures.get(c.base())) + (c.has("augment-of") ? 0 : 1);
            signatures.put(c.name(), count);
            String detached = c.detached() && !c.has("countersign-of")
                    ? String.join(",", c.payload().stream().map(JadesPayload::file).toList())
                    : c.base() == null ? null : content.get(c.base());
            if (detached != null) {
                content.put(c.name(), detached);
            }
            if (count > 1) {
                lines.add("#dss-signatures " + c.file() + " " + count + " 0");
            }
            if (c.has("content-time-stamp")) {
                lines.add("#dss-content-time-stamp " + c.file() + " intact");
            }
            lines.add(String.join("\t", c.file(), "TOTAL_PASSED", "JAdES-BASELINE-" + c.level())
                    + (detached == null ? "" : "\t" + detached));
            if (c.packaging().equals("object-id-by-uri-hash") && !c.b64()) {
                String digests = String.join(",", c.payload().stream().map(p -> "digest:" + c.digest() + ":" + p.file()).toList());
                lines.add(String.join("\t", c.file(), "TOTAL_PASSED", "JAdES-BASELINE-" + c.level(), digests));
            }
        }
        return lines;
    }

    /** A time stamp authority over `tests/pki/tsa`, answering a minute after `time` with serial numbers from 1. */
    private static TSPSource live(Path pki, long time) throws Exception {
        String pem = Files.readString(pki.resolve("tsa.key")).replaceAll("-----[A-Z ]+-----|\\s", "");
        PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
        X509Certificate certificate = DSSUtils.loadCertificate(pki.resolve("tsa.crt").toFile()).getCertificate();
        TimeStampTokenGenerator generator = new TimeStampTokenGenerator(
                new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withRSA", key, certificate),
                new JcaDigestCalculatorProviderBuilder().build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                new ASN1ObjectIdentifier("1.2.3.4.1"));
        generator.addCertificates(new JcaCertStore(List.of(certificate)));
        AtomicInteger serial = new AtomicInteger();
        return (algorithm, digest) -> {
            try {
                TimeStampRequestGenerator requests = new TimeStampRequestGenerator();
                requests.setCertReq(true);
                var request = requests.generate(new ASN1ObjectIdentifier(algorithm.getOid()), digest);
                return new TimestampBinary(generator.generate(request, BigInteger.valueOf(serial.incrementAndGet()),
                        new Date((time + 60) * 1000)).getEncoded());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
    }
}
