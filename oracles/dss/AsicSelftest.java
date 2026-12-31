import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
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
import java.util.Collections;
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

/** DSS' own containers: the foreign ones rades starts from, and a case directory to check the oracle with. */
class AsicSelftest {
    static final long SIGNING_TIME = 1_792_584_000L;

    private static final String SPACED = "café notes.txt";
    private static final String NESTED = "docs/data.bin";

    /** `name` to its data objects and its form and format; the data file names are filled in per container. */
    private record Foreign(String file, String form, String format, List<AsicData> data) {}

    private static List<AsicData> data(String... nameAndMime) {
        List<AsicData> data = new ArrayList<>();
        for (int i = 0; i < nameAndMime.length; i += 2) {
            data.add(new AsicData(nameAndMime[i], nameAndMime[i + 1], null));
        }
        return data;
    }

    private static final List<Foreign> FOREIGN = List.of(
            new Foreign("dss-s-cades.asics", "S", "CAdES", data("hello.txt", "text/plain")),
            new Foreign("dss-s-xades.asics", "S", "XAdES", data("hello.txt", "text/plain")),
            new Foreign("dss-e-xades-one.asice", "E", "XAdES", data("hello.txt", "text/plain")),
            new Foreign("dss-e-xades-two.asice", "E", "XAdES",
                    data(SPACED, "text/plain", NESTED, "application/octet-stream")));

    /** Our own bytes for a data object of that name. */
    private static byte[] content(String name) {
        if (name.endsWith(".bin")) {
            byte[] bytes = new byte[256];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) i;
            }
            return bytes;
        }
        return ("rades ASiC: " + name + "\n").getBytes(StandardCharsets.UTF_8);
    }

    /** Writes each data object as `<stem>.data-<i>` into `dir`. */
    private static List<AsicData> write(Path dir, String stem, List<AsicData> data) throws Exception {
        List<AsicData> written = new ArrayList<>();
        for (int i = 0; i < data.size(); i++) {
            String file = stem + ".data-" + (i + 1);
            Files.write(dir.resolve(file), content(data.get(i).name()));
            written.add(new AsicData(data.get(i).name(), data.get(i).mimeType(), file));
        }
        return written;
    }

    static void generate(Path pki, Path out) throws Exception {
        Files.createDirectories(out);
        List<String> lines = new ArrayList<>(List.of("file\tform\tformat\tdata"));
        for (Foreign f : FOREIGN) {
            String stem = f.file().replaceFirst("\\.asic[se]$", "");
            List<AsicData> data = write(out, stem, f.data());
            AsicCase c = new AsicCase(stem, f.form(), f.format(), "B", "rsa", "SHA-256", SIGNING_TIME, data, Map.of());
            Files.write(out.resolve(f.file()), AsicSigner.build(pki, out, c, live(pki, SIGNING_TIME)));
            lines.add(String.join("\t", f.file(), f.form(), f.format(), AsicCase.column(data)));
            System.out.println("wrote    " + out.resolve(f.file()));
        }
        Files.write(out.resolve("foreign.tsv"), lines);
    }

    /** The cases DSS signs for the self-test, in the order they build on each other. */
    private static List<AsicCase> cases(Path dir) throws Exception {
        String policyHash = Base64.getEncoder().encodeToString(
                DSSUtils.digest(DigestAlgorithm.SHA256, "policy".getBytes(StandardCharsets.UTF_8)));
        String attributes = "content-time-stamp,commitment=proof-of-origin,role=tester,policy=1.2.3.4.5.6,policy-hash="
                + policyHash;
        Object[][] rows = {
            {"s-cades", "S", "CAdES", "B", "rsa", data("hello.txt", "text/plain"), "-"},
            {"s-xades", "S", "XAdES", "B", "rsa", data("hello.txt", "text/plain"), "-"},
            {"e-xades-one", "E", "XAdES", "B", "rsa", data("hello.txt", "text/plain"), "-"},
            {"e-xades-two", "E", "XAdES", "B", "rsa", data(SPACED, "text/plain", NESTED, "application/octet-stream"), "-"},
            {"s-cades-cosign", "S", "CAdES", "B", "ecdsa", data("hello.txt", "text/plain"), "cosign-of=s-cades"},
            {"s-xades-cosign", "S", "XAdES", "B", "ecdsa", data("hello.txt", "text/plain"), "cosign-of=s-xades"},
            {"e-xades-cosign", "E", "XAdES", "B", "ecdsa", data(SPACED, "text/plain", NESTED, "application/octet-stream"),
                "cosign-of=e-xades-two"},
            {"e-xades-add-data", "E", "XAdES", "B", "ecdsa", data("hello.txt", "text/plain", "more.txt", "text/plain"),
                "cosign-of=e-xades-one,add-data"},
            {"foreign-s-cades-cosign", "S", "CAdES", "B", "ecdsa", data("hello.txt", "text/plain"),
                "foreign=dss-s-cades.asics"},
            {"foreign-e-xades-cosign", "E", "XAdES", "B", "ecdsa",
                data(SPACED, "text/plain", NESTED, "application/octet-stream"), "foreign=dss-e-xades-two.asice"},
            {"foreign-s-xades-t", "S", "XAdES", "T", "rsa", data("hello.txt", "text/plain"),
                "foreign=dss-s-xades.asics,augment-of=foreign"},
            {"s-cades-t", "S", "CAdES", "T", "rsa", data("hello.txt", "text/plain"), "augment-of=s-cades"},
            {"s-xades-cosign-t", "S", "XAdES", "T", "rsa", data("hello.txt", "text/plain"), "augment-of=s-xades-cosign"},
            {"e-xades-two-t", "E", "XAdES", "T", "rsa", data(SPACED, "text/plain", NESTED, "application/octet-stream"),
                "augment-of=e-xades-two"},
            {"s-cades-signed-t", "S", "CAdES", "T", "rsa", data("hello.txt", "text/plain"), "-"},
            {"s-cades-pss", "S", "CAdES", "B", "rsa-pss", data("hello.txt", "text/plain"), "-"},
            {"e-xades-pss", "E", "XAdES", "B", "rsa-pss", data("hello.txt", "text/plain"), "-"},
            {"s-cades-attributes", "S", "CAdES", "B", "rsa", data("hello.txt", "text/plain"), attributes},
            {"e-xades-attributes", "E", "XAdES", "B", "rsa", data("hello.txt", "text/plain"), attributes},
        };
        List<AsicCase> cases = new ArrayList<>();
        StringBuilder tsv = new StringBuilder(AsicCase.HEADER).append('\n');
        for (int i = 0; i < rows.length; i++) {
            Object[] r = rows[i];
            @SuppressWarnings("unchecked")
            List<AsicData> data = write(dir, (String) r[0], (List<AsicData>) r[5]);
            String line = String.join("\t", (String) r[0], (String) r[1], (String) r[2], (String) r[3], (String) r[4],
                    "SHA-256", String.valueOf(SIGNING_TIME + 3600L * i), AsicCase.column(data), (String) r[6]);
            tsv.append(line).append('\n');
        }
        Files.writeString(dir.resolve("cases.tsv"), tsv);
        return AsicCase.read(dir);
    }

    /**
     * Writes DSS' own case directory into `dir`, validates and compares it, and checks the accepted differences over
     * copies of it; the number of failures.
     */
    static int run(Path pki, Path policy, Path dir) throws Exception {
        Files.createDirectories(dir);
        generate(pki, dir.resolve("foreign"));
        List<AsicCase> cases = cases(dir);
        for (AsicCase c : cases) {
            Files.write(dir.resolve(c.file()), AsicSigner.build(pki, dir, c, live(pki, c.time())));
            System.out.println("wrote    " + dir.resolve(c.file()));
        }
        AsicCase two = cases.stream().filter(c -> c.name().equals("e-xades-two")).findFirst().orElseThrow();
        return validate(pki, policy, dir) + CompareAsic.compare(pki, dir) + AsicMutations.run(dir, two);
    }

    private record Expected(Path file, String format, String level, int signatures) {}

    /**
     * Validates every container of `cases.tsv` and of `foreign/foreign.tsv` and prints a line per file and the total;
     * the number of containers DSS does not pass as expected.
     */
    private static int validate(Path pki, Path policy, Path dir) throws Exception {
        List<Expected> expected = new ArrayList<>();
        Path foreign = dir.resolve("foreign").resolve("foreign.tsv");
        List<String> lines = Files.readAllLines(foreign);
        for (String line : lines.subList(1, lines.size())) {
            String[] c = line.split("\t");
            expected.add(new Expected(foreign.resolveSibling(c[0]), c[2], "B", 1));
        }
        Map<String, Integer> signatures = new HashMap<>();
        for (AsicCase c : AsicCase.read(dir)) {
            Path start = c.start(dir);
            int before = start == null ? 0 : c.option("foreign") != null ? 1 : signatures.get(start.getFileName().toString());
            int count = before + (c.augments() ? 0 : 1);
            signatures.put(c.file(), count);
            expected.add(new Expected(dir.resolve(c.file()), c.format(), c.level(), count));
        }
        CommonCertificateVerifier verifier = Dss.offlineVerifier(pki.resolve("root.crt"), pki.resolve("intermediate.crt"));
        int failed = 0;
        for (Expected e : expected) {
            SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(e.file().toFile()));
            DssVerdict.prepare(validator, verifier, Dss.VALIDATION_TIME, Dss.standingCrls(pki.resolve("root.crt")));
            Reports reports = validator.validateDocument(policy.toFile());
            SimpleReport report = reports.getSimpleReport();
            String type = String.valueOf(reports.getDiagnosticData().getContainerType());
            List<String> got = report.getSignatureIdList().stream()
                    .map(id -> report.getIndication(id) + " " + DssVerdict.level(reports, id)).sorted().toList();
            String want = String.join(", ", Collections.nCopies(e.signatures(),
                    "TOTAL_PASSED " + e.format() + "-BASELINE-" + e.level()));
            String wantType = e.file().toString().endsWith(".asics") ? "ASiC-S" : "ASiC-E";
            String outcome = type + ": " + String.join(", ", got);
            if (outcome.equals(wantType + ": " + want)) {
                System.out.println("ok       " + e.file() + ": " + outcome);
            } else {
                failed++;
                String detail = String.join("; ", report.getSignatureIdList().stream()
                        .map(id -> report.getSubIndication(id) + " " + report.getAdESValidationErrors(id).stream()
                                .map(m -> m.getValue()).toList()).toList());
                System.out.println("MISMATCH " + e.file() + ": expected " + wantType + ": " + want + ", got " + outcome
                        + " (" + detail + ")");
            }
        }
        System.out.println("DSS passes " + (expected.size() - failed) + " of " + expected.size()
                + " of its own containers with every signature at its level");
        return failed;
    }

    /** A time stamp authority over `tests/pki/tsa`, answering a minute after `time` with serial numbers from 1. */
    static AsicSigner.Hints live(Path pki, long time) throws Exception {
        String pem = Files.readString(pki.resolve("tsa.key")).replaceAll("-----[A-Z ]+-----|\\s", "");
        PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
        X509Certificate certificate = DSSUtils.loadCertificate(pki.resolve("tsa.crt").toFile()).getCertificate();
        TimeStampTokenGenerator generator = new TimeStampTokenGenerator(
                new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withRSA", key, certificate),
                new JcaDigestCalculatorProviderBuilder().build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                new ASN1ObjectIdentifier("1.2.3.4.1"));
        generator.addCertificates(new JcaCertStore(List.of(certificate)));
        AtomicInteger serial = new AtomicInteger();
        TSPSource tsa = (algorithm, digest) -> {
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
        return new AsicSigner.Hints(tsa, null, null, null, null);
    }
}
