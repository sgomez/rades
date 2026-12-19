///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-jades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-asic-cades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-asic-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES AsicCase.java
//SOURCES Dss.java
//SOURCES JadesCase.java
//SOURCES JadesDifferences.java
//SOURCES JadesFields.java
//SOURCES JadesMutations.java
//SOURCES JadesSelftest.java
//SOURCES JadesSigner.java

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.encoders.Hex;
import org.jose4j.json.JsonUtil;

/** DSS builds each JAdES case of a directory as rades did, and both JWS are compared (`oracles/README.md`). */
public class CompareJades {
    public static void main(String[] args) throws Exception {
        String usage = "usage: CompareJades compare <pki> <dir> | selftest <pki> <policy> [<dir>] | fields <jws>";
        int failures = switch (args.length == 0 ? "" : args[0] + " " + args.length) {
            case "compare 3" -> compare(Path.of(args[1]), Path.of(args[2]));
            case "selftest 3" -> JadesSelftest.run(Path.of(args[1]), Path.of(args[2]), Files.createTempDirectory("jades"));
            case "selftest 4" -> JadesSelftest.run(Path.of(args[1]), Path.of(args[2]), Path.of(args[3]));
            case "fields 2" -> {
                JadesFields.of(Files.readAllBytes(Path.of(args[1]))).forEach((k, v) -> System.out.println(k + "\t" + v));
                yield 0;
            }
            default -> {
                System.err.println(usage);
                yield -1;
            }
        };
        if (failures != 0) {
            System.exit(failures < 0 ? 2 : 1);
        }
    }

    /** Builds every case of `dir/cases.tsv` with DSS and compares it with rades' JWS; the number of failures. */
    static int compare(Path pki, Path dir) throws Exception {
        int failures = 0;
        int alike = 0;
        List<JadesCase> cases = JadesCase.read(dir);
        for (JadesCase c : cases) {
            String incomparable = c.incomparable();
            if (incomparable != null) {
                failures++;
                System.out.println("FAILED   " + c.name() + ": not comparable with DSS: " + incomparable);
                continue;
            }
            byte[] rades = Files.readAllBytes(dir.resolve(c.file()));
            byte[] dss;
            try {
                dss = JadesSigner.build(pki, dir, c, recorded(dir, c, rades));
            } catch (Exception | Error e) {
                failures++;
                System.out.println("FAILED   " + c.name() + ": DSS cannot build it: " + e);
                continue;
            }
            int differences = compare(c.name(), dss, rades);
            failures += differences;
            alike += differences == 0 ? 1 : 0;
        }
        System.out.println("rades signs like DSS on " + alike + " of " + cases.size() + " JAdES cases in " + dir + ", "
                + failures + " failures");
        return failures;
    }

    static int compare(String name, byte[] dss, byte[] rades) throws Exception {
        return JadesFields.compare(name, JadesFields.of(dss), JadesFields.of(rades), JadesDifferences.EXPECTED);
    }

    /**
     * The time stamps of rades' JWS: DSS gets each signature time stamp by imprint, at the digest algorithm of rades'
     * first, and embeds as content time stamps those its base does not have.
     */
    private static JadesSigner.Hints recorded(Path dir, JadesCase c, byte[] rades) throws Exception {
        Map<String, byte[]> byImprint = new HashMap<>();
        DigestAlgorithm digest = DigestAlgorithm.SHA256;
        for (byte[] token : tokens(rades, "sigTst")) {
            TimeStampToken parsed = new TimeStampToken(new org.bouncycastle.cms.CMSSignedData(token));
            if (byImprint.isEmpty()) {
                digest = DigestAlgorithm.forOID(parsed.getTimeStampInfo().getMessageImprintAlgOID().getId());
            }
            byImprint.put(Hex.toHexString(parsed.getTimeStampInfo().getMessageImprintDigest()), token);
        }
        Set<String> before = new LinkedHashSet<>();
        if (c.base() != null) {
            for (byte[] token : tokens(Files.readAllBytes(dir.resolve(JadesSigner.file(dir, c.base()))), "adoTst")) {
                before.add(Base64.getEncoder().encodeToString(token));
            }
        }
        List<TimestampToken> content = new ArrayList<>();
        for (byte[] token : tokens(rades, "adoTst")) {
            if (!before.contains(Base64.getEncoder().encodeToString(token))) {
                content.add(new TimestampToken(token, TimestampType.ALL_DATA_OBJECTS_TIMESTAMP));
            }
        }
        TSPSource tsa = (algorithm, imprint) -> {
            byte[] token = byImprint.get(Hex.toHexString(imprint));
            if (token == null) {
                throw new IllegalStateException("rades' JWS has no time stamp over " + Hex.toHexString(imprint));
            }
            return new TimestampBinary(token);
        };
        return new JadesSigner.Hints(tsa, digest, content);
    }

    /** The tokens of every `kind` (`sigTst`, `adoTst`) of a JWS, its countersignatures' included. */
    @SuppressWarnings("unchecked")
    static List<byte[]> tokens(byte[] jws, String kind) throws Exception {
        List<byte[]> tokens = new ArrayList<>();
        for (Map.Entry<String, String> field : JadesFields.of(jws).entrySet()) {
            if (!field.getKey().endsWith(" protected " + kind) && !field.getKey().matches(".* etsiU\\[\\d+\\] " + kind)) {
                continue;
            }
            String json = field.getValue().replaceFirst("^(base64url|clear) ", "");
            for (Object t : (List<Object>) JsonUtil.parseJson(json).get("tstTokens")) {
                tokens.add(Base64.getDecoder().decode((String) ((Map<String, Object>) t).get("val")));
            }
        }
        return tokens;
    }
}
