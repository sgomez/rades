///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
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
//SOURCES AsicCadesContainers.java
//SOURCES AsicCase.java
//SOURCES AsicDifferences.java
//SOURCES AsicFields.java
//SOURCES AsicMutations.java
//SOURCES AsicSigner.java
//SOURCES AsicSelftest.java
//SOURCES Dss.java
//SOURCES Fields.java
//SOURCES XadesFields.java

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** DSS builds each ASiC case of a directory as rades did, and both containers are compared (`oracles/README.md`). */
public class CompareAsic {
    public static void main(String[] args) throws Exception {
        String usage = "usage: CompareAsic compare <pki> <dir> | selftest <pki> <policy> [<dir>] | generate <pki> <out>"
                + " | generate-cades <pki> <out> | fields <container>";
        int failures = switch (args.length == 0 ? "" : args[0] + " " + args.length) {
            case "compare 3" -> compare(Path.of(args[1]), Path.of(args[2]));
            case "selftest 3" -> AsicSelftest.run(Path.of(args[1]), Path.of(args[2]), Files.createTempDirectory("asic"));
            case "selftest 4" -> AsicSelftest.run(Path.of(args[1]), Path.of(args[2]), Path.of(args[3]));
            case "generate 3" -> {
                AsicSelftest.generate(Path.of(args[1]), Path.of(args[2]));
                yield 0;
            }
            case "generate-cades 3" -> {
                AsicCadesContainers.generate(Path.of(args[1]), Path.of(args[2]));
                yield 0;
            }
            case "fields 2" -> {
                AsicFields.of(Files.readAllBytes(Path.of(args[1]))).forEach((k, v) -> System.out.println(k + "\t" + v));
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

    /** Builds every case of `dir/cases.tsv` with DSS and compares it with rades' container; the number of failures. */
    static int compare(Path pki, Path dir) throws Exception {
        int failures = 0;
        int alike = 0;
        List<AsicCase> cases = AsicCase.read(dir);
        for (AsicCase c : cases) {
            String incomparable = c.incomparable(cases);
            if (incomparable != null) {
                failures++;
                System.out.println("FAILED   " + c.name() + ": not comparable with DSS: " + incomparable);
                continue;
            }
            byte[] rades = Files.readAllBytes(dir.resolve(c.file()));
            AsicFields.Stamps stamps = AsicFields.stamps(rades);
            Path start = c.start(dir);
            var content = start == null ? stamps.content()
                    : stamps.newContent(AsicFields.stamps(Files.readAllBytes(start)));
            byte[] dss;
            try {
                dss = AsicSigner.build(pki, dir, c, AsicSigner.recorded(stamps, content, AsicFields.signedInfoC14n(rades)));
            } catch (Exception | Error e) {
                failures++;
                System.out.println("FAILED   " + c.name() + ": DSS cannot build it: " + e);
                continue;
            }
            int differences = AsicFields.compare(c, AsicFields.of(dss), AsicFields.of(rades));
            failures += differences;
            alike += differences == 0 ? 1 : 0;
        }
        System.out.println("rades builds like DSS on " + alike + " of " + cases.size() + " cases in " + dir + ", "
                + failures + " failures");
        return failures;
    }
}
