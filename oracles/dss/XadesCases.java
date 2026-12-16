import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.xml.utils.DomUtils;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/** The case directory of `examples/xades-trial.md`. */
class XadesCases extends XadesFields {
    static Map<String, Case> cases(Path dir) throws Exception {
        Map<String, Case> cases = new LinkedHashMap<>();
        List<String> lines = Files.readAllLines(dir.resolve("cases.tsv"));
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] f = line.split("\t");
            if (f.length != 9) {
                throw new IllegalArgumentException("cases.tsv line has not 9 columns: " + line);
            }
            Map<String, String> options = new LinkedHashMap<>();
            if (!f[8].equals("-")) {
                for (String option : f[8].split(",")) {
                    String[] kv = option.split("=", 2);
                    options.put(kv[0], kv.length == 2 ? kv[1] : "");
                }
            }
            cases.put(f[0], new Case(f[0], f[1], f[2], f[3], f[4], f[5], Long.parseLong(f[6]), f[7], options));
        }
        return cases;
    }

    /** The detached files of the case, or of the case it builds on. */
    static List<Path> detached(Path dir, Map<String, Case> cases, Case c) throws Exception {
        for (Case at = c; at != null; at = at.chained() == null ? null : cases.get(at.chained())) {
            String prefix = at.name() + ".detached-";
            try (Stream<Path> all = Files.list(dir)) {
                List<Path> files = all.filter(p -> p.getFileName().toString().startsWith(prefix))
                        .sorted(Comparator.comparingInt(p -> index(p.getFileName().toString().substring(prefix.length()))))
                        .toList();
                if (!files.isEmpty()) {
                    return files;
                }
            }
        }
        return List.of();
    }

    static int index(String rest) {
        Matcher m = Pattern.compile("^(\\d+)").matcher(rest);
        return m.find() ? Integer.parseInt(m.group(1)) : Integer.MAX_VALUE;
    }

    /** The detached files named as the references of `signed` that point outside it, in order, if they are as many. */
    static List<DSSDocument> detachedDocuments(List<Path> files, byte[] signed) {
        List<String> uris = new ArrayList<>();
        if (signed != null) {
            Document doc = DomUtils.buildDOM(signed);
            for (Element r : elements(doc.getDocumentElement(), DS, "Reference")) {
                String uri = r.getAttribute("URI");
                if (r.hasAttribute("URI") && !uri.isEmpty() && !uri.startsWith("#") && !uris.contains(uri)) {
                    uris.add(uri);
                }
            }
        }
        List<DSSDocument> documents = new ArrayList<>();
        for (int i = 0; i < files.size(); i++) {
            FileDocument document = new FileDocument(files.get(i).toFile());
            document.setName(uris.size() == files.size() ? decode(uris.get(i)) : files.get(i).getFileName().toString());
            documents.add(document);
        }
        return documents;
    }

    static String decode(String uri) {
        return java.net.URLDecoder.decode(uri.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    static byte[] input(Path dir, Case c) throws Exception {
        if (c.chained() != null) {
            return Files.readAllBytes(dir.resolve(c.chained() + ".xml"));
        }
        return c.input().equals("-") ? null : Files.readAllBytes(dir.resolve(c.input()));
    }

}
