import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** The enveloped cases of `tests/integration/dss_xades_bb.rs`. */
class XadesEnveloped {
    static List<Case> cases(Path dir) throws Exception {
        String[][] enveloped = {
            {"enveloped-alone", "document.xml", "alone", CompareXades.C14N11},
            {"enveloped-open", "document.xml", "open", CompareXades.C14N11},
            {"enveloped-content-c14n10", "document.xml", "open", CompareXades.C14N10},
            {"enveloped-content-exclusive", "document.xml", "open", CompareXades.EXCLUSIVE},
            {"enveloped-utf16", "document-utf16.xml", "open", CompareXades.C14N11},
            {"enveloped-latin1", "document-latin1.xml", "alone", CompareXades.C14N11},
            {"enveloped-latin2", "document-latin2.xml", "open", CompareXades.C14N11},
            {"enveloped-latin9", "document-latin9.xml", "open", CompareXades.C14N11},
            {"enveloped-windows1252", "document-windows1252.xml", "open", CompareXades.C14N11},
            {"enveloped-empty-root", "empty-root.xml", "alone", CompareXades.C14N11},
            {"enveloped-xml-lang", "xml-lang.xml", "open", CompareXades.C14N11},
        };
        List<Case> cases = new ArrayList<>();
        for (String[] e : enveloped) {
            byte[] input = Files.readAllBytes(dir.resolve(e[1]));
            if (e[1].contains("utf16")) {
                // DSS does not take UTF-16 as XML; the same document in UTF-8 has the same canonical form.
                input = new String(input, StandardCharsets.UTF_16).replace("encoding=\"UTF-16\"", "encoding=\"UTF-8\"")
                        .getBytes(StandardCharsets.UTF_8);
            }
            cases.add(new Case(e[0], SignaturePackaging.ENVELOPED, List.of(new Doc(e[1], input, MimeTypeEnum.XML, false)),
                    SignatureAlgorithm.RSA_SHA256, CompareXades.EXCLUSIVE, e[2], e[3]));
        }
        return cases;
    }
}
