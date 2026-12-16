import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.xml.utils.DomUtils;
import eu.europa.esig.dss.xml.utils.XMLCanonicalizer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;

/** The fields of a XAdES signature, to compare two of them; and the case of the trial each one comes from. */
class XadesFields {
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String XADES = "http://uri.etsi.org/01903/v1.3.2#";
    static final Map<String, String> LABELS = Map.of(
            DS, "ds",
            XADES, "xades",
            "http://uri.etsi.org/01903/v1.4.1#", "xades141",
            "http://www.w3.org/2009/xmldsig11#", "dsig11",
            "http://www.w3.org/2002/06/xmldsig-filter2", "xpf");
    static final Set<String> BASE64 = Set.of("DigestValue", "X509Certificate", "SignatureValue", "EncapsulatedTimeStamp", "Object");

    record Case(String name, String packaging, String level, String signer, String digest, String c14n, long time,
            String input, Map<String, String> options) {
        String chained() {
            return Stream.of("cosign-of", "countersign-of", "augment-of").map(options::get)
                    .filter(v -> v != null).findFirst().orElse(null);
        }
    }

    static class NotComparable extends Exception {
        NotComparable(String reason) {
            super(reason);
        }
    }

    static List<Element> elements(Node root, String ns, String local) {
        List<Element> found = new ArrayList<>();
        var list = root instanceof Document d ? d.getElementsByTagNameNS(ns, local) : ((Element) root).getElementsByTagNameNS(ns, local);
        for (int i = 0; i < list.getLength(); i++) {
            found.add((Element) list.item(i));
        }
        if (root instanceof Element e && DS.equals(e.getNamespaceURI()) && local.equals(e.getLocalName())) {
            found.add(0, e);
        }
        return found;
    }

    static boolean inside(Node node, Node ancestor) {
        for (Node n = node; n != null; n = n.getParentNode()) {
            if (n == ancestor) {
                return true;
            }
        }
        return false;
    }

    static List<Element> topLevel(Document doc) {
        return elements(doc, DS, "Signature").stream()
                .filter(s -> ancestorSignature(s) == null).toList();
    }

    static Element ancestorSignature(Element e) {
        for (Node n = e.getParentNode(); n != null; n = n.getParentNode()) {
            if (n instanceof Element p && DS.equals(p.getNamespaceURI()) && "Signature".equals(p.getLocalName())) {
                return p;
            }
        }
        return null;
    }

    static String signatureValue(Element signature) {
        for (Node n = signature.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e && DS.equals(e.getNamespaceURI()) && "SignatureValue".equals(e.getLocalName())) {
                return e.getTextContent().replaceAll("\\s", "");
            }
        }
        return "";
    }

    /** The signatures the case made, or for `augment-of` every top-level one. */
    static List<Element> caseSignatures(Case c, Document doc, byte[] input) {
        if (c.options().containsKey("augment-of")) {
            return topLevel(doc);
        }
        Set<String> before = new java.util.HashSet<>();
        if (input != null && DomUtils.isDOM(input)) {
            elements(DomUtils.buildDOM(input), DS, "Signature").forEach(s -> before.add(signatureValue(s)));
        }
        return elements(doc, DS, "Signature").stream().filter(s -> !before.contains(signatureValue(s))).toList();
    }

    static String name(Element e) {
        String label = (e.getNamespaceURI() == null ? null : LABELS.get(e.getNamespaceURI()));
        return label != null ? label + ":" + e.getLocalName()
                : (e.getNamespaceURI() == null ? "" : "{" + e.getNamespaceURI() + "}") + e.getLocalName();
    }

    static String step(Element e) {
        int index = 1;
        for (Node n = e.getPreviousSibling(); n != null; n = n.getPreviousSibling()) {
            if (n instanceof Element s && name(s).equals(name(e))) {
                index++;
            }
        }
        return name(e) + "[" + index + "]";
    }

    /** The path of `e` from `base` (included), or from the root when `base` is null. */
    static String path(Element e, Element base) {
        List<String> steps = new ArrayList<>();
        for (Node n = e; n instanceof Element el; n = n.getParentNode()) {
            steps.add(0, step(el));
            if (el == base) {
                return String.join("/", steps);
            }
        }
        return "/" + String.join("/", steps);
    }

    static Map<String, Element> ids(Document doc) {
        Map<String, Element> ids = new HashMap<>();
        var all = doc.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            Element e = (Element) all.item(i);
            NamedNodeMap attributes = e.getAttributes();
            for (int j = 0; j < attributes.getLength(); j++) {
                if (isId((Attr) attributes.item(j))) {
                    ids.put(attributes.item(j).getNodeValue(), e);
                }
            }
        }
        return ids;
    }

    static boolean isId(Attr a) {
        String local = a.getLocalName() == null ? a.getName() : a.getLocalName();
        return local.equalsIgnoreCase("id") && !"http://www.w3.org/2000/xmlns/".equals(a.getNamespaceURI());
    }

    /** Where a same-document URI points: a path within the signature compared, or from the root. */
    static String target(String uri, Map<String, Element> ids, Element signature) {
        Element target = ids.get(uri.substring(1));
        if (target == null) {
            return "#(unresolved)";
        }
        return "#->" + (inside(target, signature) ? path(target, signature) : path(target, null));
    }

    /** Every field of the signatures the case made, with `Id` values, the signature value and token bytes left out. */
    static Map<String, String> fields(Case c, byte[] signed, byte[] input) throws Exception {
        Map<String, String> fields = new TreeMap<>();
        Document doc = DomUtils.buildDOM(signed);
        Map<String, Element> ids = ids(doc);
        List<Element> own = caseSignatures(c, doc, input);
        fields.put("signatures made", String.valueOf(own.size()));
        for (int i = 0; i < own.size(); i++) {
            Element signature = own.get(i);
            String prefix = own.size() == 1 ? "" : "#" + (i + 1) + " ";
            Node parent = signature.getParentNode();
            int position = 0;
            int count = 0;
            for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
                if (n instanceof Element) {
                    count++;
                    if (n == signature) {
                        position = count;
                    }
                }
            }
            fields.put(prefix + "location", parent instanceof Element p
                    ? "in " + path(p, null) + ", element child " + position + " of " + count
                    : "document root");
            Map<String, Set<String>> prefixes = new TreeMap<>();
            walk(signature, signature, ids, fields, prefix, prefixes);
            fields.put(prefix + "prefixes", prefixes.toString());
        }
        String text = new String(signed, StandardCharsets.UTF_8);
        Matcher declaration = Pattern.compile("^\\uFEFF?(<\\?xml[^>]*\\?>)?").matcher(text);
        declaration.find();
        fields.put("xml declaration", String.valueOf(declaration.group(1)));
        if (!c.options().containsKey("augment-of") && own.size() == 1 && own.get(0) != doc.getDocumentElement()) {
            Document rest = DomUtils.buildDOM(signed);
            Element signature = caseSignatures(c, rest, input).get(0);
            Node removed = signature.getParentNode() instanceof Element p && XADES.equals(p.getNamespaceURI())
                    && "CounterSignature".equals(p.getLocalName()) ? p : signature;
            removed.getParentNode().removeChild(removed);
            byte[] canonical = XMLCanonicalizer.createInstance("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").canonicalize(rest);
            String digest = Base64.getEncoder().encodeToString(DSSUtils.digest(DigestAlgorithm.SHA256, canonical));
            fields.put("document without the new signature (C14N, SHA-256)", digest);
        }
        return fields;
    }

    static void walk(Element e, Element signature, Map<String, Element> ids, Map<String, String> fields, String prefix,
            Map<String, Set<String>> prefixes) {
        String label = (e.getNamespaceURI() == null ? null : LABELS.get(e.getNamespaceURI()));
        if (label != null) {
            prefixes.computeIfAbsent(label, k -> new TreeSet<>()).add(String.valueOf(e.getPrefix()));
        }
        List<String> attributes = new ArrayList<>();
        NamedNodeMap map = e.getAttributes();
        for (int j = 0; j < map.getLength(); j++) {
            Attr a = (Attr) map.item(j);
            String value = a.getValue();
            if (isId(a)) {
                value = "*";
            } else if (value.startsWith("#") && !"http://www.w3.org/2000/xmlns/".equals(a.getNamespaceURI())) {
                value = target(value, ids, signature);
            }
            attributes.add(a.getName() + "=" + value);
        }
        attributes.sort(null);
        StringBuilder text = new StringBuilder();
        for (Node n = e.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n.getNodeType() == Node.TEXT_NODE || n.getNodeType() == Node.CDATA_SECTION_NODE) {
                text.append(n.getNodeValue());
            }
        }
        String value = text.toString().trim();
        if (BASE64.contains(e.getLocalName()) && DS.equals(e.getNamespaceURI()) || "EncapsulatedTimeStamp".equals(e.getLocalName())) {
            value = value.replaceAll("\\s", "");
        }
        if (DS.equals(e.getNamespaceURI()) && "SignatureValue".equals(e.getLocalName())) {
            value = "(signature value)";
        } else if ("EncapsulatedTimeStamp".equals(e.getLocalName())) {
            value = "(token)";
        } else if (DS.equals(e.getNamespaceURI()) && "DigestValue".equals(e.getLocalName())
                && e.getParentNode() instanceof Element r && DS.equals(r.getNamespaceURI()) && "Reference".equals(r.getLocalName())) {
            String uri = r.getAttribute("URI");
            Element target = uri.startsWith("#") ? ids.get(uri.substring(1)) : null;
            if (target != null && inside(target, signature)) {
                value = "(depends on Id values)";
            }
        }
        fields.put(prefix + path(e, signature), String.join(" ", attributes) + (value.isEmpty() ? "" : " | " + value));
        for (Node n = e.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element child) {
                walk(child, signature, ids, fields, prefix, prefixes);
            }
        }
    }

}
