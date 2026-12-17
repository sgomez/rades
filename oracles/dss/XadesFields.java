import eu.europa.esig.dss.xml.utils.DomUtils;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;

/** The fields of the XAdES signature of a document, by path, to compare two of them. */
class XadesFields {
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String XMLNS = "http://www.w3.org/2000/xmlns/";
    static final String BASE64_TRANSFORM = "http://www.w3.org/2000/09/xmldsig#base64";
    static final Map<String, String> LABELS = Map.of(
            DS, "ds",
            "http://uri.etsi.org/01903/v1.3.2#", "xades",
            "http://uri.etsi.org/01903/v1.4.1#", "xades141",
            "http://www.w3.org/2009/xmldsig11#", "dsig11",
            "http://www.w3.org/2002/06/xmldsig-filter2", "xpf");
    /** Elements whose text is base64, compared without white space. */
    static final Set<String> BASE64 = Set.of("DigestValue", "X509Certificate", "Object", "EncapsulatedTimeStamp");

    /**
     * Every field of the document's only signature: each element by its path, with its attributes and text.
     * `Id` values are `*`, a same-document URI names the path of its target, the signature value is left out, and so
     * is a digest over what holds `Id` values, unless a base64 transform makes it the digest of the content alone.
     */
    static Map<String, String> of(byte[] signed) {
        return of(signed, false);
    }

    /** The fields of the document's last signature alone, as if it were the only one. */
    static Map<String, String> ofLast(byte[] signed) {
        return of(signed, true);
    }

    private static Map<String, String> of(byte[] signed, boolean lastOnly) {
        Map<String, String> fields = new TreeMap<>();
        Document doc = DomUtils.buildDOM(signed);
        List<Element> signatures = signatures(doc);
        if (lastOnly) {
            signatures = signatures.subList(signatures.size() - 1, signatures.size());
        }
        fields.put("signatures", String.valueOf(signatures.size()));
        Map<String, Element> ids = ids(doc);
        for (Element signature : signatures) {
            String prefix = signatures.size() == 1 ? "" : "#" + (signatures.indexOf(signature) + 1) + " ";
            fields.put(prefix + "location", signature == doc.getDocumentElement() ? "document root"
                    : "in " + path((Element) signature.getParentNode(), null));
            walk(signature, signature, ids, fields, prefix);
        }
        Matcher declaration = Pattern.compile("^\\uFEFF?(<\\?xml[^>]*\\?>)?")
                .matcher(new String(signed, StandardCharsets.UTF_8));
        declaration.find();
        fields.put("xml declaration", String.valueOf(declaration.group(1)));
        if (!lastOnly) {
            return fields;
        }
        // Paths from the signature as if it were the first of its siblings.
        Map<String, String> alone = new TreeMap<>();
        fields.forEach((key, value) -> alone.put(key.replaceFirst("^ds:Signature\\[\\d+\\]", "ds:Signature[1]"),
                value.replaceAll("#->ds:Signature\\[\\d+\\]", "#->ds:Signature[1]")));
        return alone;
    }

    static List<Element> signatures(Document doc) {
        List<Element> found = new ArrayList<>();
        var list = doc.getElementsByTagNameNS(DS, "Signature");
        for (int i = 0; i < list.getLength(); i++) {
            found.add((Element) list.item(i));
        }
        return found;
    }

    static String name(Element e) {
        String label = e.getNamespaceURI() == null ? null : LABELS.get(e.getNamespaceURI());
        if (label != null) {
            return label + ":" + e.getLocalName();
        }
        return (e.getNamespaceURI() == null ? "" : "{" + e.getNamespaceURI() + "}") + e.getLocalName();
    }

    /** The path of `e` from `base`, included, or from the root when `base` is null. */
    static String path(Element e, Element base) {
        List<String> steps = new ArrayList<>();
        for (Node n = e; n instanceof Element element; n = n.getParentNode()) {
            int index = 1;
            for (Node s = element.getPreviousSibling(); s != null; s = s.getPreviousSibling()) {
                if (s instanceof Element sibling && name(sibling).equals(name(element))) {
                    index++;
                }
            }
            steps.add(0, name(element) + "[" + index + "]");
            if (element == base) {
                return String.join("/", steps);
            }
        }
        return "/" + String.join("/", steps);
    }

    static boolean isId(Attr a) {
        String local = a.getLocalName() == null ? a.getName() : a.getLocalName();
        return local.equalsIgnoreCase("id") && !XMLNS.equals(a.getNamespaceURI());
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

    static boolean inside(Node node, Node ancestor) {
        for (Node n = node; n != null; n = n.getParentNode()) {
            if (n == ancestor) {
                return true;
            }
        }
        return false;
    }

    /** Whether a reference's digest depends on `Id` values: it covers part of its signature as a node-set. */
    static boolean overIds(Element reference, Map<String, Element> ids, Element signature) {
        String uri = reference.getAttribute("URI");
        Element target = uri.startsWith("#") ? ids.get(uri.substring(1)) : null;
        if (target == null || !inside(target, signature)) {
            return false;
        }
        var transforms = reference.getElementsByTagNameNS(DS, "Transform");
        return transforms.getLength() == 0 || !BASE64_TRANSFORM.equals(
                ((Element) transforms.item(transforms.getLength() - 1)).getAttribute("Algorithm"));
    }

    static void walk(Element e, Element signature, Map<String, Element> ids, Map<String, String> fields, String prefix) {
        List<String> attributes = new ArrayList<>();
        NamedNodeMap map = e.getAttributes();
        for (int j = 0; j < map.getLength(); j++) {
            Attr a = (Attr) map.item(j);
            String value = a.getValue();
            if (isId(a)) {
                value = "*";
            } else if (value.startsWith("#") && !XMLNS.equals(a.getNamespaceURI())) {
                Element target = ids.get(value.substring(1));
                value = target == null ? "#(unresolved)"
                        : "#->" + (inside(target, signature) ? path(target, signature) : path(target, null));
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
        if (BASE64.contains(e.getLocalName())) {
            value = value.replaceAll("\\s", "");
        }
        if (DS.equals(e.getNamespaceURI()) && "SignatureValue".equals(e.getLocalName())) {
            value = "(signature value)";
        } else if (DS.equals(e.getNamespaceURI()) && "DigestValue".equals(e.getLocalName())
                && e.getParentNode() instanceof Element r && DS.equals(r.getNamespaceURI())
                && "Reference".equals(r.getLocalName()) && overIds(r, ids, signature)) {
            value = "(depends on Id values)";
        }
        fields.put(prefix + path(e, signature), String.join(" ", attributes) + (value.isEmpty() ? "" : " | " + value));
        for (Node n = e.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element child) {
                walk(child, signature, ids, fields, prefix);
            }
        }
    }

    /**
     * The differences between DSS' fields and rades' for the case `name` that no regular expression of `expected`
     * over `<case>: <field>` accepts, printed.
     */
    static int compare(String name, byte[] theirs, byte[] ours, Map<String, String> expected) {
        Map<String, String> dss = XadesFields.of(theirs);
        Map<String, String> rades = name.matches(".*detached.*-cosign") ? XadesFields.ofLast(ours) : XadesFields.of(ours);
        TreeSet<String> names = new TreeSet<>(dss.keySet());
        names.addAll(rades.keySet());
        int unexpected = 0;
        for (String field : names) {
            String a = dss.getOrDefault(field, "absent");
            String b = rades.getOrDefault(field, "absent");
            if (a.equals(b)) {
                continue;
            }
            String reason = expected.entrySet().stream().filter(e -> (name + ": " + field).matches(e.getKey()))
                    .map(Map.Entry::getValue).findFirst().orElse(null);
            if (reason != null) {
                System.out.println("EXPECTED " + name + ": " + field + " (" + reason + ")");
            } else {
                unexpected++;
                System.out.println("DIFFERS  " + name + ": " + field + "\n  DSS   " + a + "\n  rades " + b);
            }
        }
        if (unexpected == 0) {
            System.out.println("ok       " + name + ": " + names.size() + " fields");
        }
        return unexpected;
    }
}
