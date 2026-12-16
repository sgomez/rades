//! Our own inputs: a plain document and the awkward ones.

/// `(file name, bytes)` of every input.
pub fn all() -> Vec<(&'static str, Vec<u8>)> {
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nota id=\"n\">\n  <texto id=\"t\">Señal ñ € 漢字</texto>\n  <firmas id=\"f\"></firmas>\n</nota>\n"
            .as_bytes(),
    );
    let mut latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<carta id=\"c\">\n  <cuerpo id=\"b\">Espa".to_vec();
    latin1.extend_from_slice(&[0xF1, b'a', b' ', 0xE1, 0xE9, 0xED]);
    latin1.extend_from_slice(b"</cuerpo>\n  <firmas id=\"f\"></firmas>\n</carta>\n");
    let binary: Vec<u8> = (0..=255u8).chain(0..=255u8).collect();
    vec![
        ("plain.input.xml", PLAIN.as_bytes().to_vec()),
        (
            "no-declaration.input.xml",
            NO_DECLARATION.as_bytes().to_vec(),
        ),
        ("bom.input.xml", bom),
        ("latin1.input.xml", latin1),
        ("prefixes.input.xml", PREFIXES.as_bytes().to_vec()),
        ("misc.input.xml", MISC.as_bytes().to_vec()),
        (
            "xml-attributes.input.xml",
            XML_ATTRIBUTES.as_bytes().to_vec(),
        ),
        ("empty-root.input.xml", b"<r/>".to_vec()),
        ("qnames.input.xml", QNAMES.as_bytes().to_vec()),
        ("crlf.input.xml", CRLF.as_bytes().to_vec()),
        ("empty-parent.input.xml", EMPTY_PARENT.as_bytes().to_vec()),
        ("binary.input.bin", binary),
    ]
}

const PLAIN: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<invoice xmlns="urn:rades:trial" id="root">
  <header id="h1"><number>42</number><date>2026-12-16</date></header>
  <lines id="l1">
    <line amount="10.00">one</line>
    <line amount="20.50">two</line>
  </lines>
  <signatures id="s1"></signatures>
</invoice>
"#;

const NO_DECLARATION: &str = "<order id=\"o\"><item id=\"i\">book</item></order>";

const PREFIXES: &str = r#"<a:doc xmlns:a="urn:a" xmlns:ds="urn:not-dsig" xmlns:xades="urn:not-xades">
  <a:item xmlns:a="urn:other" id="i1"><ds:x>a ds that is not XMLDSig</ds:x></a:item>
  <b xmlns="urn:b"><c xmlns="" id="c1">no default namespace</c></b>
  <a:slot id="s1"></a:slot>
</a:doc>"#;

const MISC: &str = "<?xml version=\"1.0\"?>\n<!-- before the root -->\n<?app before?>\n<doc id=\"d\"><!-- inner -->\
<?app inside?><![CDATA[<raw> & ]]> stuff ]]&gt;line&#13;\nnext<e a=\"x&#13;y&#9;z\" id=\"e1\"/>\
<sigs id=\"g\"><!-- keep --></sigs></doc>\n<!-- after the root -->\n";

const XML_ATTRIBUTES: &str = r#"<doc xml:lang="es" xml:space="preserve" xml:base="http://example.org/a/" xmlns:x="urn:x">
  <section xml:base="b/" xml:id="sec">
    <x:p id="p1">text</x:p>
    <sigs id="sg"></sigs>
  </section>
</doc>"#;

const QNAMES: &str = r#"<doc xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:t="urn:types">
  <v xsi:type="t:Foo" id="v1">t:Bar</v>
</doc>"#;

const CRLF: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<doc id=\"d\">\r\n  <p a=\"1\"   b='2'>text</p>\r\n</doc>\r\n";

const EMPTY_PARENT: &str = "<doc><slot id=\"slot\"/></doc>";
