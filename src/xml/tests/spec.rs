//! Examples of C14N 1.0 §3 (W3C), adapted where they rely on a DTD, which the reader refuses.
//!
//! Skipped: 3.5 (entity declarations) and 3.7 (an `XPath` node set beyond subtrees).

use super::{METHODS, output, whole};
use crate::xml::Document;
use crate::xml::c14n::{Canonicalization, Method, NodeSet};

/// 3.1 without its `<!DOCTYPE doc SYSTEM "doc.dtd">`, which changes no output.
const PIS_AND_COMMENTS: &str = "<?xml version=\"1.0\"?>\n\n<?xml-stylesheet   href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n\n<doc>Hello, world!<!-- Comment 1 --></doc>\n\n<?pi-without-data     ?>\n\n<!-- Comment 2 -->\n\n<!-- Comment 3 -->\n";

#[test]
fn pis_comments_and_outside_of_the_root() {
    for method in METHODS {
        assert_eq!(
            whole(PIS_AND_COMMENTS, method, false),
            "<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n<doc>Hello, world!</doc>\n<?pi-without-data?>"
        );
        assert_eq!(
            whole(PIS_AND_COMMENTS, method, true),
            "<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n<doc>Hello, world!<!-- Comment 1 --></doc>\n<?pi-without-data?>\n<!-- Comment 2 -->\n<!-- Comment 3 -->"
        );
    }
}

#[test]
fn whitespace_in_content() {
    let xml = "<doc>\n   <clean>   </clean>\n   <dirty>   A   B   </dirty>\n   <mixed>\n      A\n      <clean>   </clean>\n      B\n      <dirty>   A   B   </dirty>\n      C\n   </mixed>\n</doc>";
    for method in METHODS {
        assert_eq!(whole(xml, method, false), xml);
    }
}

/// 3.3 with the default attribute of `e9` written out; exclusive drops the unused `a`.
#[test]
fn start_and_end_tags() {
    let xml = r#"<doc>
   <e1   />
   <e2   ></e2>
   <e3    name = "elem3"   id="elem3"    />
   <e4    name="elem4"   id="elem4"    ></e4>
   <e5 a:attr="out" b:attr="sorted" attr2="all" attr="I'm"
       xmlns:b="http://www.ietf.org"
       xmlns:a="http://www.w3.org"
       xmlns="http://www.uvic.ca"/>
   <e6 xmlns="" xmlns:a="http://www.w3.org">
       <e7 xmlns="http://www.ietf.org">
           <e8 xmlns="" xmlns:a="http://www.w3.org">
               <e9 xmlns="" xmlns:a="http://www.ietf.org" attr="default"/>
           </e8>
       </e7>
   </e6>
</doc>"#;
    let expected = r#"<doc>
   <e1></e1>
   <e2></e2>
   <e3 id="elem3" name="elem3"></e3>
   <e4 id="elem4" name="elem4"></e4>
   <e5 xmlns="http://www.uvic.ca" xmlns:a="http://www.w3.org" xmlns:b="http://www.ietf.org" attr="I'm" attr2="all" b:attr="sorted" a:attr="out"></e5>
   <e6 xmlns:a="http://www.w3.org">
       <e7 xmlns="http://www.ietf.org">
           <e8 xmlns="">
               <e9 xmlns:a="http://www.ietf.org" attr="default"></e9>
           </e8>
       </e7>
   </e6>
</doc>"#;
    assert_eq!(whole(xml, Method::Inclusive10, false), expected);
    assert_eq!(whole(xml, Method::Inclusive11, false), expected);
    let exclusive = expected
        .replace("<e6 xmlns:a=\"http://www.w3.org\">", "<e6>")
        .replace("<e9 xmlns:a=\"http://www.ietf.org\" ", "<e9 ");
    assert_eq!(whole(xml, Method::Exclusive, false), exclusive);
}

/// 3.4 without the DTD: `normId/@id` is CDATA, so it keeps its spaces like `norm/@attr`.
#[test]
fn character_modifications_and_references() {
    let xml = "<doc>\n   <text>First line&#x0d;&#10;Second line</text>\n   <value>&#x32;</value>\n   <compute><![CDATA[value>\"0\" && value<\"10\" ?\"valid\":\"error\"]]></compute>\n   <compute expr='value>\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"'>valid</compute>\n   <norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n   <normId id=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n</doc>";
    let expected = "<doc>\n   <text>First line&#xD;\nSecond line</text>\n   <value>2</value>\n   <compute>value&gt;\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"</compute>\n   <compute expr=\"value>&quot;0&quot; &amp;&amp; value&lt;&quot;10&quot; ?&quot;valid&quot;:&quot;error&quot;\">valid</compute>\n   <norm attr=\" '    &#xD;&#xA;&#x9;   ' \"></norm>\n   <normId id=\" '    &#xD;&#xA;&#x9;   ' \"></normId>\n</doc>";
    for method in METHODS {
        assert_eq!(whole(xml, method, false), expected);
    }
}

#[test]
fn utf8_from_latin1() {
    let doc =
        Document::parse(b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<doc>&#169;\xA9</doc>")
            .unwrap();
    for method in METHODS {
        assert_eq!(
            output(
                &doc,
                &NodeSet::document(),
                &Canonicalization::new(method, false)
            ),
            "<doc>\u{A9}\u{A9}</doc>"
        );
    }
}
