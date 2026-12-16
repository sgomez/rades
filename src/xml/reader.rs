//! Parses a whole document into the arena, refusing what two readers could see differently.

use super::encoding::is_xml_char;
use super::tree::{Attribute, Document, Element, Kind, Node, NodeId};
use super::{Encoding, MAX_ATTRIBUTES, MAX_DEPTH, MAX_SIZE, XML, XMLNS, XmlError};

impl Document {
    /// Reads a whole file; refuses any DOCTYPE, XML 1.1, unbound prefixes and relative namespaces.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, XmlError> {
        Reader::new(bytes)?.run()
    }
}

struct Reader<'a> {
    src: &'a [u8],
    utf8: Option<&'a str>,
    pos: usize,
    encoding: Encoding,
    bom: bool,
    nodes: Vec<Node>,
    open: Vec<NodeId>,
    scopes: Vec<(String, String)>,
    marks: Vec<usize>,
}

type Raw = (String, String, std::ops::Range<usize>);

impl<'a> Reader<'a> {
    fn new(src: &'a [u8]) -> Result<Self, XmlError> {
        if src.len() > MAX_SIZE {
            return Err(XmlError::Limit("file size"));
        }
        if [
            &[0xFE, 0xFF][..],
            &[0xFF, 0xFE],
            &[0, 0],
            &[0, b'<'],
            &[b'<', 0],
        ]
        .iter()
        .any(|p| src.starts_with(p))
        {
            return Err(XmlError::Encoding("utf-16 or utf-32".into()));
        }
        let bom = src.starts_with(&[0xEF, 0xBB, 0xBF]);
        let mut reader = Reader {
            src,
            utf8: None,
            pos: if bom { 3 } else { 0 },
            encoding: Encoding::Utf8,
            bom,
            nodes: Vec::new(),
            open: Vec::new(),
            scopes: Vec::new(),
            marks: Vec::new(),
        };
        let label = if reader.starts("<?xml")
            && src.get(reader.pos + 5).is_some_and(|&b| is_ws(b.into()))
        {
            reader.declaration()?
        } else {
            None
        };
        reader.encoding = Encoding::from_label(label.as_deref(), bom)?;
        reader.encoding.validate(src)?;
        if reader.encoding == Encoding::Utf8 {
            reader.utf8 = std::str::from_utf8(src).ok();
        }
        Ok(reader)
    }

    fn run(mut self) -> Result<Document, XmlError> {
        self.nodes.push(Node {
            parent: None,
            children: Vec::new(),
            span: 0..self.src.len(),
            kind: Kind::Document,
        });
        self.misc()?;
        if !self.starts("<") || self.pos == self.src.len() {
            return Err(self.err("no root element"));
        }
        self.start_tag(Document::document_node())?;
        while let Some(&parent) = self.open.last() {
            if self.pos >= self.src.len() {
                return Err(self.err("unclosed element"));
            } else if self.starts("</") {
                self.end_tag()?;
            } else if self.starts("<!--") {
                self.comment(parent)?;
            } else if self.starts("<![CDATA[") {
                self.cdata(parent)?;
            } else if self.starts("<?") {
                self.pi(parent)?;
            } else if self.starts("<!DOCTYPE") {
                return Err(XmlError::Doctype);
            } else if self.starts("<!") {
                return Err(self.err("unknown markup"));
            } else if self.starts("<") {
                self.start_tag(parent)?;
            } else {
                self.text(parent)?;
            }
        }
        self.misc()?;
        if self.pos != self.src.len() {
            return Err(self.err("content after the root element"));
        }
        Ok(Document {
            bytes: self.src.to_vec(),
            encoding: self.encoding,
            bom: self.bom,
            nodes: self.nodes,
        })
    }

    fn misc(&mut self) -> Result<(), XmlError> {
        let document = Document::document_node();
        loop {
            self.skip_ws();
            if self.starts("<!--") {
                self.comment(document)?;
            } else if self.starts("<?") {
                self.pi(document)?;
            } else if self.starts("<!DOCTYPE") {
                return Err(XmlError::Doctype);
            } else {
                return Ok(());
            }
        }
    }

    fn declaration(&mut self) -> Result<Option<String>, XmlError> {
        self.pos += 5;
        self.skip_ws();
        self.expect("version")?;
        let version = self.pseudo_attribute()?;
        if version != "1.0" {
            return Err(XmlError::Version(version));
        }
        let mut space = self.skip_ws();
        let mut encoding = None;
        if space && self.starts("encoding") {
            self.pos += 8;
            let label = self.pseudo_attribute()?;
            let valid = label.starts_with(|c: char| c.is_ascii_alphabetic())
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
            if !valid {
                return Err(XmlError::Encoding(label));
            }
            encoding = Some(label);
            space = self.skip_ws();
        }
        if space && self.starts("standalone") {
            self.pos += 10;
            if !matches!(self.pseudo_attribute()?.as_str(), "yes" | "no") {
                return Err(self.err("standalone must be yes or no"));
            }
            self.skip_ws();
        }
        self.expect("?>")?;
        Ok(encoding)
    }

    fn pseudo_attribute(&mut self) -> Result<String, XmlError> {
        self.skip_ws();
        self.expect("=")?;
        self.skip_ws();
        let quote = *self
            .src
            .get(self.pos)
            .ok_or_else(|| self.err("unexpected end"))?;
        if quote != b'"' && quote != b'\'' {
            return Err(self.err("expected a quote"));
        }
        let start = self.pos + 1;
        let len = self.src[start..]
            .iter()
            .position(|&b| b == quote)
            .ok_or_else(|| self.err("unterminated value"))?;
        self.pos = start + len + 1;
        Ok(String::from_utf8_lossy(&self.src[start..start + len]).into_owned())
    }

    fn start_tag(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 1;
        let qname = self.name()?;
        let mut raw: Vec<Raw> = Vec::new();
        let empty = loop {
            let space = self.skip_ws();
            if self.starts("/>") {
                self.pos += 2;
                break true;
            }
            if self.starts(">") {
                self.pos += 1;
                break false;
            }
            if !space {
                return Err(self.err("expected white space before an attribute"));
            }
            let attribute_start = self.pos;
            let name = self.name()?;
            self.skip_ws();
            self.expect("=")?;
            self.skip_ws();
            let value = self.attribute_value()?;
            if raw.iter().any(|(n, _, _)| *n == name) {
                return Err(self.err("repeated attribute"));
            }
            raw.push((name, value, attribute_start..self.pos));
            if raw.len() > MAX_ATTRIBUTES {
                return Err(XmlError::Limit("attributes in a start tag"));
            }
        };
        if self.open.len() >= MAX_DEPTH {
            return Err(XmlError::Limit("element depth"));
        }
        let mark = self.scopes.len();
        let (declarations, plain): (Vec<Raw>, Vec<Raw>) = raw
            .into_iter()
            .partition(|(n, _, _)| n == "xmlns" || n.starts_with("xmlns:"));
        let declarations = declarations
            .into_iter()
            .map(|(name, uri, _)| {
                let prefix = name.strip_prefix("xmlns:").unwrap_or("").to_owned();
                check_declaration(&prefix, &uri)?;
                self.scopes.push((prefix.clone(), uri.clone()));
                Ok((prefix, uri))
            })
            .collect::<Result<Vec<_>, XmlError>>()?;
        let (prefix, local) = self.split(&qname)?;
        let namespace = self.resolve(&prefix)?;
        let mut attributes: Vec<Attribute> = Vec::new();
        for (name, value, span) in plain {
            let (prefix, local) = self.split(&name)?;
            let namespace = if prefix.is_empty() {
                None
            } else {
                self.resolve(&prefix)?
            };
            if attributes
                .iter()
                .any(|a| a.local == local && a.namespace == namespace)
            {
                return Err(self.err("repeated attribute"));
            }
            attributes.push(Attribute {
                prefix,
                local,
                namespace,
                value,
                span,
            });
        }
        let element = Element {
            prefix,
            local,
            namespace,
            attributes,
            declarations,
            start_tag: start..self.pos,
            end_tag: None,
        };
        let id = self.add(parent, start, Kind::Element(element));
        if empty {
            self.scopes.truncate(mark);
        } else {
            self.open.push(id);
            self.marks.push(mark);
        }
        Ok(())
    }

    fn end_tag(&mut self) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 2;
        let name = self.name()?;
        self.skip_ws();
        self.expect(">")?;
        let id = self.open.pop().expect("an element is open");
        let Kind::Element(element) = &mut self.nodes[id.0].kind else {
            unreachable!()
        };
        if element.qname() != name {
            return Err(XmlError::Malformed {
                offset: start,
                reason: "end tag does not match",
            });
        }
        element.end_tag = Some(start..self.pos);
        self.nodes[id.0].span.end = self.pos;
        self.scopes
            .truncate(self.marks.pop().expect("a mark per open element"));
        Ok(())
    }

    fn resolve(&self, prefix: &str) -> Result<Option<String>, XmlError> {
        if prefix == "xml" {
            return Ok(Some(XML.to_owned()));
        }
        if prefix == "xmlns" {
            return Err(XmlError::ReservedNamespace("xmlns prefix on a name".into()));
        }
        match self.scopes.iter().rev().find(|(p, _)| p == prefix) {
            Some((_, uri)) if !uri.is_empty() => Ok(Some(uri.clone())),
            _ if prefix.is_empty() => Ok(None),
            _ => Err(XmlError::UnboundPrefix(prefix.to_owned())),
        }
    }

    fn split(&self, qname: &str) -> Result<(String, String), XmlError> {
        match qname.split_once(':') {
            None => Ok((String::new(), qname.to_owned())),
            Some((p, l)) if !p.is_empty() && !l.is_empty() && !l.contains(':') => {
                Ok((p.to_owned(), l.to_owned()))
            }
            Some(_) => Err(self.err("not a qualified name")),
        }
    }

    fn add(&mut self, parent: NodeId, start: usize, kind: Kind) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node {
            parent: Some(parent),
            children: Vec::new(),
            span: start..self.pos,
            kind,
        });
        self.nodes[parent.0].children.push(id);
        id
    }

    fn comment(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 4;
        let mut text = String::new();
        while !self.starts("--") {
            self.push_char(&mut text)?;
        }
        if !self.starts("-->") {
            return Err(self.err("-- inside a comment"));
        }
        self.pos += 3;
        self.add(parent, start, Kind::Comment(text));
        Ok(())
    }

    fn pi(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 2;
        let target = self.name()?;
        if target.contains(':') || target.eq_ignore_ascii_case("xml") {
            return Err(self.err("reserved processing instruction target"));
        }
        let mut data = String::new();
        if !self.skip_ws() && !self.starts("?>") {
            return Err(self.err("expected white space after the target"));
        }
        while !self.starts("?>") {
            self.push_char(&mut data)?;
        }
        self.pos += 2;
        self.add(parent, start, Kind::Pi { target, data });
        Ok(())
    }

    fn cdata(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 9;
        let mut text = String::new();
        while !self.starts("]]>") {
            self.push_char(&mut text)?;
        }
        self.pos += 3;
        self.add(parent, start, Kind::Text(text));
        Ok(())
    }

    fn text(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        let mut text = String::new();
        while self.pos < self.src.len() && !self.starts("<") {
            if self.starts("]]>") {
                return Err(self.err("]]> in character data"));
            }
            if self.starts("&") {
                text.push(self.reference()?);
            } else {
                self.push_char(&mut text)?;
            }
        }
        self.add(parent, start, Kind::Text(text));
        Ok(())
    }

    fn attribute_value(&mut self) -> Result<String, XmlError> {
        let quote = self.bump().ok_or_else(|| self.err("unexpected end"))?;
        if quote != '"' && quote != '\'' {
            return Err(self.err("expected a quote"));
        }
        let mut value = String::new();
        loop {
            match self.peek() {
                None => return Err(self.err("unterminated attribute value")),
                Some(c) if c == quote => {
                    self.bump();
                    return Ok(value);
                }
                Some('<') => return Err(self.err("< in an attribute value")),
                Some('&') => value.push(self.reference()?),
                Some(_) => {
                    self.push_char(&mut value)?;
                    if value.ends_with(['\n', '\t']) {
                        value.pop();
                        value.push(' ');
                    }
                }
            }
        }
    }

    fn reference(&mut self) -> Result<char, XmlError> {
        let start = self.pos;
        self.pos += 1;
        let end = self.src[self.pos..]
            .iter()
            .position(|&b| b == b';')
            .ok_or_else(|| self.err("unterminated reference"))?;
        let body = self.encoding.decode(&self.src[self.pos..self.pos + end]);
        self.pos += end + 1;
        let bad = XmlError::Malformed {
            offset: start,
            reason: "invalid reference",
        };
        let code = if let Some(hex) = body.strip_prefix("#x") {
            u32::from_str_radix(hex, 16)
                .ok()
                .filter(|_| hex.chars().all(|c| c.is_ascii_hexdigit()))
        } else if let Some(dec) = body.strip_prefix('#') {
            dec.parse()
                .ok()
                .filter(|_| dec.chars().all(|c| c.is_ascii_digit()))
        } else {
            return match body.as_str() {
                "lt" => Ok('<'),
                "gt" => Ok('>'),
                "amp" => Ok('&'),
                "apos" => Ok('\''),
                "quot" => Ok('"'),
                _ => Err(XmlError::Malformed {
                    offset: start,
                    reason: "undeclared entity",
                }),
            };
        };
        code.and_then(char::from_u32)
            .filter(|&c| is_xml_char(c))
            .ok_or(bad)
    }

    /// Takes one character, turning CRLF and CR into LF.
    fn push_char(&mut self, out: &mut String) -> Result<(), XmlError> {
        match self.bump() {
            None => Err(self.err("unexpected end")),
            Some('\r') => {
                if self.peek() == Some('\n') {
                    self.bump();
                }
                out.push('\n');
                Ok(())
            }
            Some(c) => {
                out.push(c);
                Ok(())
            }
        }
    }

    fn name(&mut self) -> Result<String, XmlError> {
        let start = self.pos;
        match self.peek() {
            Some(c) if is_name_start(c) => self.bump(),
            _ => return Err(self.err("expected a name")),
        };
        while self.peek().is_some_and(is_name_char) {
            self.bump();
        }
        Ok(self.encoding.decode(&self.src[start..self.pos]))
    }

    fn peek(&self) -> Option<char> {
        match self.utf8 {
            Some(text) => text[self.pos..].chars().next(),
            None => self.src.get(self.pos).map(|&b| char::from(b)),
        }
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += if self.utf8.is_some() { c.len_utf8() } else { 1 };
        Some(c)
    }

    fn starts(&self, s: &str) -> bool {
        self.src[self.pos..].starts_with(s.as_bytes())
    }

    fn expect(&mut self, s: &'static str) -> Result<(), XmlError> {
        if !self.starts(s) {
            return Err(self.err("unexpected character"));
        }
        self.pos += s.len();
        Ok(())
    }

    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while self.src.get(self.pos).is_some_and(|&b| is_ws(b.into())) {
            self.pos += 1;
        }
        self.pos > start
    }

    fn err(&self, reason: &'static str) -> XmlError {
        XmlError::Malformed {
            offset: self.pos,
            reason,
        }
    }
}

fn check_declaration(prefix: &str, uri: &str) -> Result<(), XmlError> {
    let reserved = |what: &str| Err(XmlError::ReservedNamespace(what.to_owned()));
    if prefix == "xmlns" || uri == XMLNS {
        return reserved("xmlns");
    }
    if (prefix == "xml") != (uri == XML) {
        return reserved("xml");
    }
    if uri.is_empty() {
        return if prefix.is_empty() {
            Ok(())
        } else {
            Err(XmlError::Malformed {
                offset: 0,
                reason: "a prefix cannot be undeclared in xml 1.0",
            })
        };
    }
    let scheme = uri.split_once(':').map(|(s, _)| s);
    let absolute = scheme.is_some_and(|s| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    if absolute {
        Ok(())
    } else {
        Err(XmlError::RelativeNamespace(uri.to_owned()))
    }
}

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn is_name_start(c: char) -> bool {
    matches!(c, ':' | 'A'..='Z' | '_' | 'a'..='z' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}'
        | '\u{F8}'..='\u{2FF}' | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}'
        | '\u{200C}'..='\u{200D}' | '\u{2070}'..='\u{218F}' | '\u{2C00}'..='\u{2FEF}'
        | '\u{3001}'..='\u{D7FF}' | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}'
        | '\u{10000}'..='\u{EFFFF}')
}

fn is_name_char(c: char) -> bool {
    is_name_start(c)
        || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}')
}
