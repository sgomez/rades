//! Parses the characters of a document into the arena (XML 1.0 and Namespaces in XML 1.0).

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::declaration::is_space;
use super::encoding::is_xml_char;
use super::tree::{Attribute, Element, Kind, Node, NodeId};
use super::{MAX_DEPTH, MAX_ITEMS, XML, XMLNS, XmlError};

const DOCUMENT: NodeId = NodeId(0);

pub(super) struct Reader<'a> {
    text: &'a str,
    pos: usize,
    nodes: Vec<Node>,
    items: usize,
    open: Vec<NodeId>,
    /// The namespaces each prefix is bound to, innermost last.
    bindings: HashMap<String, Vec<String>>,
    /// The prefixes each open element declares.
    declared: Vec<Vec<String>>,
}

struct Raw {
    name: String,
    value: String,
    span: Range<usize>,
}

impl<'a> Reader<'a> {
    /// A reader of `text` from `pos`, where the XML declaration ends.
    pub(super) fn new(text: &'a str, pos: usize) -> Self {
        Self {
            text,
            pos,
            nodes: Vec::new(),
            items: 0,
            open: Vec::new(),
            bindings: HashMap::new(),
            declared: Vec::new(),
        }
    }

    pub(super) fn run(mut self) -> Result<Vec<Node>, XmlError> {
        self.nodes.push(Node {
            parent: None,
            children: Vec::new(),
            span: 0..self.text.len(),
            kind: Kind::Document,
        });
        self.misc()?;
        if !self.starts("<") {
            return Err(self.err("expected the root element"));
        }
        self.start_tag(DOCUMENT)?;
        while let Some(&parent) = self.open.last() {
            if self.pos >= self.text.len() {
                return Err(self.err("unclosed element"));
            } else if self.starts("</") {
                self.end_tag()?;
            } else if self.starts("<!--") {
                self.comment(parent)?;
            } else if self.starts("<![CDATA[") {
                self.cdata(parent)?;
            } else if self.starts("<?") {
                self.pi(parent)?;
            } else if self.starts("<!") {
                return Err(self.err("unknown markup"));
            } else if self.starts("<") {
                self.start_tag(parent)?;
            } else {
                self.text(parent)?;
            }
        }
        self.misc()?;
        if self.pos != self.text.len() {
            return Err(self.err("content after the root element"));
        }
        Ok(self.nodes)
    }

    /// Comments, processing instructions and white space around the root element.
    fn misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_space();
            if self.starts("<!--") {
                self.comment(DOCUMENT)?;
            } else if self.starts("<?") {
                self.pi(DOCUMENT)?;
            } else if self.starts("<!DOCTYPE") {
                return Err(XmlError::Doctype { offset: self.pos });
            } else {
                return Ok(());
            }
        }
    }

    fn start_tag(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 1;
        let qname = self.name()?;
        let mut raw: Vec<Raw> = Vec::new();
        let mut names = HashSet::new();
        let empty = loop {
            let space = self.skip_space();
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
            let at = self.pos;
            let name = self.name()?;
            self.skip_space();
            self.expect("=")?;
            self.skip_space();
            let value = self.attribute_value()?;
            if !names.insert(name.clone()) {
                return Err(malformed(at, "repeated attribute"));
            }
            self.count()?;
            raw.push(Raw {
                name,
                value,
                span: at..self.pos,
            });
        };
        if self.open.len() >= MAX_DEPTH {
            return Err(XmlError::Limit("element depth"));
        }
        let (declarations, plain): (Vec<Raw>, Vec<Raw>) = raw
            .into_iter()
            .partition(|r| r.name == "xmlns" || r.name.starts_with("xmlns:"));
        let mut prefixes = Vec::new();
        let mut bound = Vec::new();
        for Raw { name, value, span } in declarations {
            let prefix = match name.strip_prefix("xmlns:") {
                Some(prefix) if prefix.is_empty() || prefix.contains(':') => {
                    return Err(malformed(span.start, "not a qualified name"));
                }
                Some(prefix) => prefix.to_owned(),
                None => String::new(),
            };
            check_declaration(&prefix, &value, span.start)?;
            self.bindings
                .entry(prefix.clone())
                .or_default()
                .push(value.clone());
            prefixes.push(prefix.clone());
            bound.push((prefix, value));
        }
        let (prefix, local) = split(&qname, start)?;
        let namespace = self.resolve(&prefix, start)?;
        let mut attributes: Vec<Attribute> = Vec::new();
        let mut expanded = HashSet::new();
        for Raw { name, value, span } in plain {
            let (prefix, local) = split(&name, span.start)?;
            let namespace = if prefix.is_empty() {
                None
            } else {
                self.resolve(&prefix, span.start)?
            };
            if !expanded.insert((namespace.clone(), local.clone())) {
                return Err(malformed(span.start, "repeated attribute"));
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
            declarations: bound,
            start_tag: start..self.pos,
            end_tag: None,
        };
        let id = self.add(parent, start, Kind::Element(element))?;
        if empty {
            self.unbind(&prefixes);
        } else {
            self.open.push(id);
            self.declared.push(prefixes);
        }
        Ok(())
    }

    fn end_tag(&mut self) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 2;
        let name = self.name()?;
        self.skip_space();
        self.expect(">")?;
        let id = self.open.pop().expect("an element is open");
        let node = &mut self.nodes[id.0];
        let Kind::Element(element) = &mut node.kind else {
            unreachable!("only elements are open")
        };
        let matches = if element.prefix.is_empty() {
            name == element.local
        } else {
            name.strip_prefix(element.prefix.as_str())
                .and_then(|rest| rest.strip_prefix(':'))
                == Some(element.local.as_str())
        };
        if !matches {
            return Err(malformed(start, "end tag does not match the start tag"));
        }
        element.end_tag = Some(start..self.pos);
        node.span.end = self.pos;
        let prefixes = self.declared.pop().expect("declarations per open element");
        self.unbind(&prefixes);
        Ok(())
    }

    fn unbind(&mut self, prefixes: &[String]) {
        for prefix in prefixes {
            if let Some(uris) = self.bindings.get_mut(prefix) {
                uris.pop();
            }
        }
    }

    fn resolve(&self, prefix: &str, at: usize) -> Result<Option<String>, XmlError> {
        match prefix {
            "xml" => return Ok(Some(XML.to_owned())),
            "xmlns" => {
                return Err(malformed(
                    at,
                    "the xmlns prefix names no element or attribute",
                ));
            }
            _ => {}
        }
        match self.bindings.get(prefix).and_then(|uris| uris.last()) {
            Some(uri) if !uri.is_empty() => Ok(Some(uri.clone())),
            _ if prefix.is_empty() => Ok(None),
            _ => Err(malformed(at, "prefix not bound to a namespace")),
        }
    }

    fn add(&mut self, parent: NodeId, start: usize, kind: Kind) -> Result<NodeId, XmlError> {
        self.count()?;
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node {
            parent: Some(parent),
            children: Vec::new(),
            span: start..self.pos,
            kind,
        });
        self.nodes[parent.0].children.push(id);
        Ok(id)
    }

    fn count(&mut self) -> Result<(), XmlError> {
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(XmlError::Limit("nodes and attributes"));
        }
        Ok(())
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
        self.add(parent, start, Kind::Comment(text))?;
        Ok(())
    }

    fn pi(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        self.pos += 2;
        let target = self.name()?;
        if target.contains(':') || target.eq_ignore_ascii_case("xml") {
            return Err(malformed(start, "reserved processing instruction target"));
        }
        if !self.skip_space() && !self.starts("?>") {
            return Err(self.err("expected white space after the target"));
        }
        let mut data = String::new();
        while !self.starts("?>") {
            self.push_char(&mut data)?;
        }
        self.pos += 2;
        self.add(parent, start, Kind::Pi { target, data })?;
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
        self.add(parent, start, Kind::Text(text))?;
        Ok(())
    }

    fn text(&mut self, parent: NodeId) -> Result<(), XmlError> {
        let start = self.pos;
        let mut text = String::new();
        while self.pos < self.text.len() && !self.starts("<") {
            if self.starts("]]>") {
                return Err(self.err("]]> in character data"));
            }
            if self.starts("&") {
                text.push(self.reference()?);
            } else {
                self.push_char(&mut text)?;
            }
        }
        self.add(parent, start, Kind::Text(text))?;
        Ok(())
    }

    fn attribute_value(&mut self) -> Result<String, XmlError> {
        let Some(quote @ ('"' | '\'')) = self.peek() else {
            return Err(self.err("expected a quote"));
        };
        self.pos += 1;
        let mut value = String::new();
        loop {
            match self.peek() {
                None => return Err(self.err("unterminated attribute value")),
                Some(c) if c == quote => {
                    self.pos += 1;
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

    /// A character or predefined entity reference; any other entity is undeclared.
    fn reference(&mut self) -> Result<char, XmlError> {
        let start = self.pos;
        self.pos += 1;
        let c = if self.starts("#") {
            self.pos += 1;
            let radix = if self.starts("x") {
                self.pos += 1;
                16
            } else {
                10
            };
            let digits = self.pos;
            let mut code: u32 = 0;
            while let Some(digit) = self.peek().and_then(|c| c.to_digit(radix)) {
                code = code.saturating_mul(radix).saturating_add(digit);
                self.pos += 1;
            }
            (self.pos > digits)
                .then_some(code)
                .and_then(char::from_u32)
                .filter(|&c| is_xml_char(c))
                .ok_or_else(|| malformed(start, "invalid character reference"))?
        } else {
            match self.name()?.as_str() {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "apos" => '\'',
                "quot" => '"',
                _ => return Err(malformed(start, "undeclared entity")),
            }
        };
        self.expect(";")?;
        Ok(c)
    }

    /// Takes one character, turning CRLF and CR into LF.
    fn push_char(&mut self, out: &mut String) -> Result<(), XmlError> {
        let c = self.peek().ok_or_else(|| self.err("unexpected end"))?;
        self.pos += c.len_utf8();
        if c == '\r' {
            if self.starts("\n") {
                self.pos += 1;
            }
            out.push('\n');
        } else {
            out.push(c);
        }
        Ok(())
    }

    fn name(&mut self) -> Result<String, XmlError> {
        let start = self.pos;
        if !self.peek().is_some_and(is_name_start) {
            return Err(self.err("expected a name"));
        }
        let rest = &self.text[start..];
        let len = rest.find(|c| !is_name_char(c)).unwrap_or(rest.len());
        self.pos += len;
        Ok(rest[..len].to_owned())
    }

    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }

    fn starts(&self, s: &str) -> bool {
        self.text[self.pos..].starts_with(s)
    }

    fn expect(&mut self, s: &'static str) -> Result<(), XmlError> {
        if !self.starts(s) {
            return Err(self.err("unexpected character"));
        }
        self.pos += s.len();
        Ok(())
    }

    fn skip_space(&mut self) -> bool {
        let rest = &self.text[self.pos..];
        let skipped = rest.len() - rest.trim_start_matches(is_space).len();
        self.pos += skipped;
        skipped > 0
    }

    fn err(&self, reason: &'static str) -> XmlError {
        malformed(self.pos, reason)
    }
}

fn malformed(offset: usize, reason: &'static str) -> XmlError {
    XmlError::Malformed { offset, reason }
}

/// A qualified name as prefix (`""` for none) and local part.
fn split(qname: &str, at: usize) -> Result<(String, String), XmlError> {
    match qname.split_once(':') {
        None => Ok((String::new(), qname.to_owned())),
        Some((prefix, local))
            if !prefix.is_empty() && !local.is_empty() && !local.contains(':') =>
        {
            Ok((prefix.to_owned(), local.to_owned()))
        }
        Some(_) => Err(malformed(at, "not a qualified name")),
    }
}

fn check_declaration(prefix: &str, uri: &str, at: usize) -> Result<(), XmlError> {
    if prefix == "xmlns" || uri == XMLNS {
        return Err(malformed(
            at,
            "the xmlns prefix and namespace cannot be declared",
        ));
    }
    if (prefix == "xml") != (uri == XML) {
        return Err(malformed(
            at,
            "the xml prefix and namespace go only together",
        ));
    }
    if uri.is_empty() {
        return if prefix.is_empty() {
            Ok(())
        } else {
            Err(malformed(at, "a prefix cannot be undeclared in xml 1.0"))
        };
    }
    let scheme = uri.split_once(':').map(|(scheme, _)| scheme);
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
