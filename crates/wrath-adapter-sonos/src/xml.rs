//! A tiny, bounded, pure XML reader and writer for the documents a Sonos speaker speaks.
//!
//! UPnP is XML all the way down: a SOAP response is an XML envelope, a GENA `NOTIFY` body is an
//! XML property set whose `LastChange` element is itself escaped XML, and a zone-group document
//! is escaped XML inside a SOAP response. This module is the one place that turns those bytes
//! into values, and it is deliberately small:
//!
//! - **No document type declarations.** A `<!DOCTYPE` or `<!ENTITY` declaration is refused
//!   outright, so entity-expansion tricks ("billion laughs") cannot be expressed at all rather
//!   than being bounded after the fact.
//! - **Every dimension is capped** — document bytes, nesting depth, node count, element text,
//!   name length, attribute count and attribute value length — so a hostile speaker cannot make
//!   the parser allocate without limit.
//! - **Only the five predefined entities and numeric character references are decoded.** An
//!   unknown entity is an error, never a literal pass-through, so nothing a speaker writes can
//!   be smuggled past the decoder as markup.
//! - **Namespace prefixes are kept verbatim** and exposed through [`Element::local_name`], which
//!   is what every caller in this crate matches on (`s:Body`, `u:PlayResponse`, `e:property`).
//!
//! Nothing here opens a socket, reads a clock or takes a lock: bytes in, [`Element`] out.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_sonos::xml;
//!
//! let doc = xml::parse(br#"<s:Envelope><s:Body><u:GetVolumeResponse><CurrentVolume>42</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>"#)?;
//! let body = doc.child("Body").expect("body element");
//! let response = body.child("GetVolumeResponse").expect("response element");
//! assert_eq!(response.text_of_descendant("CurrentVolume"), Some("42"));
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

use wrath_adapter_sdk::pure::AlgebraError;

/// Largest XML document this parser will read, in bytes.
///
/// A Sonos `ZoneGroupState` for a large household is a few kilobytes; 256 KiB is two orders of
/// magnitude more than any real document and still small enough that a hostile peer cannot make
/// the adapter allocate freely.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Deepest element nesting accepted.
pub const MAX_DEPTH: usize = 24;

/// Most elements accepted in one document.
pub const MAX_NODES: usize = 4096;

/// Largest decoded text content of a single element, in bytes.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

/// Longest element or attribute name accepted, in bytes.
pub const MAX_NAME_BYTES: usize = 64;

/// Most attributes accepted on one element.
pub const MAX_ATTRIBUTES: usize = 64;

/// Longest decoded attribute value accepted, in bytes.
pub const MAX_ATTRIBUTE_VALUE_BYTES: usize = 8192;

/// Longest entity body accepted between `&` and `;`, in bytes.
///
/// The longest predefined name is `quot`; a numeric reference needs at most `#x10FFFF`.
pub const MAX_ENTITY_BYTES: usize = 12;

/// One parsed XML element: its qualified name, attributes, text and children.
///
/// Attribute order and child order are document order, so two parses of the same bytes produce
/// equal values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Element {
    /// The qualified name exactly as written, including any namespace prefix.
    pub name: String,
    /// Attributes in document order, as `(qualified name, decoded value)`.
    pub attributes: Vec<(String, String)>,
    /// Decoded character data directly inside this element, concatenated across text runs.
    pub text: String,
    /// Child elements in document order.
    pub children: Vec<Element>,
}

impl Element {
    /// The name without its namespace prefix (`s:Body` is `Body`).
    #[must_use]
    pub fn local_name(&self) -> &str {
        match self.name.split_once(':') {
            Some((_, local)) => local,
            None => self.name.as_str(),
        }
    }

    /// The value of one attribute, matched on its qualified name.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The value of one attribute, matched on its local name (`val`, not `e:val`).
    #[must_use]
    pub fn attribute_local(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key.rsplit(':').next() == Some(name))
            .map(|(_, value)| value.as_str())
    }

    /// The first direct child with this local name.
    #[must_use]
    pub fn child(&self, local_name: &str) -> Option<&Element> {
        self.children
            .iter()
            .find(|child| child.local_name() == local_name)
    }

    /// Every direct child with this local name, in document order.
    pub fn children_named<'a>(&'a self, local_name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children
            .iter()
            .filter(move |child| child.local_name() == local_name)
    }

    /// Every descendant with this local name, breadth first, in a deterministic order.
    #[must_use]
    pub fn descendants_named(&self, local_name: &str) -> Vec<&Element> {
        let mut found: Vec<&Element> = Vec::new();
        let mut queue: Vec<&Element> = self.children.iter().collect();
        while !queue.is_empty() {
            let mut next: Vec<&Element> = Vec::new();
            for element in queue {
                if element.local_name() == local_name {
                    found.push(element);
                }
                next.extend(element.children.iter());
            }
            queue = next;
        }
        found
    }

    /// The first descendant with this local name, breadth first.
    #[must_use]
    pub fn descendant(&self, local_name: &str) -> Option<&Element> {
        let mut queue: Vec<&Element> = self.children.iter().collect();
        while !queue.is_empty() {
            let mut next: Vec<&Element> = Vec::new();
            for element in queue {
                if element.local_name() == local_name {
                    return Some(element);
                }
                next.extend(element.children.iter());
            }
            queue = next;
        }
        None
    }

    /// The trimmed text of the first descendant with this local name.
    #[must_use]
    pub fn text_of_descendant(&self, local_name: &str) -> Option<&str> {
        self.descendant(local_name)
            .map(|element| element.text.trim())
    }
}

/// Parses one XML document into its root [`Element`].
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the document is too large, is not valid UTF-8, declares a
/// document type or entity, nests too deeply, holds too many nodes, carries an unknown entity,
/// or is not well formed.
pub fn parse(bytes: &[u8]) -> Result<Element, AlgebraError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(decode(format!(
            "xml document is {} bytes, over the {MAX_DOCUMENT_BYTES} byte cap",
            bytes.len()
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| decode("xml document is not valid UTF-8"))?;
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(decode(
            "xml document type and entity declarations are refused",
        ));
    }

    let mut reader = Reader {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    reader.skip_misc()?;
    let root = reader.element(0)?;
    reader.skip_misc()?;
    if reader.pos != reader.bytes.len() {
        return Err(decode(
            "xml document has trailing content after the root element",
        ));
    }
    Ok(root)
}

/// Escapes character data for inclusion in an XML text node.
///
/// Characters that XML 1.0 cannot represent (control characters, unpaired surrogates) are
/// dropped rather than escaped, because there is no escape for them.
#[must_use]
pub fn escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if !is_xml_char(ch) {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes a value for inclusion in a double-quoted XML attribute.
#[must_use]
pub fn escape_attribute(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if !is_xml_char(ch) {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Returns `true` for a character XML 1.0 can represent.
#[must_use]
pub fn is_xml_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{9}' | '\u{A}' | '\u{D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

/// Decodes the five predefined entities and numeric character references.
///
/// # Errors
///
/// [`AlgebraError::Decode`] for an unterminated entity, an over-long entity body, an unknown
/// entity name, or a numeric reference that is not a character XML can represent.
pub fn decode_entities(raw: &str) -> Result<String, AlgebraError> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }

    let mut out = String::with_capacity(raw.len());
    let mut index = 0usize;
    while index < raw.len() {
        let ch = raw[index..]
            .chars()
            .next()
            .expect("index is a char boundary");
        if ch != '&' {
            out.push(ch);
            index += ch.len_utf8();
            continue;
        }

        let rest = &raw[index + 1..];
        let end = rest
            .find(';')
            .ok_or_else(|| decode("unterminated xml entity reference"))?;
        if end > MAX_ENTITY_BYTES {
            return Err(decode("xml entity reference is too long"));
        }
        let name = &rest[..end];
        out.push_str(&decode_entity(name)?);
        index += 1 + end + 1;
    }
    Ok(out)
}

/// Resolves one entity body (the text between `&` and `;`).
fn decode_entity(name: &str) -> Result<String, AlgebraError> {
    match name {
        "amp" => return Ok("&".to_owned()),
        "lt" => return Ok("<".to_owned()),
        "gt" => return Ok(">".to_owned()),
        "quot" => return Ok("\"".to_owned()),
        "apos" => return Ok("'".to_owned()),
        _ => {}
    }

    let Some(digits) = name.strip_prefix('#') else {
        return Err(decode("unknown xml entity reference"));
    };
    let hex = digits
        .strip_prefix('x')
        .or_else(|| digits.strip_prefix('X'));
    let code = match hex {
        Some(hex) => u32::from_str_radix(hex, 16).map_err(|_| decode("malformed hex entity"))?,
        None => digits
            .parse::<u32>()
            .map_err(|_| decode("malformed numeric entity"))?,
    };
    let ch = char::from_u32(code).ok_or_else(|| decode("entity is not a unicode scalar value"))?;
    if !is_xml_char(ch) {
        return Err(decode("entity names a character xml cannot represent"));
    }
    Ok(ch.to_string())
}

/// Returns `true` for a byte that may appear in an element or attribute name.
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.')
}

/// Cursor over one document.
struct Reader<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl Reader<'_> {
    /// Skips whitespace, processing instructions and comments.
    fn skip_misc(&mut self) -> Result<(), AlgebraError> {
        loop {
            self.skip_whitespace();
            if self.starts_with("<?") {
                self.skip_past("?>")?;
                continue;
            }
            if self.starts_with("<!--") {
                self.skip_past("-->")?;
                continue;
            }
            return Ok(());
        }
    }

    fn skip_whitespace(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn starts_with(&self, needle: &str) -> bool {
        self.bytes[self.pos..].starts_with(needle.as_bytes())
    }

    fn skip_past(&mut self, terminator: &str) -> Result<(), AlgebraError> {
        let rest = &self.text[self.pos..];
        let offset = rest
            .find(terminator)
            .ok_or_else(|| decode("unterminated xml construct"))?;
        self.pos += offset + terminator.len();
        Ok(())
    }

    fn expect(&mut self, byte: u8) -> Result<(), AlgebraError> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != byte {
            return Err(decode(format!(
                "expected '{}' in xml document",
                byte as char
            )));
        }
        self.pos += 1;
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Reads an element or attribute name.
    fn name(&mut self) -> Result<String, AlgebraError> {
        let start = self.pos;
        while self.pos < self.bytes.len() && is_name_byte(self.bytes[self.pos]) {
            self.pos += 1;
        }
        let len = self.pos - start;
        if len == 0 {
            return Err(decode("empty xml name"));
        }
        if len > MAX_NAME_BYTES {
            return Err(decode("xml name is over the length cap"));
        }
        Ok(self.text[start..self.pos].to_owned())
    }

    /// Parses one element starting at its `<`.
    fn element(&mut self, depth: usize) -> Result<Element, AlgebraError> {
        if depth > MAX_DEPTH {
            return Err(decode(format!("xml nesting exceeds depth {MAX_DEPTH}")));
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(decode(format!("xml document exceeds {MAX_NODES} nodes")));
        }

        self.expect(b'<')?;
        let name = self.name()?;

        let mut attributes: Vec<(String, String)> = Vec::new();
        loop {
            self.skip_whitespace();
            match self.peek() {
                Some(b'/') => {
                    self.pos += 1;
                    self.expect(b'>')?;
                    return Ok(Element {
                        name,
                        attributes,
                        text: String::new(),
                        children: Vec::new(),
                    });
                }
                Some(b'>') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {}
                None => return Err(decode("unterminated xml start tag")),
            }

            let attribute_name = self.name()?;
            self.skip_whitespace();
            self.expect(b'=')?;
            self.skip_whitespace();
            let quote = self
                .peek()
                .filter(|byte| *byte == b'"' || *byte == b'\'')
                .ok_or_else(|| decode("xml attribute value must be quoted"))?;
            self.pos += 1;
            let start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != quote {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() {
                return Err(decode("unterminated xml attribute value"));
            }
            let raw = &self.text[start..self.pos];
            self.pos += 1;

            let value = decode_entities(raw)?;
            if value.len() > MAX_ATTRIBUTE_VALUE_BYTES {
                return Err(decode("xml attribute value is over the length cap"));
            }
            if attributes.len() >= MAX_ATTRIBUTES {
                return Err(decode(format!(
                    "xml element carries more than {MAX_ATTRIBUTES} attributes"
                )));
            }
            attributes.push((attribute_name, value));
        }

        let mut children: Vec<Element> = Vec::new();
        let mut text = String::new();
        loop {
            if self.pos >= self.bytes.len() {
                return Err(decode(format!("unclosed xml element '{name}'")));
            }
            if self.starts_with("</") {
                self.pos += 2;
                let close = self.name()?;
                self.skip_whitespace();
                self.expect(b'>')?;
                if close != name {
                    return Err(decode("mismatched xml end tag"));
                }
                break;
            }
            if self.starts_with("<!--") {
                self.skip_past("-->")?;
                continue;
            }
            if self.starts_with("<![CDATA[") {
                self.pos += "<![CDATA[".len();
                let rest = &self.text[self.pos..];
                let offset = rest
                    .find("]]>")
                    .ok_or_else(|| decode("unterminated xml CDATA section"))?;
                let chunk = &rest[..offset];
                if text.len() + chunk.len() > MAX_TEXT_BYTES {
                    return Err(decode("xml element text is over the length cap"));
                }
                text.push_str(chunk);
                self.pos += offset + "]]>".len();
                continue;
            }
            if self.peek() == Some(b'<') {
                children.push(self.element(depth + 1)?);
                continue;
            }

            let start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'<' {
                self.pos += 1;
            }
            let decoded = decode_entities(&self.text[start..self.pos])?;
            if text.len() + decoded.len() > MAX_TEXT_BYTES {
                return Err(decode("xml element text is over the length cap"));
            }
            text.push_str(&decoded);
        }

        Ok(Element {
            name,
            attributes,
            text,
            children,
        })
    }
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_elements_attributes_and_text() {
        let doc = parse(
            br#"<?xml version="1.0"?>
               <!-- a comment -->
               <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
                 <s:Body>
                   <u:GetVolumeResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1">
                     <CurrentVolume>42</CurrentVolume>
                     <Extra val="7"/>
                   </u:GetVolumeResponse>
                 </s:Body>
               </s:Envelope>"#,
        )
        .expect("document parses");

        assert_eq!(doc.name, "s:Envelope");
        assert_eq!(doc.local_name(), "Envelope");
        let body = doc.child("Body").expect("body");
        let response = body.child("GetVolumeResponse").expect("response");
        assert_eq!(response.text_of_descendant("CurrentVolume"), Some("42"));
        let extra = response.child("Extra").expect("extra");
        assert_eq!(extra.attribute("val"), Some("7"));
        assert_eq!(extra.attribute_local("val"), Some("7"));
    }

    #[test]
    fn decodes_the_predefined_and_numeric_entities() {
        let doc =
            parse(br#"<a title="x &amp; y &lt;z&gt; &quot;q&quot; &apos;s&apos;">&#65;&#x42;</a>"#)
                .expect("document parses");
        assert_eq!(doc.attribute("title"), Some("x & y <z> \"q\" 's'"));
        assert_eq!(doc.text, "AB");
        assert_eq!(decode_entities("plain").expect("plain"), "plain");
        assert_eq!(decode_entities("&amp;").expect("amp"), "&");
    }

    #[test]
    fn refuses_document_types_entities_and_unknown_references() {
        assert!(parse(br#"<!DOCTYPE a [<!ENTITY b "c">]><a/>"#).is_err());
        assert!(parse(br#"<a>&boom;</a>"#).is_err());
        assert!(parse(br#"<a>&amp</a>"#).is_err());
        assert!(parse(br#"<a>&#x0;</a>"#).is_err());
        assert!(parse(br#"<a>&aaaaaaaaaaaaaaaaaaaa;</a>"#).is_err());
    }

    #[test]
    fn refuses_malformed_documents() {
        for bad in [
            &b"<a>"[..],
            &b"<a></b>"[..],
            &b"<a attr=unquoted/>"[..],
            &b"<a attr=\"unterminated/>"[..],
            &b"not xml at all"[..],
            &b"<a/><b/>"[..],
            &b"<a><![CDATA[unterminated</a>"[..],
        ] {
            assert!(parse(bad).is_err(), "{:?} must not parse", bad);
        }
        assert!(
            parse(&[0xff, 0xfe, b'<']).is_err(),
            "invalid utf-8 is refused"
        );
    }

    #[test]
    fn caps_bytes_depth_nodes_attributes_and_text() {
        let huge = format!("<a>{}</a>", "x".repeat(MAX_DOCUMENT_BYTES));
        assert!(parse(huge.as_bytes()).is_err(), "document byte cap");

        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 2),
            "</a>".repeat(MAX_DEPTH + 2)
        );
        assert!(parse(deep.as_bytes()).is_err(), "depth cap");

        let many = format!("<a>{}</a>", "<b/>".repeat(MAX_NODES + 1));
        assert!(parse(many.as_bytes()).is_err(), "node cap");

        let attributes: String = (0..64).map(|i| format!(" a{i}='v'")).collect();
        assert!(parse(format!("<a{attributes}/>").as_bytes()).is_ok());
        assert!(parse(format!("<a{attributes} extra='v'/>").as_bytes()).is_err());

        let text = format!("<a>{}</a>", "x".repeat(MAX_TEXT_BYTES + 1));
        assert!(parse(text.as_bytes()).is_err(), "text cap");
    }

    #[test]
    fn escaping_round_trips_through_the_parser() {
        let raw = "a & b < c > d \" e ' f";
        let document = format!(
            "<a attr=\"{}\">{}</a>",
            escape_attribute(raw),
            escape_text(raw)
        );
        let parsed = parse(document.as_bytes()).expect("escaped document parses");
        assert_eq!(parsed.attribute("attr"), Some(raw));
        assert_eq!(parsed.text, raw);
    }

    #[test]
    fn escaping_drops_characters_xml_cannot_represent() {
        assert_eq!(escape_text("a\u{0}b\u{1}c"), "abc");
        assert_eq!(escape_attribute("tab\tnewline\n"), "tab\tnewline\n");
        assert!(is_xml_char('\u{9}'));
        assert!(!is_xml_char('\u{0}'));
        assert!(!is_xml_char('\u{FFFE}'));
    }

    #[test]
    fn cdata_is_taken_verbatim() {
        let doc = parse(b"<a><![CDATA[<not markup> & raw]]></a>").expect("cdata parses");
        assert_eq!(doc.text, "<not markup> & raw");
        assert!(doc.children.is_empty());
    }

    #[test]
    fn descendant_search_is_breadth_first_and_bounded() {
        let doc = parse(b"<a><b><c>deep</c></b><c>shallow</c></a>").expect("parses");
        assert_eq!(
            doc.descendant("c").map(|e| e.text.as_str()),
            Some("shallow")
        );
        assert_eq!(doc.text_of_descendant("c"), Some("shallow"));
        assert!(doc.descendant("missing").is_none());
        assert_eq!(doc.children_named("b").count(), 1);
        assert_eq!(doc.children_named("c").count(), 1);
        assert_eq!(doc.descendants_named("c").len(), 2);
        assert!(doc.descendants_named("missing").is_empty());
    }

    #[test]
    fn parsing_is_deterministic() {
        let bytes = br#"<a x="1" y="2"><b>text</b></a>"#;
        assert_eq!(parse(bytes).expect("parses"), parse(bytes).expect("parses"));
    }
}
