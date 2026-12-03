//! A small, bounded XML reader for the documents the Roku External Control Protocol returns.
//!
//! Roku answers its `GET /query/...` requests with plain XML — a flat `<device-info>` document, an
//! `<apps>` list of `<app id="…">Name</app>` elements and an `<active-app>` document — and nothing
//! else in this crate speaks XML. The reader is therefore deliberately small: elements,
//! attributes, text, comments, CDATA and the five predefined entities, with a depth cap, a node
//! cap and an input cap so a hostile or corrupt document cannot make the adapter allocate
//! without bound.
//!
//! It is a function from bytes to a value. It resolves nothing, fetches nothing and never
//! interprets a document as an instruction: a document is data, and the only thing this module
//! does with it is turn it into a tree the codec can read.
//!
//! Namespaces are *not* resolved. A prefixed name is kept verbatim (`s:Envelope`), and
//! [`Element::child`] matches either the full name or the local part after the colon, so a caller
//! can ask for `app` without caring whether a vendor prefixed it.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::xml;
//!
//! let document = xml::parse(br#"<apps><app id="12" type="appl">Example</app></apps>"#)?;
//! let app = document.child("app").expect("one app element");
//! assert_eq!(app.attribute("id"), Some("12"));
//! assert_eq!(app.text.trim(), "Example");
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

/// Largest document accepted, in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Deepest element nesting accepted.
pub const MAX_DEPTH: usize = 16;

/// Most elements accepted in one document.
pub const MAX_NODES: usize = 4096;

/// Longest element or attribute name accepted, in bytes.
pub const MAX_NAME_BYTES: usize = 128;

/// One XML element: its name, its attributes, its direct text and its children.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Element {
    /// The element name, with any namespace prefix kept verbatim.
    pub name: String,
    /// Attributes in document order, as `(name, unescaped value)`.
    pub attributes: Vec<(String, String)>,
    /// The concatenated direct text of this element, unescaped.
    pub text: String,
    /// Child elements in document order.
    pub children: Vec<Element>,
}

impl Element {
    /// The name without its namespace prefix.
    #[must_use]
    pub fn local_name(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(self.name.as_str())
    }

    /// The first child whose full name or local name is `name`.
    #[must_use]
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children
            .iter()
            .find(|child| child.name == name || child.local_name() == name)
    }

    /// Every child whose full name or local name is `name`, in document order.
    #[must_use]
    pub fn children_named(&self, name: &str) -> Vec<&Element> {
        self.children
            .iter()
            .filter(|child| child.name == name || child.local_name() == name)
            .collect()
    }

    /// The first element anywhere below this one whose full name or local name is `name`.
    #[must_use]
    pub fn descendant(&self, name: &str) -> Option<&Element> {
        for child in &self.children {
            if child.name == name || child.local_name() == name {
                return Some(child);
            }
            if let Some(found) = child.descendant(name) {
                return Some(found);
            }
        }
        None
    }

    /// The unescaped value of one attribute.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name || key.rsplit(':').next() == Some(name))
            .map(|(_, value)| value.as_str())
    }

    /// The trimmed direct text of one child element.
    #[must_use]
    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|child| child.text.trim())
    }

    /// The trimmed direct text of this element.
    #[must_use]
    pub fn trimmed_text(&self) -> &str {
        self.text.trim()
    }
}

/// Parses a document into its root element.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the document is over [`MAX_DOCUMENT_BYTES`], is not valid UTF-8,
/// is not well formed (an unterminated tag, a mismatched closing tag, a stray `<`), nests deeper
/// than [`MAX_DEPTH`], holds more than [`MAX_NODES`] elements, or names an element or attribute
/// over [`MAX_NAME_BYTES`].
pub fn parse(bytes: &[u8]) -> Result<Element, AlgebraError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(decode("document is over the length cap"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| decode("document is not valid utf-8"))?;
    let mut scanner = Scanner {
        src: text.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    scanner.skip_misc()?;
    let root = scanner.parse_element(0)?;
    scanner.skip_misc()?;
    if scanner.pos < scanner.src.len() {
        return Err(decode("trailing content after the root element"));
    }
    Ok(root)
}

/// Unescapes the five predefined XML entities plus numeric character references.
///
/// An unrecognised `&…;` run is copied through verbatim rather than dropped: a document that
/// names an entity this reader does not know is not a reason to lose the text around it.
#[must_use]
pub fn unescape(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'&' {
            let start = index;
            while index < bytes.len() && bytes[index] != b'&' {
                index += 1;
            }
            out.push_str(&raw[start..index]);
            continue;
        }
        let Some(end) = raw[index..].find(';') else {
            out.push('&');
            index += 1;
            continue;
        };
        let entity = &raw[index + 1..index + end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with('#') => {
                // A numeric reference to a character XML forbids — a control character, or a code
                // point that is not a character at all — is dropped, exactly as a conforming
                // processor drops it, rather than being copied through as text.
                if let Some(ch) = numeric_reference(entity) {
                    out.push(ch);
                }
            }
            _ => out.push_str(&raw[index..=index + end]),
        }
        index += end + 1;
    }
    out
}

/// Escapes text so it can sit inside an XML text node.
#[must_use]
pub fn escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes text so it can sit inside a double-quoted XML attribute.
#[must_use]
pub fn escape_attribute(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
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

fn numeric_reference(entity: &str) -> Option<char> {
    let value = if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        entity.strip_prefix('#')?.parse::<u32>().ok()?
    };
    char::from_u32(value).filter(|ch| !ch.is_control())
}

struct Scanner<'a> {
    src: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn starts_with(&self, needle: &str) -> bool {
        self.src[self.pos..].starts_with(needle.as_bytes())
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    /// Skips whitespace, the XML declaration, comments, a doctype and processing instructions.
    fn skip_misc(&mut self) -> Result<(), AlgebraError> {
        loop {
            self.skip_whitespace();
            if self.starts_with("<?") {
                self.skip_until("?>")?;
            } else if self.starts_with("<!--") {
                self.skip_until("-->")?;
            } else if self.starts_with("<!") {
                self.skip_until(">")?;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_until(&mut self, terminator: &str) -> Result<(), AlgebraError> {
        match find(&self.src[self.pos..], terminator.as_bytes()) {
            Some(offset) => {
                self.pos += offset + terminator.len();
                Ok(())
            }
            None => Err(decode("unterminated markup")),
        }
    }

    fn parse_element(&mut self, depth: usize) -> Result<Element, AlgebraError> {
        if depth > MAX_DEPTH {
            return Err(decode("document nests deeper than the depth cap"));
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(decode("document holds more elements than the node cap"));
        }
        if self.peek() != Some(b'<') {
            return Err(decode("expected an element"));
        }
        self.pos += 1;

        let name = self.read_name()?;
        let mut element = Element {
            name,
            ..Element::default()
        };

        loop {
            self.skip_whitespace();
            match self.peek() {
                Some(b'/') => {
                    self.pos += 1;
                    if self.peek() != Some(b'>') {
                        return Err(decode("a self-closing tag must end with '/>'"));
                    }
                    self.pos += 1;
                    return Ok(element);
                }
                Some(b'>') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {
                    let key = self.read_name()?;
                    self.skip_whitespace();
                    if self.peek() != Some(b'=') {
                        return Err(decode("an attribute must have a value"));
                    }
                    self.pos += 1;
                    self.skip_whitespace();
                    let quote = match self.peek() {
                        Some(q @ (b'"' | b'\'')) => {
                            self.pos += 1;
                            q
                        }
                        _ => return Err(decode("an attribute value must be quoted")),
                    };
                    let start = self.pos;
                    while self.peek().is_some_and(|byte| byte != quote) {
                        self.pos += 1;
                    }
                    if self.peek().is_none() {
                        return Err(decode("unterminated attribute value"));
                    }
                    let raw = std::str::from_utf8(&self.src[start..self.pos])
                        .map_err(|_| decode("attribute value is not valid utf-8"))?;
                    self.pos += 1;
                    element.attributes.push((key, unescape(raw)));
                }
                None => return Err(decode("unterminated start tag")),
            }
        }

        // Content, until the matching closing tag.
        loop {
            if self.pos >= self.src.len() {
                return Err(decode("unterminated element"));
            }
            if self.starts_with("</") {
                self.pos += 2;
                let closing = self.read_name()?;
                self.skip_whitespace();
                if self.peek() != Some(b'>') {
                    return Err(decode("a closing tag must end with '>'"));
                }
                self.pos += 1;
                if closing != element.name {
                    return Err(decode("closing tag does not match the element it closes"));
                }
                return Ok(element);
            }
            if self.starts_with("<!--") {
                self.skip_until("-->")?;
                continue;
            }
            if self.starts_with("<![CDATA[") {
                self.pos += "<![CDATA[".len();
                match find(&self.src[self.pos..], b"]]>") {
                    Some(offset) => {
                        let raw = std::str::from_utf8(&self.src[self.pos..self.pos + offset])
                            .map_err(|_| decode("cdata is not valid utf-8"))?;
                        element.text.push_str(raw);
                        self.pos += offset + 3;
                    }
                    None => return Err(decode("unterminated cdata section")),
                }
                continue;
            }
            if self.starts_with("<!") || self.starts_with("<?") {
                self.skip_until(">")?;
                continue;
            }
            if self.peek() == Some(b'<') {
                let child = self.parse_element(depth + 1)?;
                element.children.push(child);
                continue;
            }
            let start = self.pos;
            while self.peek().is_some_and(|byte| byte != b'<') {
                self.pos += 1;
            }
            let raw = std::str::from_utf8(&self.src[start..self.pos])
                .map_err(|_| decode("text is not valid utf-8"))?;
            element.text.push_str(&unescape(raw));
        }
    }

    fn read_name(&mut self) -> Result<String, AlgebraError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let length = self.pos - start;
        if length == 0 {
            return Err(decode("expected an element or attribute name"));
        }
        if length > MAX_NAME_BYTES {
            return Err(decode("name is over the length cap"));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| decode("name is not valid utf-8"))
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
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
    fn a_flat_document_reads_names_attributes_and_text() {
        let document = parse(
            br#"<?xml version="1.0"?>
               <device-info>
                 <friendly-name>Living Room</friendly-name>
                 <model-name>Example 4K</model-name>
                 <power-mode>PowerOn</power-mode>
               </device-info>"#,
        )
        .expect("parses");
        assert_eq!(document.name, "device-info");
        assert_eq!(document.child_text("friendly-name"), Some("Living Room"));
        assert_eq!(document.child_text("model-name"), Some("Example 4K"));
        assert_eq!(document.child_text("power-mode"), Some("PowerOn"));
        assert!(document.child("missing").is_none());
    }

    #[test]
    fn attributes_and_self_closing_elements_read() {
        let document = parse(
            br#"<apps><app id="12" type="appl" version="4.1">Example</app><app id="13535"/>"</apps>"#,
        )
        .expect("parses");
        let apps = document.children_named("app");
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].attribute("id"), Some("12"));
        assert_eq!(apps[0].attribute("type"), Some("appl"));
        assert_eq!(apps[0].trimmed_text(), "Example");
        assert_eq!(apps[1].attribute("id"), Some("13535"));
        assert_eq!(apps[1].trimmed_text(), "");
        assert_eq!(apps[1].attribute("nope"), None);
    }

    #[test]
    fn entities_comments_and_cdata_read() {
        let document = parse(
            br#"<root a="x &amp; y"><!-- skipped --><t>a &lt; b &gt; c</t>
               <u>&#65;&#x42;</u><v><![CDATA[<raw> & text]]></v></root>"#,
        )
        .expect("parses");
        assert_eq!(document.attribute("a"), Some("x & y"));
        assert_eq!(document.child_text("t"), Some("a < b > c"));
        assert_eq!(document.child_text("u"), Some("AB"));
        assert_eq!(document.child_text("v"), Some("<raw> & text"));
        assert_eq!(document.children.len(), 3, "the comment is not an element");
    }

    #[test]
    fn namespaces_are_kept_but_local_names_match() {
        let document = parse(br#"<s:Envelope><s:Body><u:Value>7</u:Value></s:Body></s:Envelope>"#)
            .expect("parses");
        assert_eq!(document.name, "s:Envelope");
        assert_eq!(document.local_name(), "Envelope");
        assert_eq!(
            document.descendant("Value").map(Element::trimmed_text),
            Some("7")
        );
        assert_eq!(
            document.descendant("u:Value").map(Element::trimmed_text),
            Some("7")
        );
    }

    #[test]
    fn malformed_documents_are_refused() {
        for raw in [
            "",
            "<",
            "<a",
            "<a>",
            "<a></b>",
            "<a><b></a></b>",
            "<a attr>",
            "<a attr=value/>",
            "<a attr=\"unterminated/>",
            "<!-- unterminated",
            "<a><![CDATA[ unterminated</a>",
            "not xml at all",
            "<a/><b/>",
        ] {
            assert!(
                parse(raw.as_bytes()).is_err(),
                "{raw:?} must not parse as a single document"
            );
        }
    }

    #[test]
    fn depth_node_and_size_caps_hold() {
        let deep = format!(
            "{}x{}",
            "<a>".repeat(MAX_DEPTH + 2),
            "</a>".repeat(MAX_DEPTH + 2)
        );
        assert!(parse(deep.as_bytes()).is_err(), "the depth cap holds");

        let wide = format!("<root>{}</root>", "<a/>".repeat(MAX_NODES + 1));
        assert!(parse(wide.as_bytes()).is_err(), "the node cap holds");

        let huge = vec![b' '; MAX_DOCUMENT_BYTES + 1];
        assert!(parse(&huge).is_err(), "the size cap holds");

        let long_name = format!(
            "<{}>x</{}>",
            "a".repeat(MAX_NAME_BYTES + 1),
            "a".repeat(MAX_NAME_BYTES + 1)
        );
        assert!(parse(long_name.as_bytes()).is_err(), "the name cap holds");
    }

    #[test]
    fn escaping_round_trips() {
        let raw = "a & b < c > d \" e ' f";
        assert_eq!(unescape(&escape_text(raw)), raw);
        assert_eq!(unescape(&escape_attribute(raw)), raw);
        assert_eq!(escape_text(raw), "a &amp; b &lt; c &gt; d \" e ' f");
        assert_eq!(
            escape_attribute(raw),
            "a &amp; b &lt; c &gt; d &quot; e &apos; f"
        );
        assert_eq!(unescape("&unknown; kept"), "&unknown; kept");
        assert_eq!(unescape("no entities"), "no entities");
        assert_eq!(unescape("a&#9;b"), "ab", "a control reference is dropped");
        assert_eq!(unescape("a&#0;b"), "ab");
        assert_eq!(unescape("a&#x110000;b"), "ab", "a non-character is dropped");
        assert_eq!(unescape("a&#zz;b"), "ab");
    }
}
