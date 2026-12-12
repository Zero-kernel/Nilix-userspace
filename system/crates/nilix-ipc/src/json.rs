//! Zero-dependency JSON parser and serializer for OCI `config.json` / `state.json`.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(n) => Some(*n as i64),
            _ => None,
        }
    }

    pub fn as_u32_exact(&self) -> Option<u32> {
        match self {
            JsonValue::Number(n)
                if n.is_finite() && n.fract() == 0.0 && *n >= 0.0 && *n <= (u32::MAX as f64) =>
            {
                Some(*n as u32)
            }
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Number(n) => {
                if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                    out.push_str(&(*n as i64).to_string());
                } else {
                    out.push_str(&n.to_string());
                }
            }
            JsonValue::String(s) => {
                out.push('"');
                for c in s.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c if (c as u32) < 0x20 => {
                            out.push_str(&format!("\\u{:04x}", c as u32));
                        }
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            JsonValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    JsonValue::String(k.clone()).write_to(out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > 64 {
            return Err("JSON nesting too deep".to_string());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON".to_string())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("short \\u escape".to_string());
        }
        let mut code: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex in \\u escape".to_string()),
            };
            code = (code << 4) | digit;
        }
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated string escape".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&unit) {
                                // RFC 8259 §7: high surrogate must be paired with a low surrogate.
                                if self.pos + 2 > self.bytes.len()
                                    || self.bytes[self.pos] != b'\\'
                                    || self.bytes[self.pos + 1] != b'u'
                                {
                                    return Err(
                                        "unpaired high surrogate in JSON string".to_string()
                                    );
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in JSON string".to_string());
                                }
                                let scalar = 0x10000
                                    + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| "invalid surrogate scalar".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err("unpaired low surrogate in JSON string".to_string());
                            } else {
                                let ch = char::from_u32(unit as u32)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(format!("unknown escape \\{}", esc as char)),
                    }
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control byte {:#x} in JSON string", b));
                }
                _ => {
                    // Copy the entire unescaped span in O(span) without re-validating UTF-8.
                    let start = self.pos;
                    while self.pos < self.bytes.len() {
                        let c = self.bytes[self.pos];
                        if c == b'"' || c == b'\\' || c < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    out.push_str(&self.src[start..self.pos]);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        let num = s
            .parse::<f64>()
            .map_err(|_| format!("invalid JSON number '{}'", s))?;
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser::new(input);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing garbage at byte {}", parser.pos));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_oci_config_json() {
        let src = r#"{
            "ociVersion": "1.0.2",
            "hostname": "nilix-ctr",
            "process": {
                "args": ["/bin/sh", "-c", "echo \"hello\""],
                "env": ["PATH=/bin:/usr/bin"],
                "cwd": "/"
            },
            "root": { "path": "rootfs", "readonly": false },
            "linux": {
                "namespaces": [
                    { "type": "uts" },
                    { "type": "ipc" }
                ]
            }
        }"#;
        let v = parse_json(src).unwrap();
        assert_eq!(
            v.get("hostname").and_then(JsonValue::as_str),
            Some("nilix-ctr")
        );
        let args = v
            .get("process")
            .and_then(|p| p.get("args"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(args[2].as_str(), Some("echo \"hello\""));
        let serialized = v.to_json_string();
        assert_eq!(parse_json(&serialized).unwrap(), v);
    }

    #[test]
    fn test_json_unicode_surrogate_pairs_and_large_string_performance() {
        // Valid UTF-16 surrogate pair for U+1F600 (😀) and U+10437 (𐐷).
        let v = parse_json(r#"{"emoji":"\uD83D\uDE00","deseret":"\uD801\uDC37","bmp":"\u4E2D"}"#)
            .expect("valid surrogate pairs");
        assert_eq!(v.get("emoji").and_then(JsonValue::as_str), Some("😀"));
        assert_eq!(v.get("deseret").and_then(JsonValue::as_str), Some("𐐷"));
        assert_eq!(v.get("bmp").and_then(JsonValue::as_str), Some("中"));

        // Unmatched surrogates must be rejected, never silently dropped.
        assert!(parse_json(r#""\uD83D""#).is_err());
        assert!(parse_json(r#""\uD83Dabc""#).is_err());
        assert!(parse_json(r#""\uD83D\u0041""#).is_err());
        assert!(parse_json(r#""\uDE00""#).is_err());

        // Malformed \u escapes with multibyte UTF-8 inside the 4-byte window must error, not panic.
        assert!(parse_json("\"\\u12€\"").is_err());
        assert!(parse_json("\"\\u€123\"").is_err());
        assert!(parse_json("\"\\u123中\"").is_err());

        // Large 128 KiB string parses linearly without quadratic UTF-8 rescans.
        let big = format!("\"{}\"", "a".repeat(131_072));
        let parsed = parse_json(&big).expect("large string");
        assert_eq!(parsed.as_str().map(str::len), Some(131_072));
    }
}
