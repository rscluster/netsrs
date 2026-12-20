// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! Minimal JSON reader for PowerShell `ConvertTo-Json` output.
//!
//! Only the subset needed by the Windows collectors is supported, but strings,
//! escapes (including UTF-16 surrogate pairs), arrays, objects, booleans and
//! numbers follow RFC 8259.

const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Parses one JSON document. A leading UTF-8 BOM is ignored.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut parser = Parser {
            chars: text.chars().collect(),
            pos: 0,
        };
        parser.skip_whitespace();
        let value = parser.value(0)?;
        parser.skip_whitespace();
        if parser.pos != parser.chars.len() {
            return Err(format!("trailing characters at offset {}", parser.pos));
        }
        Ok(value)
    }

    /// Looks up a key in an object.
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            Self::Number(raw) => match raw.as_str() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(raw) => raw.parse::<u64>().ok().or_else(|| {
                let value = raw.parse::<f64>().ok()?;
                (value >= 0.0 && value.fract() == 0.0 && value <= u64::MAX as f64)
                    .then_some(value as u64)
            }),
            Self::String(raw) => raw.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|value| u32::try_from(value).ok())
    }

    pub fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|value| usize::try_from(value).ok())
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(raw) => raw.parse::<f64>().ok(),
            Self::String(raw) => raw.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    /// Returns array items, wraps a single object/primitive as one item and
    /// returns an empty vector for `null`. PowerShell 5.1 sometimes unwraps a
    /// single-element array into an object, so callers accept both shapes.
    pub fn items(&self) -> Vec<&Self> {
        match self {
            Self::Array(items) => items.iter().collect(),
            Self::Null => Vec::new(),
            other => vec![other],
        }
    }
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let value = self.peek()?;
        self.pos += 1;
        Some(value)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting is too deep".to_string());
        }
        match self.peek() {
            Some('{') => self.object(depth),
            Some('[') => self.array(depth),
            Some('"') => self.string().map(Json::String),
            Some('t') => self.literal("true", Json::Bool(true)),
            Some('f') => self.literal("false", Json::Bool(false)),
            Some('n') => self.literal("null", Json::Null),
            Some('-' | '0'..='9') => self.number(),
            Some(other) => Err(format!(
                "unexpected character '{other}' at offset {}",
                self.pos
            )),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn literal(&mut self, expected: &str, value: Json) -> Result<Json, String> {
        for character in expected.chars() {
            if self.bump() != Some(character) {
                return Err(format!("invalid literal at offset {}", self.pos));
            }
        }
        Ok(value)
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.bump();
        self.skip_whitespace();
        let mut entries = Vec::new();
        if self.peek() == Some('}') {
            self.bump();
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some('"') {
                return Err(format!("expected object key at offset {}", self.pos));
            }
            let key = self.string()?;
            self.skip_whitespace();
            if self.bump() != Some(':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.skip_whitespace();
            let value = self.value(depth + 1)?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.bump() {
                Some(',') => continue,
                Some('}') => break,
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
        Ok(Json::Object(entries))
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.bump();
        self.skip_whitespace();
        let mut items = Vec::new();
        if self.peek() == Some(']') {
            self.bump();
            return Ok(Json::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.bump() {
                Some(',') => continue,
                Some(']') => break,
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
        Ok(Json::Array(items))
    }

    fn string(&mut self) -> Result<String, String> {
        self.bump();
        let mut output = String::new();
        loop {
            let Some(character) = self.bump() else {
                return Err("unterminated JSON string".to_string());
            };
            match character {
                '"' => return Ok(output),
                '\\' => match self.bump() {
                    Some('"') => output.push('"'),
                    Some('\\') => output.push('\\'),
                    Some('/') => output.push('/'),
                    Some('b') => output.push('\u{0008}'),
                    Some('f') => output.push('\u{000c}'),
                    Some('n') => output.push('\n'),
                    Some('r') => output.push('\r'),
                    Some('t') => output.push('\t'),
                    Some('u') => output.push(self.unicode_escape()?),
                    Some(other) => return Err(format!("invalid escape '\\{other}'")),
                    None => return Err("unterminated JSON escape".to_string()),
                },
                control if control < '\u{0020}' => {
                    return Err(format!(
                        "unescaped control character at offset {}",
                        self.pos
                    ));
                }
                other => output.push(other),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let mut value = 0u16;
        for _ in 0..4 {
            let Some(character) = self.bump() else {
                return Err("incomplete unicode escape".to_string());
            };
            let digit = character
                .to_digit(16)
                .ok_or_else(|| format!("invalid unicode escape digit '{character}'"))?;
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }

    fn unicode_escape(&mut self) -> Result<char, String> {
        let first = self.hex4()?;
        if (0xd800..=0xdbff).contains(&first) {
            if self.peek() == Some('\\') && self.chars.get(self.pos + 1) == Some(&'u') {
                let saved = self.pos;
                self.bump();
                self.bump();
                let second = self.hex4()?;
                if (0xdc00..=0xdfff).contains(&second) {
                    let combined =
                        0x1_0000 + (((first as u32) - 0xd800) << 10) + ((second as u32) - 0xdc00);
                    return Ok(char::from_u32(combined).unwrap_or('\u{fffd}'));
                }
                self.pos = saved;
            }
            return Ok('\u{fffd}');
        }
        if (0xdc00..=0xdfff).contains(&first) {
            return Ok('\u{fffd}');
        }
        Ok(char::from_u32(first as u32).unwrap_or('\u{fffd}'))
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some('0'..='9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("invalid number at offset {start}"));
        }
        if self.peek() == Some('.') {
            self.pos += 1;
            let fraction_start = self.pos;
            while matches!(self.peek(), Some('0'..='9')) {
                self.pos += 1;
            }
            if self.pos == fraction_start {
                return Err(format!("invalid number fraction at offset {start}"));
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.pos += 1;
            }
            let exponent_start = self.pos;
            while matches!(self.peek(), Some('0'..='9')) {
                self.pos += 1;
            }
            if self.pos == exponent_start {
                return Err(format!("invalid number exponent at offset {start}"));
            }
        }
        Ok(Json::Number(self.chars[start..self.pos].iter().collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_objects_arrays_and_scalars() {
        let value = Json::parse(
            r#"{"name":"Ethernet","index":10,"virtual":false,"speed":1000000000,"extra":null,"list":[1,2,{"k":"v"}]}"#,
        )
        .expect("parse");
        assert_eq!(value.get("name").and_then(Json::as_str), Some("Ethernet"));
        assert_eq!(value.get("index").and_then(Json::as_u32), Some(10));
        assert_eq!(value.get("virtual").and_then(Json::as_bool), Some(false));
        assert_eq!(
            value.get("speed").and_then(Json::as_u64),
            Some(1_000_000_000)
        );
        assert!(
            value
                .get("extra")
                .is_some_and(|item| matches!(item, Json::Null))
        );
        let list = value.get("list").expect("list").items();
        assert_eq!(list.len(), 3);
        assert_eq!(list[2].get("k").and_then(Json::as_str), Some("v"));
    }

    #[test]
    fn decodes_escapes_and_surrogate_pairs() {
        let value = Json::parse(r#""a\n\t\"\\\/\u00f1\uD83D\uDE00""#).expect("parse");
        assert_eq!(value.as_str(), Some("a\n\t\"\\/\u{00f1}\u{1f600}"));
    }

    #[test]
    fn accepts_single_objects_and_rejects_invalid_input() {
        let value = Json::parse(r#"{"a":1}"#).expect("parse");
        assert_eq!(value.items().len(), 1);
        assert!(Json::parse("").is_err());
        assert!(Json::parse(r#"{"a":}"#).is_err());
        assert!(Json::parse(r#"{"a":1} trailing"#).is_err());
        assert!(Json::parse("[1,2").is_err());
        let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert!(Json::parse(&deep).is_err());
    }

    #[test]
    fn strips_bom_and_reads_string_numbers() {
        let value = Json::parse("\u{feff}{\"a\":\"42\",\"b\":\"1.5\"}").expect("parse");
        assert_eq!(value.get("a").and_then(Json::as_u64), Some(42));
        assert_eq!(value.get("b").and_then(Json::as_f64), Some(1.5));
        assert!(value.get("missing").is_none());
    }
}
