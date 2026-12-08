//! Lexer and recursive-descent parser of the display filter language.
//!
//! ```text
//! expr       := and_expr (("or" | "||") and_expr)*
//! and_expr   := unary (("and" | "&&") unary)*
//! unary      := ("not" | "!") unary | "(" expr ")" | test
//! test       := field [op value]
//! op         := == | != | < | <= | > | >= | eq | ne | lt | le | gt | ge
//!             | contains | matches
//! value      := number | address | network | MAC | word | "quoted string"
//! ```

use std::net::IpAddr;

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};

use super::{CmpOp, Expr, FilterError, FilterErrorKind, Literal, is_known_protocol};

/// Nesting allowed at most (keeps the recursion bounded).
const MAX_DEPTH: usize = 64;
/// Longest filter accepted.
pub(super) const MAX_FILTER_LEN: usize = 4096;
/// Compiled size limit of a `matches` regular expression.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Op(CmpOp),
    Word(String),
    Str(String),
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    pos: usize,
    text: String,
}

fn error(kind: FilterErrorKind, pos: usize, token: impl Into<String>) -> FilterError {
    FilterError {
        kind,
        position: u32::try_from(pos).unwrap_or(u32::MAX),
        token: token.into(),
    }
}

/// Characters that end a bare word.
fn is_delimiter(c: char) -> bool {
    c.is_whitespace() || "()!=<>&|\"".contains(c)
}

fn lex(input: &str) -> Result<Vec<Token>, FilterError> {
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let (pos, c) = chars[i];
        let next = chars.get(i + 1).map(|(_, c)| *c);
        let mut push = |tok: Tok, len: usize, text: &str| {
            tokens.push(Token {
                tok,
                pos,
                text: text.to_owned(),
            });
            i += len;
        };
        match (c, next) {
            (c, _) if c.is_whitespace() => i += 1,
            ('(', _) => push(Tok::LParen, 1, "("),
            (')', _) => push(Tok::RParen, 1, ")"),
            ('&', Some('&')) => push(Tok::And, 2, "&&"),
            ('|', Some('|')) => push(Tok::Or, 2, "||"),
            ('=', Some('=')) => push(Tok::Op(CmpOp::Eq), 2, "=="),
            ('!', Some('=')) => push(Tok::Op(CmpOp::Ne), 2, "!="),
            ('<', Some('=')) => push(Tok::Op(CmpOp::Le), 2, "<="),
            ('>', Some('=')) => push(Tok::Op(CmpOp::Ge), 2, ">="),
            ('<', _) => push(Tok::Op(CmpOp::Lt), 1, "<"),
            ('>', _) => push(Tok::Op(CmpOp::Gt), 1, ">"),
            ('!', _) => push(Tok::Not, 1, "!"),
            ('=', _) => return Err(error(FilterErrorKind::SingleEquals, pos, "=")),
            ('&' | '|', _) => {
                return Err(error(FilterErrorKind::UnexpectedToken, pos, c.to_string()));
            }
            ('"', _) => {
                let mut text = String::new();
                let mut j = i + 1;
                loop {
                    match chars.get(j).map(|(_, c)| *c) {
                        None => return Err(error(FilterErrorKind::UnclosedString, pos, "\"")),
                        Some('"') => break,
                        Some('\\') => {
                            match chars.get(j + 1).map(|(_, c)| *c) {
                                Some('n') => text.push('\n'),
                                Some('r') => text.push('\r'),
                                Some('t') => text.push('\t'),
                                Some(other) => text.push(other),
                                None => {
                                    return Err(error(FilterErrorKind::UnclosedString, pos, "\""));
                                }
                            }
                            j += 2;
                        }
                        Some(other) => {
                            text.push(other);
                            j += 1;
                        }
                    }
                }
                tokens.push(Token {
                    tok: Tok::Str(text.clone()),
                    pos,
                    text,
                });
                i = j + 1;
            }
            _ => {
                let mut j = i;
                while j < chars.len() && !is_delimiter(chars[j].1) {
                    j += 1;
                }
                let end = chars.get(j).map_or(input.len(), |(p, _)| *p);
                let word = &input[pos..end];
                let tok = match word.to_ascii_lowercase().as_str() {
                    "and" => Tok::And,
                    "or" => Tok::Or,
                    "not" => Tok::Not,
                    "eq" => Tok::Op(CmpOp::Eq),
                    "ne" => Tok::Op(CmpOp::Ne),
                    "lt" => Tok::Op(CmpOp::Lt),
                    "le" => Tok::Op(CmpOp::Le),
                    "gt" => Tok::Op(CmpOp::Gt),
                    "ge" => Tok::Op(CmpOp::Ge),
                    "contains" => Tok::Op(CmpOp::Contains),
                    "matches" | "~" => Tok::Op(CmpOp::Matches),
                    _ => Tok::Word(word.to_owned()),
                };
                tokens.push(Token {
                    tok,
                    pos,
                    text: word.to_owned(),
                });
                i = j;
            }
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    input_len: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.at).cloned();
        self.at += 1;
        token
    }

    fn end_error(&self, kind: FilterErrorKind) -> FilterError {
        error(kind, self.input_len, "")
    }

    fn expr(&mut self, depth: usize) -> Result<Expr, FilterError> {
        if depth > MAX_DEPTH {
            return Err(self.end_error(FilterErrorKind::TooComplex));
        }
        let mut left = self.and_expr(depth)?;
        while matches!(self.peek(), Some(Token { tok: Tok::Or, .. })) {
            self.at += 1;
            let right = self.and_expr(depth)?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn and_expr(&mut self, depth: usize) -> Result<Expr, FilterError> {
        let mut left = self.unary(depth)?;
        while matches!(self.peek(), Some(Token { tok: Tok::And, .. })) {
            self.at += 1;
            let right = self.unary(depth)?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self, depth: usize) -> Result<Expr, FilterError> {
        if depth > MAX_DEPTH {
            return Err(self.end_error(FilterErrorKind::TooComplex));
        }
        let Some(token) = self.next() else {
            return Err(self.end_error(FilterErrorKind::UnexpectedEnd));
        };
        match token.tok {
            Tok::Not => Ok(Expr::Not(Box::new(self.unary(depth + 1)?))),
            Tok::LParen => {
                let inner = self.expr(depth + 1)?;
                match self.next() {
                    Some(Token {
                        tok: Tok::RParen, ..
                    }) => Ok(inner),
                    Some(other) => Err(error(
                        FilterErrorKind::UnexpectedToken,
                        other.pos,
                        other.text,
                    )),
                    None => Err(error(FilterErrorKind::UnclosedParenthesis, token.pos, "(")),
                }
            }
            Tok::Word(word) => self.test(word, token.pos),
            _ => Err(error(
                FilterErrorKind::UnexpectedToken,
                token.pos,
                token.text,
            )),
        }
    }

    fn test(&mut self, word: String, pos: usize) -> Result<Expr, FilterError> {
        let field = word.to_ascii_lowercase();
        let valid_name = field
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
            && !field.starts_with('.')
            && !field.ends_with('.');
        let protocol = field.split('.').next().unwrap_or_default();
        if !valid_name || !is_known_protocol(protocol) {
            return Err(error(FilterErrorKind::UnknownField, pos, word));
        }
        let Some(Token {
            tok: Tok::Op(op), ..
        }) = self.peek().cloned()
        else {
            return Ok(Expr::Exists(field));
        };
        self.at += 1;
        let value = match self.next() {
            Some(Token {
                tok: Tok::Word(text),
                pos,
                ..
            }) => literal(text, false, op, pos)?,
            Some(Token {
                tok: Tok::Str(text),
                pos,
                ..
            }) => literal(text, true, op, pos)?,
            Some(other) => {
                return Err(error(FilterErrorKind::ExpectedValue, other.pos, other.text));
            }
            None => return Err(self.end_error(FilterErrorKind::ExpectedValue)),
        };
        Ok(Expr::Compare { field, op, value })
    }
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let hex: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    let separators_ok = text.len() == 12
        || text.len() == 17 && (text.split(':').count() == 6 || text.split('-').count() == 6)
        || text.len() == 14 && text.split('.').count() == 3;
    if hex.len() != 12 || !separators_ok || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(mac)
}

fn parse_number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn literal(text: String, quoted: bool, op: CmpOp, pos: usize) -> Result<Literal, FilterError> {
    let regex = if op == CmpOp::Matches {
        let compiled: Regex = RegexBuilder::new(&text)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|_| error(FilterErrorKind::InvalidRegex, pos, text.clone()))?;
        Some(compiled)
    } else {
        None
    };
    if quoted {
        return Ok(Literal {
            text,
            regex,
            ..Literal::default()
        });
    }
    let net = text
        .parse::<IpNet>()
        .ok()
        .or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from));
    let boolean = match text.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    Ok(Literal {
        number: parse_number(&text),
        net,
        mac: parse_mac(&text),
        boolean,
        regex,
        text,
    })
}

/// Parse a filter; `None` for an empty one (shows every packet).
pub(super) fn parse(input: &str) -> Result<Option<Expr>, FilterError> {
    if input.len() > MAX_FILTER_LEN {
        return Err(error(FilterErrorKind::TooComplex, MAX_FILTER_LEN, ""));
    }
    let tokens = lex(input)?;
    if tokens.is_empty() {
        return Ok(None);
    }
    let mut parser = Parser {
        tokens,
        at: 0,
        input_len: input.len(),
    };
    let expr = parser.expr(0)?;
    if let Some(extra) = parser.peek() {
        let kind = if extra.tok == Tok::RParen {
            FilterErrorKind::UnexpectedToken
        } else {
            FilterErrorKind::ExpectedOperator
        };
        return Err(error(kind, extra.pos, extra.text.clone()));
    }
    Ok(Some(expr))
}
