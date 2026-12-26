//! Lexical rules shared by every scanner that has to agree with a database server about where a
//! token, a string or a statement ends.
//!
//! The helpers work on `&[u8]` as well as `&[char]`, because the scanners built on top of them use
//! both. They follow PostgreSQL's `scan.l`:
//!
//! - An unquoted identifier starts with a letter, `_` or any non-ASCII character, and continues
//!   with those plus digits and `$`. `a$$` is therefore one identifier, not `a` followed by a
//!   dollar quote.
//! - A dollar-quote tag follows the same rules but cannot contain `$`.
//! - Every non-ASCII character counts as an identifier character, including ones Unicode calls
//!   symbols or spaces (`€`, emoji, the no-break space).
//! - Letters directly behind a number are a word of their own: `1INTO` is `1` and `INTO` before
//!   PostgreSQL 15, which refuses it. SQL Server reads numbers the same way.

use std::ops::Range;

use crate::error::{CoreError, CoreResult};

/// A scanned unit of SQL text: a byte or a `char`.
pub trait SqlUnit: Copy + PartialEq + Into<u32> {}

impl SqlUnit for u8 {}
impl SqlUnit for char {}

fn is_unit<T: SqlUnit>(unit: Option<&T>, expected: char) -> bool {
    unit.is_some_and(|unit| (*unit).into() == u32::from(expected))
}

fn ascii<T: SqlUnit>(unit: T) -> Option<char> {
    char::from_u32(unit.into()).filter(char::is_ascii)
}

fn is_digit<T: SqlUnit>(unit: T) -> bool {
    ascii(unit).is_some_and(|c| c.is_ascii_digit())
}

/// Whether `unit` can start an unquoted PostgreSQL identifier.
pub fn is_postgres_ident_start<T: SqlUnit>(unit: T) -> bool {
    ascii(unit).is_none_or(|c| c.is_ascii_alphabetic() || c == '_')
}

/// Whether `unit` can continue an unquoted PostgreSQL identifier.
pub fn is_postgres_ident_continue<T: SqlUnit>(unit: T) -> bool {
    ascii(unit).is_none_or(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
}

/// Length of the number at the start of `rest`, leaving out letters directly behind it.
///
/// Only call this where a new token starts. `$1` is a PostgreSQL parameter or an amount of money on
/// SQL Server, where a `$` alone is the amount zero.
pub fn number_len(rest: &[impl SqlUnit]) -> Option<usize> {
    let digits_end = |start: usize| {
        let digits = rest.iter().skip(start).take_while(|unit| is_digit(**unit));
        start + digits.count()
    };
    let is_letter = |at: usize, lower: char| {
        is_unit(rest.get(at), lower) || is_unit(rest.get(at), lower.to_ascii_uppercase())
    };
    if is_unit(rest.first(), '0') && is_letter(1, 'x') {
        let is_hex = |unit| ascii(unit).is_some_and(|c| c.is_ascii_hexdigit());
        return Some(2 + rest[2..].iter().take_while(|unit| is_hex(**unit)).count());
    }
    if is_unit(rest.first(), '$') {
        return Some(digits_end(1));
    }
    let mut end = digits_end(0);
    if end == 0 {
        return None;
    }
    if is_unit(rest.get(end), '.') {
        end = digits_end(end + 1);
    }
    if is_letter(end, 'e') {
        let has_sign = is_unit(rest.get(end + 1), '+') || is_unit(rest.get(end + 1), '-');
        let exponent = end + 1 + usize::from(has_sign);
        if digits_end(exponent) > exponent {
            end = digits_end(exponent);
        }
    }
    Some(end)
}

/// Whether `unit` can be part of a T-SQL keyword, name, `@variable` or `#table`.
fn is_tsql_word_char(unit: char) -> bool {
    unit.is_alphanumeric() || matches!(unit, '_' | '@' | '#' | '$')
}

/// Length of the T-SQL word at the start of `rest`: a keyword, name, `@variable`, `#table` or
/// number. Letters directly behind a number are the next word, see [`number_len`].
pub fn tsql_word_len(rest: &[char]) -> Option<usize> {
    let len = number_len(rest)
        .or_else(|| rest.iter().position(|unit| !is_tsql_word_char(*unit)))
        .unwrap_or(rest.len());
    (len > 0).then_some(len)
}

/// The T-SQL word at the start of `text`, found like [`tsql_word_len`] finds it.
pub fn tsql_word(text: &str) -> Option<&str> {
    let len = number_len(text.as_bytes())
        .or_else(|| text.find(|unit| !is_tsql_word_char(unit)))
        .unwrap_or(text.len());
    (len > 0).then(|| &text[..len])
}

/// Length of the `--` comment at the start of `rest`, without the line break that ends it.
///
/// A carriage return without a line feed ends the comment too, as it does in PostgreSQL.
pub fn line_comment_len(rest: &[impl SqlUnit]) -> usize {
    rest.iter()
        .position(|unit| is_unit(Some(unit), '\n') || is_unit(Some(unit), '\r'))
        .unwrap_or(rest.len())
}

/// Length of the PostgreSQL `E'...'` string at the start of `rest`, if there is one.
///
/// Only these strings use a backslash as an escape, so `E'it\'s; ok'` is one string. Only call this
/// where a new token starts. A string without an end takes the rest of the input.
pub fn postgres_escape_string_len(rest: &[impl SqlUnit]) -> Option<usize> {
    let has_prefix = is_unit(rest.first(), 'E') || is_unit(rest.first(), 'e');
    if !has_prefix || !is_unit(rest.get(1), '\'') {
        return None;
    }
    let mut index = 2usize;
    while index < rest.len() {
        if is_unit(rest.get(index), '\\') {
            index += 2;
        } else if !is_unit(rest.get(index), '\'') {
            index += 1;
        } else if is_unit(rest.get(index + 1), '\'') {
            index += 2;
        } else {
            return Some(index + 1);
        }
    }
    Some(rest.len())
}

/// Length of the word (identifier, keyword, number or parameter) at the start of `rest`.
///
/// Returns `None` when `rest` does not start with a word. Scanners must consume the whole word at
/// once; looking at a `$` in the middle of one is what makes `a$$` look like a dollar quote.
pub fn postgres_word(rest: &[impl SqlUnit]) -> Option<PostgresWord> {
    let first = *rest.first()?;
    if is_postgres_ident_start(first) {
        let len = rest
            .iter()
            .position(|unit| !is_postgres_ident_continue(*unit))
            .unwrap_or(rest.len());
        return Some(PostgresWord {
            len,
            ambiguous: false,
        });
    }

    // A number or a `$1` parameter. Server versions disagree about what may directly follow the
    // digits: `0x1$$` is `0` and the identifier `x1$$` before PostgreSQL 16, and a number followed
    // by a dollar quote from 16 on.
    let digits_start = usize::from(is_unit(Some(&first), '$'));
    if !rest.get(digits_start).is_some_and(|unit| is_digit(*unit)) {
        return None;
    }
    let len = number_len(rest)?;
    let letters = rest[len..]
        .iter()
        .take_while(|unit| is_postgres_ident_start(**unit) || is_digit(**unit));
    Some(PostgresWord {
        len,
        ambiguous: is_unit(rest.get(len + letters.count()), '$'),
    })
}

/// A word found by [`postgres_word`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostgresWord {
    /// Number of units in the word.
    pub len: usize,
    /// Whether a `$` directly follows a number or parameter, or the letters glued to it.
    ///
    /// PostgreSQL versions split such text differently, so a security check must reject it instead
    /// of guessing. No ordinary query is written this way.
    pub ambiguous: bool,
}

/// Length of the PostgreSQL dollar-quote delimiter (`$$` or `$tag$`) at the start of `rest`.
///
/// Only call this where a new token starts. Inside a word, `$` is an identifier character; see
/// [`postgres_word`].
pub fn postgres_dollar_delimiter_len(rest: &[impl SqlUnit]) -> Option<usize> {
    if !is_unit(rest.first(), '$') {
        return None;
    }
    if is_unit(rest.get(1), '$') {
        return Some(2);
    }
    if !is_postgres_ident_start(*rest.get(1)?) {
        return None;
    }
    let tag_len = rest[1..]
        .iter()
        .position(|unit| is_unit(Some(unit), '$') || !is_postgres_ident_continue(*unit))?;
    is_unit(rest.get(1 + tag_len), '$').then_some(tag_len + 2)
}

/// A dollar-quoted string found by [`postgres_dollar_quote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DollarQuote {
    /// Number of units up to and including the closing delimiter, or up to the end of the input.
    pub len: usize,
    /// Whether the closing delimiter was found.
    pub closed: bool,
}

/// Measures the dollar-quoted string at the start of `rest`, if there is one.
///
/// Only call this where a new token starts, like [`postgres_dollar_delimiter_len`].
pub fn postgres_dollar_quote(rest: &[impl SqlUnit]) -> Option<DollarQuote> {
    let delimiter_len = postgres_dollar_delimiter_len(rest)?;
    let (delimiter, body) = rest.split_at(delimiter_len);
    Some(
        body.windows(delimiter_len)
            .position(|window| window == delimiter)
            .map_or(
                DollarQuote {
                    len: rest.len(),
                    closed: false,
                },
                |offset| DollarQuote {
                    len: delimiter_len + offset + delimiter_len,
                    closed: true,
                },
            ),
    )
}

/// Splits a PostgreSQL script into its statements, returning the byte range of each one.
///
/// Ranges exclude the terminating `;` and surrounding whitespace. Statements that hold only
/// comments are left out. `BEGIN ATOMIC` bodies are not recognised, so this is meant for read-only
/// scripts, which cannot contain them.
///
/// # Errors
///
/// Returns [`CoreError::ReadOnlyViolation`] when the text cannot be split with certainty: an
/// unterminated literal or comment, a backslash inside a string (its meaning depends on server
/// settings), or a [`PostgresWord::ambiguous`] word.
pub fn split_postgres_statements(sql: &str) -> CoreResult<Vec<Range<usize>>> {
    let bytes = sql.as_bytes();
    let mut statements = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    let mut has_token = false;

    while index < bytes.len() {
        let rest = &bytes[index..];
        match rest[0] {
            b';' => {
                if has_token {
                    statements.push(trimmed_range(sql, start, index));
                }
                index += 1;
                start = index;
                has_token = false;
                continue;
            }
            b'-' if rest.get(1) == Some(&b'-') => {
                index += line_comment_len(rest);
                continue;
            }
            b'/' if rest.get(1) == Some(&b'*') => {
                index += block_comment_len(rest).ok_or_else(uncertain)?;
                continue;
            }
            byte if byte.is_ascii_whitespace() => {
                index += 1;
                continue;
            }
            b'\'' => {
                let len = quoted_len(rest, b'\'').ok_or_else(uncertain)?;
                if rest[..len].contains(&b'\\') {
                    return Err(uncertain());
                }
                index += len;
            }
            b'"' => index += quoted_len(rest, b'"').ok_or_else(uncertain)?,
            _ => {
                if let Some(word) = postgres_word(rest) {
                    if word.ambiguous {
                        return Err(uncertain());
                    }
                    index += word.len;
                } else if let Some(quote) = postgres_dollar_quote(rest) {
                    if !quote.closed {
                        return Err(uncertain());
                    }
                    index += quote.len;
                } else {
                    index += 1;
                }
            }
        }
        has_token = true;
    }

    if has_token {
        statements.push(trimmed_range(sql, start, bytes.len()));
    }
    Ok(statements)
}

fn uncertain() -> CoreError {
    CoreError::ReadOnlyViolation("the script cannot be split into statements safely".into())
}

fn trimmed_range(sql: &str, start: usize, end: usize) -> Range<usize> {
    let text = &sql[start..end];
    let trimmed = text.trim_ascii_start();
    let start = start + (text.len() - trimmed.len());
    start..start + trimmed.trim_ascii_end().len()
}

/// Length of the quoted token at the start of `rest`, treating a doubled quote as an escape.
fn quoted_len(rest: &[u8], quote: u8) -> Option<usize> {
    let mut index = 1usize;
    while index < rest.len() {
        if rest[index] != quote {
            index += 1;
        } else if rest.get(index + 1) == Some(&quote) {
            index += 2;
        } else {
            return Some(index + 1);
        }
    }
    None
}

/// Length of the possibly nested block comment at the start of `rest`.
fn block_comment_len(rest: &[u8]) -> Option<usize> {
    let mut index = 2usize;
    let mut depth = 1usize;
    while index < rest.len() {
        match (rest[index], rest.get(index + 1)) {
            (b'/', Some(b'*')) => {
                depth += 1;
                index += 2;
            }
            (b'*', Some(b'/')) => {
                depth -= 1;
                index += 2;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => index += 1,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chars(text: &str) -> Vec<char> {
        text.chars().collect()
    }

    fn word(text: &str) -> Option<(usize, bool)> {
        let from_bytes = postgres_word(text.as_bytes()).map(|word| {
            let units = text[..word.len].chars().count();
            (units, word.ambiguous)
        });
        let from_chars = postgres_word(&chars(text)).map(|word| (word.len, word.ambiguous));
        assert_eq!(
            from_bytes, from_chars,
            "bytes and chars disagree on `{text}`"
        );
        from_chars
    }

    fn split(sql: &str) -> Vec<&str> {
        split_postgres_statements(sql)
            .unwrap_or_else(|err| panic!("`{sql}` must split, got {err:?}"))
            .into_iter()
            .map(|range| &sql[range])
            .collect()
    }

    #[test]
    fn a_dollar_inside_an_identifier_belongs_to_it() {
        assert_eq!(word("a$$; DELETE"), Some((3, false)));
        assert_eq!(word("a$b$c d"), Some((5, false)));
        assert_eq!(word("_$$"), Some((3, false)));
    }

    #[test]
    fn every_non_ascii_character_is_an_identifier_character() {
        for prefix in ["€", "é", "😀", "\u{a0}", "\u{3000}", "\u{2028}"] {
            assert_eq!(
                word(&format!("{prefix}$$;")),
                Some((3, false)),
                "{prefix:?}"
            );
            assert_eq!(
                postgres_dollar_delimiter_len(&chars(&format!("${prefix}$ body"))),
                Some(3),
                "{prefix:?}"
            );
        }
    }

    #[test]
    fn a_dollar_directly_after_a_number_is_ambiguous() {
        for text in [
            "1$$", "1a$$", "0x1$$", "1e5$$", "$1$$", "$1a$x$", "1_0$$", "1.e5$$", "1.5a$$",
        ] {
            assert!(word(text).is_some_and(|(_, ambiguous)| ambiguous), "{text}");
        }
        for text in ["1", "1;", "1.5", "$1", "$1,", "$12)", "1e5 "] {
            assert!(
                word(text).is_some_and(|(_, ambiguous)| !ambiguous),
                "{text}"
            );
        }
    }

    #[test]
    fn letters_behind_a_number_are_the_next_word() {
        for (text, number) in [
            ("1DROP", "1"),
            ("12.5DROP", "12.5"),
            ("1.DROP", "1."),
            ("1.e5DROP", "1.e5"),
            ("1e-5DROP", "1e-5"),
            ("1END", "1"),
            ("1e+x", "1"),
            ("0xINSERT", "0x"),
            ("0XFFINSERT", "0XFF"),
            ("0x1ADD", "0x1ADD"),
            ("$1DROP", "$1"),
            ("1_000", "1"),
            ("7", "7"),
        ] {
            assert_eq!(number_len(text.as_bytes()), Some(number.len()), "{text}");
            assert_eq!(number_len(&chars(text)), Some(number.len()), "{text}");
            assert_eq!(tsql_word(text), Some(number));
            assert_eq!(word(text), Some((number.len(), false)), "{text}");
        }
        assert_eq!(tsql_word("$DROP"), Some("$"));
        for text in ["", "a1", "@1", "#1", ".5", "-1", "\u{e9}1"] {
            assert_eq!(number_len(text.as_bytes()), None, "{text}");
        }
    }

    #[test]
    fn tsql_words_keep_the_digits_inside_a_name() {
        for (text, expected) in [
            ("a1COMMIT x", Some("a1COMMIT")),
            ("@1COMMIT", Some("@1COMMIT")),
            ("#t1$b;", Some("#t1$b")),
            ("\u{e9}t\u{e9}(", Some("\u{e9}t\u{e9}")),
            ("\u{a0}DROP", None),
            ("'a'", None),
            ("", None),
        ] {
            assert_eq!(tsql_word(text), expected, "{text}");
            assert_eq!(
                tsql_word_len(&chars(text)),
                expected.map(|word| word.chars().count()),
                "{text}"
            );
        }
    }

    #[test]
    fn a_line_comment_ends_at_every_kind_of_line_break() {
        for text in ["-- a\nb", "-- a\rb", "-- a\r\nb", "-- a"] {
            assert_eq!(line_comment_len(text.as_bytes()), 4, "{text:?}");
        }
    }

    #[test]
    fn only_escape_strings_use_a_backslash_as_an_escape() {
        for (text, string) in [
            (r"E'it\'s; ok' WHERE", r"E'it\'s; ok'"),
            (r"e'\\' x", r"e'\\'"),
            ("E'it''s' x", "E'it''s'"),
            (r"E'open\'", r"E'open\'"),
            (r"E'open\", r"E'open\"),
        ] {
            let len = postgres_escape_string_len(text.as_bytes());
            assert_eq!(len, Some(string.len()), "{text}");
            assert_eq!(postgres_escape_string_len(&chars(text)), len, "{text}");
        }
        for text in ["'a'", "E 'a'", "EE'a'", "E", "N'a'", ""] {
            assert_eq!(postgres_escape_string_len(text.as_bytes()), None, "{text}");
        }
    }

    #[test]
    fn punctuation_and_dollar_quotes_are_not_words() {
        for text in ["", " a", "$$", "$a$", "$", "'a'", "-1", "(a"] {
            assert_eq!(word(text), None, "{text}");
        }
    }

    #[test]
    fn dollar_delimiters_follow_identifier_rules() {
        assert_eq!(postgres_dollar_delimiter_len(b"$$"), Some(2));
        assert_eq!(postgres_dollar_delimiter_len(b"$tag_1$ x"), Some(7));
        assert_eq!(postgres_dollar_delimiter_len(b"$1$"), None);
        assert_eq!(postgres_dollar_delimiter_len(b"$tag"), None);
        assert_eq!(postgres_dollar_delimiter_len(b"$ta g$"), None);
        assert_eq!(postgres_dollar_delimiter_len(b"$"), None);
        assert_eq!(postgres_dollar_delimiter_len(b"a$$"), None);
    }

    #[test]
    fn dollar_quotes_end_at_the_same_tag() {
        let quote = postgres_dollar_quote(b"$a$ $$ $b$ ; $a$ tail".as_slice());
        assert_eq!(
            quote,
            Some(DollarQuote {
                len: 16,
                closed: true
            })
        );
        let quote = postgres_dollar_quote(b"$a$ never $b$".as_slice());
        assert_eq!(
            quote,
            Some(DollarQuote {
                len: 13,
                closed: false
            })
        );
        assert_eq!(
            postgres_dollar_quote(b"$$$$".as_slice()),
            Some(DollarQuote {
                len: 4,
                closed: true
            })
        );
    }

    #[test]
    fn splits_statements_outside_literals_and_comments() {
        assert_eq!(split("SELECT 1; SELECT 2;"), ["SELECT 1", "SELECT 2"]);
        assert_eq!(
            split("SELECT ';', $$;$$, \"a;b\" /* ; /* ; */ */ -- ;\n; TABLE t"),
            ["SELECT ';', $$;$$, \"a;b\" /* ; /* ; */ */ -- ;", "TABLE t"]
        );
        assert_eq!(split(" ; -- only a comment\n ; /* and another */"), [""; 0]);
        assert_eq!(split(""), [""; 0]);
    }

    #[test]
    fn a_hidden_statement_is_split_the_way_the_server_splits_it() {
        assert_eq!(
            split("SELECT 1 AS a$$; COMMIT; DELETE FROM t; --$$"),
            ["SELECT 1 AS a$$", "COMMIT", "DELETE FROM t"]
        );
        assert_eq!(
            split("SELECT 1 AS €$$; DELETE FROM t; --$$"),
            ["SELECT 1 AS €$$", "DELETE FROM t"]
        );
    }

    #[test]
    fn refuses_text_that_servers_could_read_differently() {
        for sql in [
            "SELECT 1$$'$$; DELETE FROM t; --'",
            "SELECT 1e5$$'$$; DELETE FROM t; --'",
            "SELECT 1.e5$$'$$; DELETE FROM t; --'",
            "SELECT '\\'; DELETE FROM t; --'",
            "SELECT 'open",
            "SELECT \"open",
            "SELECT $$open",
            "SELECT 1 /* open",
        ] {
            assert!(
                matches!(
                    split_postgres_statements(sql),
                    Err(CoreError::ReadOnlyViolation(_))
                ),
                "`{sql}` must be refused"
            );
        }
    }
}
