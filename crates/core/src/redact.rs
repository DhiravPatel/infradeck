//! Best-effort redaction of secrets and personal data in text that leaves Infradeck.
//!
//! The AI crate runs every prompt, tool result and saved conversation through this module, and the
//! UI uses the same functions to show what will be sent before anything is sent. Keeping one
//! implementation is what makes that preview trustworthy.
//!
//! There is one entry point for each kind of text:
//!
//! - [`redact_secrets`] for free text: prompts, JSON, one log line.
//! - [`redact_lines`] for a list of log lines, where one secret can span several lines.
//! - [`redact_sql`] for SQL the model has to work on. It touches literals, comments and what is
//!   clearly a secret or personal data, such as a token or a card number.
//! - [`redact_sql_error`] for what a server says about such SQL.
//!
//! All of them are stable: redacting redacted text changes nothing, so text a user has approved is
//! exactly the text that is sent. Every scanner is linear, because one log line can be megabytes.

use std::collections::HashSet;
use std::ops::Range;

use crate::sql_guard::Dialect;
use crate::sql_lex::{postgres_dollar_delimiter_len, postgres_dollar_quote, postgres_word};

/// Start of every placeholder this module writes, up to its optional `_KIND]` suffix.
const PLACEHOLDER_START: &str = "[REDACTED";
const REDACTED: &str = "[REDACTED]";
const REDACTED_JWT: &str = "[REDACTED_JWT]";
const REDACTED_TOKEN: &str = "[REDACTED_TOKEN]";
const REDACTED_AWS_KEY: &str = "[REDACTED_AWS_KEY]";
const REDACTED_PRIVATE_KEY: &str = "[REDACTED_PRIVATE_KEY]";
const REDACTED_EMAIL: &str = "[REDACTED_EMAIL]";
const REDACTED_IBAN: &str = "[REDACTED_IBAN]";
const REDACTED_CARD: &str = "[REDACTED_CARD]";

/// How many characters a scanner looks ahead (or bytes back) to decide what a piece of text is.
///
/// Without a limit, a long line made of many near-matches would take quadratic time.
const LOOKAHEAD: usize = 128;

/// Redacts secrets and personal data in free text.
pub fn redact_secrets(input: &str) -> String {
    until_stable(input.to_string(), |text| {
        redact_values(&redact_private_keys(&strip_color_codes(text)))
    })
}

/// Redacts a list of log lines.
///
/// Every line is an independent record, so an unclosed quote in one line never hides the next one.
/// Private keys are the exception: they span several lines, and the list may hold only a part of
/// one. A key is replaced by a single line, so the result can be shorter than the input.
pub fn redact_lines(lines: &[String]) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }
    until_stable(lines.to_vec(), |lines| {
        let text = redact_private_keys(&strip_color_codes(&lines.join("\n")));
        redact_key_fragments(&text)
            .split('\n')
            .map(redact_values)
            .collect()
    })
}

/// Repeats `redact` until it changes nothing.
///
/// A placeholder can uncover something next to it: digits glued to an email address hide the
/// address until they are replaced themselves.
fn until_stable<T: PartialEq>(mut value: T, redact: impl Fn(&T) -> T) -> T {
    /// More than any real text needs, and a limit that keeps the work linear.
    const MAX_ROUNDS: usize = 8;
    for _ in 0..MAX_ROUNDS {
        let redacted = redact(&value);
        if redacted == value {
            break;
        }
        value = redacted;
    }
    value
}

/// Removes the terminal codes that color a log line. They would separate a key from its value, as
/// in `password<ESC>[0m=hunter2`, and mean nothing to a reader of plain text.
fn strip_color_codes(input: &str) -> String {
    const START: &str = "\u{1b}[";
    let mut out = Replacer::new(input);
    let mut search_from = 0usize;
    while let Some(offset) = input[search_from..].find(START) {
        let start = search_from + offset;
        search_from = end_of(input, start + START.len(), |ch| {
            !(ch.is_ascii_digit() || ch == ';' || ch == ':')
        });
        if input[search_from..].starts_with(|ch: char| ch.is_ascii_alphabetic()) {
            search_from += 1;
            out.replace(start..search_from, "");
        }
    }
    out.finish()
}

/// Redacts everything that fits on one line.
fn redact_values(input: &str) -> String {
    let text = redact_url_credentials(input);
    let text = redact_bearer_tokens(&text);
    let text = redact_jwts(&text);
    let text = redact_known_tokens(&text);
    let text = redact_key_values(&text);
    let text = redact_emails(&text);
    let text = redact_ibans(&text);
    redact_credit_cards(&text)
}

/// Copies text while replacing the spans a scanner reports in ascending order.
struct Replacer<'a> {
    input: &'a str,
    out: String,
    copied: usize,
}

impl<'a> Replacer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            out: String::with_capacity(input.len()),
            copied: 0,
        }
    }

    fn replace(&mut self, span: Range<usize>, with: &str) {
        self.out.push_str(&self.input[self.copied..span.start]);
        self.out.push_str(with);
        self.copied = span.end;
    }

    fn finish(mut self) -> String {
        self.out.push_str(&self.input[self.copied..]);
        self.out
    }
}

/// Position of the first character at or after `start` that satisfies `stop`, or the end.
fn end_of(input: &str, start: usize, stop: impl Fn(char) -> bool) -> usize {
    input[start..]
        .find(stop)
        .map_or(input.len(), |offset| start + offset)
}

fn is_line_break(ch: char) -> bool {
    ch == '\n' || ch == '\r'
}

fn skip_inline_whitespace(input: &str, start: usize) -> usize {
    end_of(input, start, |ch| ch != ' ' && ch != '\t')
}

/// Up to [`LOOKAHEAD`] characters from `start`.
fn ahead(input: &str, start: usize) -> &str {
    let rest = &input[start..];
    let end = rest
        .char_indices()
        .nth(LOOKAHEAD)
        .map_or(rest.len(), |(offset, _)| offset);
    &rest[..end]
}

/// Text between the start of the line and `position`, or `None` when the line started long ago.
fn line_prefix(input: &str, position: usize) -> Option<&str> {
    let mut window_start = position.saturating_sub(LOOKAHEAD);
    while !input.is_char_boundary(window_start) {
        window_start += 1;
    }
    let window = &input[window_start..position];
    match window.rfind(is_line_break) {
        Some(at) => Some(&window[at + 1..]),
        None => (window_start == 0).then_some(window),
    }
}

fn word_char_before(input: &str, position: usize) -> bool {
    input[..position]
        .chars()
        .next_back()
        .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
}

/// Length of the placeholder at the start of `rest`.
fn placeholder_len(rest: &str) -> Option<usize> {
    let kind = rest.strip_prefix(PLACEHOLDER_START)?;
    let kind_len = end_of(kind, 0, |ch| !(ch.is_ascii_uppercase() || ch == '_'));
    kind[kind_len..]
        .starts_with(']')
        .then_some(PLACEHOLDER_START.len() + kind_len + 1)
}

/// Whether `text` holds a placeholder instead of a real value.
///
/// SQL with a placeholder in it must not be run as it is: it would write or search for the
/// placeholder itself.
pub fn has_placeholder(text: &str) -> bool {
    text.match_indices(PLACEHOLDER_START)
        .any(|(at, _)| placeholder_len(&text[at..]).is_some())
}

/// Whether a value is already hidden.
///
/// `[REDACTED]tail` is not: the tail would be the end of a secret.
fn is_placeholder(value: &str) -> bool {
    placeholder_len(value) == Some(value.len())
}

// --- Private keys -------------------------------------------------------------------------------

/// A `-----BEGIN … PRIVATE KEY-----` or `-----END … PRIVATE KEY-----` line marker.
struct KeyMarker {
    begins: bool,
    span: Range<usize>,
}

/// Longest label between the dashes, such as `BEGIN OPENSSH PRIVATE KEY`.
const MAX_KEY_LABEL: usize = 64;

fn private_key_markers(input: &str) -> Vec<KeyMarker> {
    const DASHES: &str = "-----";
    let mut markers = Vec::new();
    let mut from = 0usize;
    while let Some(offset) = input[from..].find(DASHES) {
        let start = from + offset;
        let label_start = start + DASHES.len();
        from = label_start;
        let label = &input[label_start..];
        let begins = label.starts_with("BEGIN ");
        if !begins && !label.starts_with("END ") {
            // `------BEGIN` still contains a marker, one dash further on.
            from = start + 1;
            continue;
        }
        let label_len = label
            .bytes()
            .take(MAX_KEY_LABEL)
            .take_while(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b' ')
            .count();
        if label[..label_len].contains("PRIVATE KEY") && label[label_len..].starts_with(DASHES) {
            let end = label_start + label_len + DASHES.len();
            markers.push(KeyMarker {
                begins,
                span: start..end,
            });
            from = end;
        }
    }
    markers
}

/// Replaces private key blocks, including blocks with a missing begin or end marker.
fn redact_private_keys(input: &str) -> String {
    let markers = private_key_markers(input);
    let mut out = Replacer::new(input);
    let mut index = 0usize;
    while let Some(marker) = markers.get(index) {
        let next = markers.get(index + 1);
        let limit = next.map_or(input.len(), |next| next.span.start);
        let span = match next {
            Some(end) if marker.begins && !end.begins => {
                index += 1;
                marker.span.start..end.span.end
            }
            _ if marker.begins => marker.span.start..key_body_end(input, &marker.span, limit),
            _ => key_body_start(input, out.copied, marker.span.start)..marker.span.end,
        };
        out.replace(span, REDACTED_PRIVATE_KEY);
        index += 1;
    }
    out.finish()
}

fn is_base64_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=')
}

/// Whether `line` can belong to the body of a key whose marker line has `prefix_words` words
/// (a timestamp, a pod name) in front of the marker.
fn is_key_body_line(line: &str, prefix_words: usize) -> bool {
    let line = line.trim();
    if line.is_empty() || line.contains("Proc-Type:") || line.contains("DEK-Info:") {
        return true;
    }
    let last = line.rsplit(char::is_whitespace).next().unwrap_or(line);
    last.chars().all(is_base64_char)
        && (last.len() >= 40 || line.split_whitespace().nth(prefix_words + 1).is_none())
}

fn words_before(input: &str, position: usize) -> usize {
    line_prefix(input, position).map_or(0, |prefix| prefix.split_whitespace().count())
}

/// End of the key body after a begin marker that has no end marker before `limit`.
fn key_body_end(input: &str, marker: &Range<usize>, limit: usize) -> usize {
    let prefix_words = words_before(input, marker.start);
    let input = &input[..limit];
    let line_end = end_of(input, marker.end, |ch| ch == '\n');
    // The body can continue on the marker's own line, often after an escaped line break. Prose
    // after the marker ("... header is missing") stays readable.
    let same_line = input[marker.end..line_end].trim_start();
    let first_word = same_line.split_whitespace().next().unwrap_or_default();
    let mut end = if same_line.is_empty()
        || first_word.starts_with('\\')
        || (first_word.len() >= 16 && first_word.chars().all(is_base64_char))
    {
        line_end
    } else {
        return marker.end;
    };
    while end < limit {
        let next_start = end + 1;
        let next_end = end_of(input, next_start, |ch| ch == '\n');
        if !is_key_body_line(&input[next_start..next_end], prefix_words) {
            break;
        }
        end = next_end;
    }
    end
}

/// Start of the key body before an end marker that has no begin marker after `from`.
fn key_body_start(input: &str, from: usize, marker_start: usize) -> usize {
    let prefix_words = words_before(input, marker_start);
    let mut start = marker_start;
    let mut line_start = input[from..marker_start]
        .rfind('\n')
        .map_or(from, |at| from + at + 1);
    let mut is_last_line = true;
    while line_start > from {
        let previous_end = line_start - 1;
        let previous_start = input[from..previous_end]
            .rfind('\n')
            .map_or(from, |at| from + at + 1);
        let line = &input[previous_start..previous_end];
        // Only the last line of a body is short, so shorter lines above it are ordinary text.
        let is_body =
            is_key_body_line(line, prefix_words) && (is_last_line || line.trim_end().len() >= 40);
        if !is_body {
            break;
        }
        start = previous_start;
        line_start = previous_start;
        is_last_line = false;
    }
    start
}

/// Replaces runs of wrapped base64 lines: the middle of a key whose markers were not selected.
fn redact_key_fragments(input: &str) -> String {
    let mut out = Replacer::new(input);
    let mut run: Option<(Range<usize>, usize)> = None;
    let mut after_marker = false;
    let mut start = 0usize;
    for line in input.split('\n') {
        let end = start + line.len();
        match wrapped_base64_start(line) {
            // A labelled block that is not a private key, such as a certificate, stays as it is.
            Some(_) if after_marker => {}
            Some(offset) => {
                let (span, lines) = run.get_or_insert((start + offset..end, 0));
                span.end = end;
                *lines += 1;
            }
            None => {
                if let Some((span, _)) = run.take().filter(|(_, lines)| *lines > 1) {
                    out.replace(span, REDACTED_PRIVATE_KEY);
                }
                after_marker = line.contains("-----BEGIN ");
            }
        }
        start = end + 1;
    }
    if let Some((span, _)) = run.filter(|(_, lines)| *lines > 1) {
        out.replace(span, REDACTED_PRIVATE_KEY);
    }
    out.finish()
}

/// Offset of the last word of `line` when it is a full line of a wrapped base64 block.
fn wrapped_base64_start(line: &str) -> Option<usize> {
    let line = line.trim_end();
    let start = line.trim_end_matches(|ch: char| !ch.is_whitespace()).len();
    let word = &line[start..];
    let has = |test: fn(&char) -> bool| word.chars().any(|ch| test(&ch));
    // PEM wraps at 64 characters, OpenSSH at 70 and MIME at 76. Hashes are written in one case.
    (matches!(word.len(), 64 | 70 | 76)
        && word.chars().all(is_base64_char)
        && has(char::is_ascii_uppercase)
        && has(char::is_ascii_lowercase))
    .then_some(start)
}

// --- URLs, bearer tokens and tokens with a known shape ------------------------------------------

fn is_url_authority_end(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')' | '}' | ',' | ';'
        )
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = Replacer::new(input);
    let mut search_from = 0usize;
    while let Some(offset) = input[search_from..].find("://") {
        let start = search_from + offset + 3;
        search_from = end_of(input, start, is_url_authority_end);
        if let Some(password) = url_password(input, start, search_from) {
            search_from = search_from.max(password.end);
            if !is_placeholder(&input[password.clone()]) {
                out.replace(password, REDACTED);
            }
        }
    }
    out.finish()
}

/// Password of the URL whose authority is `start..end`.
fn url_password(input: &str, start: usize, end: usize) -> Option<Range<usize>> {
    let authority = &input[start..end];
    let colon = authority.find(':')?;
    let password_start = start + colon + 1;
    let at = match authority.rfind('@') {
        Some(at) => start + at,
        None => {
            // `user:pa/ss@host`: the password holds a character that should have been escaped, so
            // it runs past the usual end. Digits after the colon are a port instead.
            let is_port = authority[colon + 1..].chars().all(|ch| ch.is_ascii_digit());
            if authority.starts_with('[') || (is_port && !authority.ends_with(':')) {
                return None;
            }
            let rest = ahead(input, password_start);
            let rest = &rest[..end_of(rest, 0, |ch| {
                ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>')
            })];
            password_start + rest.rfind('@')?
        }
    };
    (at > password_start).then_some(password_start..at)
}

/// Words that follow "bearer" in prose and in `WWW-Authenticate` challenges.
const BEARER_PROSE: &[&str] = &[
    "and",
    "auth",
    "authentication",
    "authorization",
    "credentials",
    "error",
    "for",
    "format",
    "header",
    "is",
    "must",
    "not",
    "or",
    "realm",
    "scheme",
    "scope",
    "token",
    "tokens",
    "was",
];

/// End of a token that stands on its own, such as the one after `Bearer`.
fn credential_end(input: &str, start: usize) -> usize {
    let mut from = start;
    loop {
        let end = end_of(input, from, |ch| {
            ch.is_whitespace()
                || matches!(ch, '[' | ',' | ';' | ')' | ']' | '}' | '"' | '\'' | '\\')
        });
        if !input[end..].starts_with('[') {
            return end;
        }
        from = end + placeholder_len(&input[end..]).unwrap_or(1);
    }
}

/// The credentials after a scheme such as `Bearer`, in a header that starts at `header_start`.
///
/// They are usually one word, but can be quoted or a list, as in `Token token="abc", nonce="d"`.
fn credentials(input: &str, header_start: usize, start: usize) -> Range<usize> {
    quoted_value(input, start).unwrap_or_else(|| {
        let end = if starts_with_parameter(ahead(input, start)) {
            header_end(input, header_start, start)
        } else {
            credential_end(input, start)
        };
        start..end
    })
}

/// Whether `rest` starts with `name=x` or `name="x"`. A base64 word can end with `=` instead.
fn starts_with_parameter(rest: &str) -> bool {
    let name_end = end_of(rest, 0, |ch| !is_key_char(ch));
    rest[name_end..].strip_prefix('=').is_some_and(|value| {
        let value = value.trim_start_matches(['\\', '"', '\'']);
        !value.starts_with('=') && !closes_value(value)
    })
}

/// Whether the first word, or the name of the first parameter, is in [`BEARER_PROSE`]: `realm="a"`.
fn starts_with_bearer_prose(rest: &str) -> bool {
    let quote = rest.starts_with(['"', '\'']);
    let rest = &rest[usize::from(quote)..];
    let word_end = end_of(rest, 0, |ch| {
        matches!(ch, '=' | '[') || (ends_value(ch) && !matches!(ch, '|' | '&'))
    });
    BEARER_PROSE.contains(&rest[..word_end].trim_end_matches([':', '.']))
        && (!quote || rest[word_end..].starts_with(['"', '\'']))
}

/// The token in the line after `Bearer` when that line was wrapped at `line_end`.
///
/// The next line can also be ordinary text, so only a long word with digits counts.
fn token_on_next_line(input: &str, line_end: usize) -> Option<Range<usize>> {
    let rest = ahead(input, line_end);
    if !rest.starts_with(is_line_break) {
        return None;
    }
    let start = line_end + (rest.len() - rest.trim_start().len());
    let start = start + usize::from(input[start..].starts_with(['"', '\'']));
    opaque_token(input, start)
}

/// The word at `start`, if it is long and mixes letters and digits.
fn opaque_token(input: &str, start: usize) -> Option<Range<usize>> {
    const MIN_LEN: usize = 16;
    let end = end_of(input, start, |ch| {
        !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '.' | '_' | '~' | '+' | '/' | '=')
    });
    let token = &input[start..end];
    let stands_alone = input[end..].chars().next().is_none_or(ends_value);
    (stands_alone
        && token.len() >= MIN_LEN
        && token.contains(|ch: char| ch.is_ascii_digit())
        && token.contains(|ch: char| ch.is_ascii_alphabetic()))
    .then_some(start..end)
}

fn redact_bearer_tokens(input: &str) -> String {
    const BEARER: &str = "bearer";
    // ASCII lowercasing keeps every byte offset.
    let lower = input.to_ascii_lowercase();
    let mut out = Replacer::new(input);
    let mut search_from = 0usize;
    while let Some(offset) = lower[search_from..].find(BEARER) {
        let start = search_from + offset;
        let after = start + BEARER.len();
        search_from = after;
        // Text copied from a web page has a no-break space here.
        let value_start = end_of(input, after, |ch| !ch.is_whitespace() || is_line_break(ch));
        if word_char_before(input, start) {
            continue;
        }
        if let Some(token) = token_on_next_line(input, value_start) {
            search_from = token.end;
            out.replace(token, REDACTED);
            continue;
        }
        if value_start == after {
            continue;
        }
        if starts_with_bearer_prose(ahead(&lower, value_start)) {
            continue;
        }
        let value = credentials(input, start, value_start);
        if value.is_empty() || is_placeholder(&input[value.clone()]) {
            continue;
        }
        search_from = value.end;
        out.replace(value, REDACTED);
    }
    out.finish()
}

fn redact_jwts(input: &str) -> String {
    let mut out = Replacer::new(input);
    let mut search_from = 0usize;
    while let Some(offset) = input[search_from..].find("eyJ") {
        let start = search_from + offset;
        if word_char_before(input, start) {
            search_from = start + 3;
            continue;
        }
        let mut end = start;
        let mut parts = 0usize;
        let mut payload_is_json = false;
        loop {
            let part_start = if parts == 0 { start } else { end + 1 };
            let part_end = end_of(input, part_start, |ch| {
                !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-'
            });
            if part_end == part_start {
                break;
            }
            payload_is_json |= parts == 1 && input[part_start..].starts_with("eyJ");
            parts += 1;
            end = part_end;
            if !input[end..].starts_with('.') {
                break;
            }
        }
        // An unsigned or cut-off token has two parts, but its payload is still JSON.
        if parts >= 3 || payload_is_json {
            out.replace(start..end, REDACTED_JWT);
        }
        search_from = end;
    }
    out.finish()
}

/// Tokens that can be recognised without a key name next to them.
struct TokenShape {
    prefixes: &'static [&'static str],
    /// Fewest characters after the prefix.
    min_len: usize,
    is_body: fn(char) -> bool,
}

fn is_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')
}

fn is_webhook_char(ch: char) -> bool {
    is_token_char(ch) || ch == '/'
}

fn is_crypt_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '/' | '$')
}

fn is_password_hash_char(ch: char) -> bool {
    is_crypt_char(ch) || matches!(ch, '+' | '=' | ',' | ':' | '-' | '_')
}

const TOKEN_SHAPES: &[TokenShape] = &[
    // GitHub
    TokenShape {
        prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
        min_len: 20,
        is_body: is_token_char,
    },
    // GitLab
    TokenShape {
        prefixes: &["glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glsoat-"],
        min_len: 16,
        is_body: is_token_char,
    },
    // Slack
    TokenShape {
        prefixes: &[
            "xoxa-", "xoxb-", "xoxc-", "xoxd-", "xoxe-", "xoxp-", "xoxr-", "xoxs-", "xapp-",
        ],
        min_len: 10,
        is_body: is_token_char,
    },
    TokenShape {
        prefixes: &["hooks.slack.com/services/"],
        min_len: 10,
        is_body: is_webhook_char,
    },
    // AI services, which Infradeck itself holds a key for.
    TokenShape {
        prefixes: &[AI_KEY_PREFIX],
        min_len: 20,
        is_body: is_token_char,
    },
    // Password hashes. Unlike a checksum, they can be attacked offline.
    TokenShape {
        prefixes: &["$2a$", "$2b$", "$2y$", "$5$", "$6$", "$y$"],
        min_len: 40,
        is_body: is_crypt_char,
    },
    TokenShape {
        prefixes: &["$argon2", "SCRAM-SHA-256$"],
        min_len: 40,
        is_body: is_password_hash_char,
    },
];

/// Also starts ordinary names such as `sk-learn`, so the rest must mix digits and capitals.
const AI_KEY_PREFIX: &str = "sk-";

fn known_token_len(rest: &str) -> Option<usize> {
    let (shape, prefix) = TOKEN_SHAPES.iter().find_map(|shape| {
        let prefix = shape
            .prefixes
            .iter()
            .find(|prefix| rest.starts_with(**prefix))?;
        Some((shape, *prefix))
    })?;
    let is_end = |ch: char| !(shape.is_body)(ch);
    let head = ahead(rest, prefix.len());
    let head = &head[..end_of(head, 0, is_end)];
    let is_mixed = head.contains(|ch: char| ch.is_ascii_digit())
        && head.contains(|ch: char| ch.is_ascii_uppercase());
    // `ghs_hazard_statement_codes` is a table. The random part of a token has no underscore.
    let is_name = prefix.starts_with("gh")
        && head[..shape.min_len.min(head.len())].contains(['_', '-'])
        && !head.contains("_eyJ");
    (head.len() >= shape.min_len && !is_name && (is_mixed || prefix != AI_KEY_PREFIX))
        .then(|| end_of(rest, prefix.len(), is_end))
}

/// Length of the AWS access key ID at the start of `rest`.
fn aws_key_id_len(rest: &str) -> Option<usize> {
    const LEN: usize = 20;
    let is_key = ["AKIA", "ASIA", "ABIA", "ACCA"]
        .iter()
        .any(|prefix| rest.starts_with(prefix))
        && rest
            .bytes()
            .take(LEN)
            .filter(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
            .count()
            == LEN
        && !rest[LEN..].starts_with(|ch: char| ch.is_ascii_alphanumeric());
    is_key.then_some(LEN)
}

/// Length of the unlabelled AWS secret key at the start of `rest`.
///
/// The shape alone, 40 base64 characters, is too common to hide everywhere.
fn aws_secret_len(rest: &str) -> Option<usize> {
    const LEN: usize = 40;
    let len = rest
        .chars()
        .take(LEN + 1)
        .take_while(|ch| is_base64_char(*ch))
        .count();
    let has = |test: fn(&u8) -> bool| rest.as_bytes()[..len].iter().any(test);
    (len == LEN && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase)).then_some(len)
}

fn redact_known_tokens(input: &str) -> String {
    let mut out = Replacer::new(input);
    let mut previous: Option<char> = None;
    // Exported credentials put the key ID and the secret on one line.
    let mut aws_line_end = 0usize;
    let mut index = 0usize;
    while let Some(ch) = input[index..].chars().next() {
        let rest = &input[index..];
        let starts_word = previous.is_none_or(|ch| !ch.is_ascii_alphanumeric());
        let found = if !starts_word {
            None
        } else if let Some(len) = aws_key_id_len(rest) {
            if index >= aws_line_end {
                aws_line_end = end_of(input, index, is_line_break);
            }
            Some((len, REDACTED_AWS_KEY))
        } else if index < aws_line_end
            && previous.is_none_or(|ch| !is_base64_char(ch) || ch == '=')
            && let Some(len) = aws_secret_len(rest)
        {
            Some((len, REDACTED_AWS_KEY))
        } else {
            known_token_len(rest).map(|len| (len, REDACTED_TOKEN))
        };
        let len = match found {
            Some((len, placeholder)) => {
                out.replace(index..index + len, placeholder);
                len
            }
            None => ch.len_utf8(),
        };
        index += len;
        previous = input[..index].chars().next_back();
    }
    out.finish()
}

// --- `key: value` and `key=value` ---------------------------------------------------------------

/// What a sensitive key says about the shape of its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// A password or passphrase, which can contain spaces.
    Password,
    /// A token or key: one word.
    Secret,
    /// An `Authorization` header: a scheme, then credentials.
    Authorization,
    /// A `Cookie` or `Set-Cookie` header.
    Cookie,
}

/// Endings that mark a password in any spelling: `db_password`, `userPassword`, `PGPASSWORD`.
const PASSWORD_ENDINGS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passwordconfirmation",
    "passwordconfirm",
];

/// Endings that mark a token or key, compared without `_` and `-`.
const SECRET_ENDINGS: &[&str] = &[
    "secret",
    "token",
    "apikey",
    "secretkey",
    "privatekey",
    "accesskey",
    "accesskeyid",
    "accountkey",
    "encryptionkey",
    "masterkey",
    "signingkey",
    // `RABBITMQ_ERLANG_COOKIE` is a cluster password, not an HTTP header.
    "cookie",
    // Signed URLs work like a password until they expire.
    "amzsignature",
    "googsignature",
    "rediscliauth",
    // Rails signs every session with it.
    "secretkeybase",
];

fn key_kind(key: &str) -> Option<KeyKind> {
    // Sign-up forms send `password1` and `password2`.
    let key = key.trim_end_matches(|ch: char| ch.is_ascii_digit() || matches!(ch, '_' | '-'));
    let compact: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    let ends_with_any = |endings: &[&str]| endings.iter().any(|ending| compact.ends_with(ending));

    if compact.ends_with("authorization") {
        return Some(KeyKind::Authorization);
    }
    if matches!(compact.as_str(), "cookie" | "setcookie" | "httpcookie")
        || compact.ends_with("cookies")
    {
        return Some(KeyKind::Cookie);
    }
    if ends_with_any(PASSWORD_ENDINGS) || matches!(compact.as_str(), "sshpass" | "requirepass") {
        return Some(KeyKind::Password);
    }
    // Every .NET stack trace names assemblies by their public key token.
    if compact == "publickeytoken" {
        return None;
    }
    if ends_with_any(SECRET_ENDINGS) {
        return Some(KeyKind::Secret);
    }
    // Too short to search inside longer words such as `bypass`, so they must be a whole word.
    (compact.ends_with("pass") || compact.ends_with("pwd"))
        .then(|| identifier_words(key))
        .and_then(|words| words.last().cloned())
        .filter(|word| word == "pass" || word == "pwd")
        .map(|_| KeyKind::Password)
}

fn is_sensitive_key(token: &str) -> bool {
    key_kind(token).is_some()
}

fn is_key_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
}

fn redact_key_values(input: &str) -> String {
    redact_key_values_where(input, |_| true)
}

/// Only looks at the keys for which `is_key` is true.
fn redact_key_values_where(input: &str, is_key: impl Fn(&Range<usize>) -> bool) -> String {
    let mut out = Replacer::new(input);
    let mut index = 0usize;
    while let Some(ch) = input[index..].chars().next() {
        if !(ch.is_ascii_alphabetic() || ch == '_') {
            index += ch.len_utf8();
            continue;
        }
        let key = index..end_of(input, index, |ch| !is_key_char(ch));
        index = key.end;
        if input[..key.start].ends_with("://") {
            // A user name, as in `https://x-access-token:…@host`. The password is hidden already.
            continue;
        }
        let value = key_kind(&input[key.clone()])
            .filter(|_| is_key(&key))
            .and_then(|kind| secret_value(input, &key, kind))
            .filter(|value| !value.is_empty() && !is_placeholder(&input[value.clone()]));
        if let Some(value) = value {
            index = value.end;
            out.replace(value, REDACTED);
        }
    }
    out.finish()
}

/// Finds the value that belongs to a sensitive key.
fn secret_value(input: &str, key: &Range<usize>, kind: KeyKind) -> Option<Range<usize>> {
    // PostgreSQL reports a duplicate as `Key (token)=(abc) already exists`.
    if input[key.end..].starts_with(")=(") {
        let start = key.end + 3;
        return Some(start..end_of(input, start, |ch| ch == ')' || is_line_break(ch)));
    }
    let after_key = skip_closing_bracket(input, skip_closing_quote(input, key.end));
    let gap = skip_inline_whitespace(input, after_key);
    let Some((separator, start)) = separator_at(input, gap) else {
        return (gap > after_key)
            .then(|| unseparated_value(input, key, gap, kind))
            .flatten();
    };
    let value = match kind {
        KeyKind::Authorization => authorization_value(input, key, start, separator),
        KeyKind::Cookie => cookie_value(input, key, start, separator),
        KeyKind::Password | KeyKind::Secret => {
            // The keys of an object are looked at next.
            if separator == ':'
                && (starts_object(ahead(input, start)) || is_test_result(input, key, start))
            {
                return None;
            }
            if let Some(value) = enclosed_value(input, start) {
                return Some(value);
            }
            bare_value(input, key, start, separator, kind)
        }
    };
    let text = &input[value.clone()];
    (!is_harmless_value(text, &input[key.clone()], kind)).then_some(value)
}

/// Skips the quote that closes a key, as in `"password": …` or `\"password\": …`.
fn skip_closing_quote(input: &str, key_end: usize) -> usize {
    let quote = end_of(input, key_end, |ch| ch != '\\');
    if input[quote..].starts_with(['"', '\'']) {
        quote + 1
    } else {
        key_end
    }
}

/// Skips the bracket that closes a key, as in `config["password"] = …` or the form field
/// `user[password]=…`, which can be URL-encoded.
fn skip_closing_bracket(input: &str, position: usize) -> usize {
    ["]", "%5D", "%5d"]
        .iter()
        .find(|bracket| input[position..].starts_with(**bracket))
        .map_or(position, |bracket| position + bracket.len())
}

/// Reads `=`, `:`, `:=`, `=>`, `==` or the `:: ` of LDIF, and the spaces after it.
fn separator_at(input: &str, position: usize) -> Option<(char, usize)> {
    let mut chars = input[position..].chars();
    let separator = chars.next().filter(|ch| matches!(ch, '=' | ':'))?;
    let next = chars.next();
    let is_double_colon = separator == ':' && next == Some(':');
    if is_double_colon && chars.next() != Some(' ') {
        // A path such as `auth::token::parse`.
        return None;
    }
    let is_double = is_double_colon || next == Some('=') || (separator == '=' && next == Some('>'));
    let start = position + 1 + usize::from(is_double);
    Some((separator, skip_inline_whitespace(input, start)))
}

/// A value after a space only: `PASSWORD 'x'` in SQL and `--password x` on a command line.
fn unseparated_value(
    input: &str,
    key: &Range<usize>,
    start: usize,
    kind: KeyKind,
) -> Option<Range<usize>> {
    let before = input[..key.start].trim_end_matches('-');
    let dashes = key.start - before.len();
    let is_flag = (1..=2).contains(&dashes)
        && !before.ends_with(|ch: char| !ch.is_whitespace() && !matches!(ch, '"' | '\''));
    if is_flag {
        return (!input[start..].starts_with('-')).then(|| {
            quoted_value(input, start).unwrap_or_else(|| start..bare_value_end(input, start, true))
        });
    }
    (kind == KeyKind::Password)
        .then(|| quoted_value(input, start))
        .flatten()
}

/// The rest of `'\''` and `'"'"'`, which put a quote inside a single-quoted shell word.
const SHELL_QUOTES: &[&[u8]] = &[b"\\''", b"\"'\"'"];

/// Contents of the quoted string at `start`, including `N'…'` and `b"…"` prefixes.
///
/// The quotes can be escaped any number of times, because logs often hold JSON inside JSON. An
/// unclosed string runs to the end of the text.
fn quoted_value(input: &str, start: usize) -> Option<Range<usize>> {
    let bytes = input.as_bytes();
    let mut index = start;
    if bytes
        .get(index)
        .is_some_and(|byte| matches!(byte, b'N' | b'n' | b'E' | b'e' | b'B' | b'b' | b'u'))
    {
        index += 1;
    }
    let escapes_start = index;
    while bytes.get(index) == Some(&b'\\') {
        index += 1;
    }
    let level = index - escapes_start;
    let quote = *bytes
        .get(index)
        .filter(|byte| matches!(byte, b'"' | b'\''))?;
    let content_start = index + 1;

    let mut escapes = 0usize;
    index = content_start;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'\\' {
            escapes += 1;
        } else {
            let rest = &bytes[index + 1..];
            let closes = byte == quote
                && if level == 0 {
                    // A letter after it means that nobody escaped it: `password='it's mine'`.
                    escapes.is_multiple_of(2)
                        && !rest.first().is_some_and(u8::is_ascii_alphanumeric)
                } else {
                    escapes <= level
                };
            let shell_quote = SHELL_QUOTES.iter().find(|text| rest.starts_with(text));
            if let Some(text) = shell_quote.filter(|_| closes && level == 0 && quote == b'\'') {
                index += text.len();
            } else if closes {
                // A doubled quote is an escaped one, except in an empty string.
                let is_doubled = level == 0 && bytes.get(index + 1) == Some(&quote);
                if !is_doubled {
                    let end = if level == 0 { index } else { index - escapes };
                    return Some(content_start..end);
                }
                index += 1;
            }
            escapes = 0;
        }
        index += 1;
    }
    Some(content_start..input.len())
}

/// Whether `rest` starts with an object, such as `{"key": "x"}`. Password stores put a plain word
/// in braces before the value instead: `{noop}hunter2`.
fn starts_object(rest: &str) -> bool {
    rest.strip_prefix('{').is_some_and(|content| {
        let word_end = end_of(content, 0, |ch| {
            ch.is_whitespace() || matches!(ch, ':' | '=' | ',' | '"' | '\'' | '{' | '}')
        });
        word_end == 0 || !content[word_end..].starts_with('}')
    })
}

/// Contents of a quoted, bracketed or braced value.
fn enclosed_value(input: &str, start: usize) -> Option<Range<usize>> {
    let Some(end) = bracket_end(input, start) else {
        return quoted_value(input, start);
    };
    // The brackets in `[ab]cd` are a part of the value.
    closes_value(&input[skip_bracket(input, end)..]).then_some(start + 1..end)
}

/// Skips the closing bracket that [`bracket_end`] found, which is missing in a cut-off line.
fn skip_bracket(input: &str, end: usize) -> usize {
    end + usize::from(input[end..].starts_with([']', '}']))
}

/// End of the text inside the `[…]` or `{…}` that starts at `start`.
fn bracket_end(input: &str, start: usize) -> Option<usize> {
    let close = match input[start..].chars().next()? {
        '[' if placeholder_len(&input[start..]).is_none() => ']',
        '{' => '}',
        _ => return None,
    };
    let mut quote: Option<char> = None;
    let mut end = start + 1;
    while let Some(ch) = input[end..].chars().next() {
        match ch {
            '\n' | '\r' => break,
            '"' | '\'' if quote == Some(ch) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(ch),
            _ if ch == close && quote.is_none() => break,
            _ => {}
        }
        end += placeholder_len(&input[end..]).unwrap_or(ch.len_utf8());
    }
    Some(end)
}

/// Whether an unquoted value can end before `ch`.
fn ends_value(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            ',' | ';' | '&' | '|' | ')' | ']' | '}' | '"' | '\'' | '\\'
        )
}

/// Whether a value that is followed by `rest` is complete.
fn closes_value(rest: &str) -> bool {
    rest.chars().next().is_none_or(ends_value)
}

/// Whether `rest` starts with another `name=` or `name:`, after `separator`.
///
/// Connection strings allow spaces in names. Form fields look like `user[name]`, which is
/// `user%5Bname%5D` in a URL.
fn starts_with_pair(rest: &str, separator: char) -> bool {
    let rest = ahead(rest, 0).trim_start();
    let name_end = end_of(rest, 0, |ch| {
        let is_allowed = match separator {
            ';' => ch == ' ',
            '&' => matches!(ch, '[' | ']' | '%'),
            _ => false,
        };
        !(is_key_char(ch) || ch == '.' || is_allowed)
    });
    rest.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
        && rest[name_end..].trim_start().starts_with(['=', ':'])
}

/// End of an unquoted word.
///
/// Passwords contain punctuation, so a comma or bracket only ends the value when something other
/// than more value follows it. `splits_pairs` is off where the shell already splits on spaces.
fn bare_value_end(input: &str, start: usize, splits_pairs: bool) -> usize {
    let mut escapes_start: Option<usize> = None;
    let mut position = start;
    while let Some(ch) = input[position..].chars().next() {
        if let Some(len) = placeholder_len(&input[position..]) {
            position += len;
            escapes_start = None;
            continue;
        }
        let rest = &input[position + ch.len_utf8()..];
        // A backslash keeps a space inside a shell word: `my\ secret`.
        let is_escaped = escapes_start.is_some_and(|from| (position - from) % 2 == 1);
        let ends = match ch {
            '"' | '\'' if closes_value(rest) => return escapes_start.unwrap_or(position),
            ')' | ']' | '}' => closes_value(rest),
            ',' | ';' | '&' | '|' if splits_pairs => {
                closes_value(rest) || starts_with_pair(rest, ch)
            }
            ' ' | '\t' => !is_escaped,
            _ => ch.is_whitespace(),
        };
        if ends {
            return position;
        }
        escapes_start = (ch == '\\').then(|| escapes_start.unwrap_or(position));
        position += ch.len_utf8();
    }
    input.len()
}

/// An unquoted value after `=` or `:`.
fn bare_value(
    input: &str,
    key: &Range<usize>,
    start: usize,
    separator: char,
    kind: KeyKind,
) -> Range<usize> {
    // `{noop}hunter2`: spaces and commas inside the brackets do not end the value.
    let word_start = bracket_end(input, start).map_or(start, |end| skip_bracket(input, end));
    let before = input[..key.start].chars().next_back();
    let is_environment_variable = separator == '='
        && start == key.end + 1
        && before.is_none_or(|ch| ch.is_whitespace() || matches!(ch, '"' | '\''))
        && !input[key.clone()].contains(|ch: char| ch.is_ascii_lowercase());
    if is_environment_variable {
        return match before.filter(|ch| !ch.is_whitespace()) {
            // `"PGPASSWORD=my secret"`: the quotes around the whole pair end the value.
            Some(quote) => {
                let end = end_of(input, start, |ch| ch == quote || is_line_break(ch));
                start..start + input[start..end].trim_end_matches('\\').len()
            }
            None => start..bare_value_end(input, word_start, false),
        };
    }
    let end = bare_value_end(input, word_start, true);
    if kind != KeyKind::Password || end == start {
        return start..end;
    }
    let end = if separator == ':' && starts_line(input, key.start) {
        phrase_end(input, end)
    } else if separator == '=' {
        connection_string_value_end(input, key.start, end)
    } else {
        end
    };
    start..end
}

/// Whether only a log prefix (timestamps, `[source]`) or a list dash stands before `position`.
fn starts_line(input: &str, position: usize) -> bool {
    line_prefix(input, position).is_some_and(|prefix| {
        prefix.split_whitespace().all(|word| {
            matches!(word, "-" | "\"" | "'")
                || word.starts_with(|ch: char| ch.is_ascii_digit() || ch == '[')
        })
    })
}

/// Extends a password to the whole phrase: `password: correct horse battery`.
fn phrase_end(input: &str, first_word_end: usize) -> usize {
    let mut end = first_word_end;
    loop {
        let next = skip_inline_whitespace(input, end);
        let rest = &input[next..];
        if next == end || rest.starts_with(['#', '|']) || starts_with_pair(rest, ' ') {
            return end;
        }
        let word_end = bare_value_end(input, next, true);
        if word_end == next {
            return end;
        }
        end = word_end;
    }
}

/// Extends a password with spaces to the `;` that ends it in a connection string.
fn connection_string_value_end(input: &str, key_start: usize, end: usize) -> usize {
    let rest = ahead(input, end);
    let Some(offset) = rest.find([';', '=', '"', '\n', '\r']) else {
        return end;
    };
    let is_connection_string = rest[offset..].starts_with(';')
        && (input[..key_start].trim_end_matches(' ').ends_with(';')
            || starts_with_pair(&rest[offset + 1..], ';'));
    if is_connection_string {
        end + offset
    } else {
        end
    }
}

/// Whether this is a test report (`--- PASS: TestLogin`, `pass: 12 fail: 0`) and not a password.
fn is_test_result(input: &str, key: &Range<usize>, start: usize) -> bool {
    /// Longer numbers are more likely a password than a number of tests.
    const MAX_COUNT_LEN: usize = 5;
    let rest = ahead(input, start);
    let count_len = end_of(rest, 0, |ch| !ch.is_ascii_digit());
    let is_count = (1..=MAX_COUNT_LEN).contains(&count_len) && closes_value(&rest[count_len..]);
    let key_text = &input[key.clone()];
    (key_text.eq_ignore_ascii_case("pass") && is_count)
        || (key_text == "PASS" && input[..key.start].ends_with("--- "))
}

/// Whether an unquoted value says something about the secret instead of being one.
fn is_harmless_value(value: &str, key: &str, kind: KeyKind) -> bool {
    const WORDS: &[&str] = &[
        "null",
        "nil",
        "none",
        "undefined",
        "true",
        "false",
        "enabled",
        "disabled",
        "required",
        "<nil>",
        "<none>",
        "<unset>",
        "?",
        "%s",
    ];
    let is_parameter = value
        .strip_prefix('$')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    // `a.token = b.token` compares two columns. A longer value would be read again from its start
    // by every key inside it.
    let is_same_column = value.len() <= LOOKAHEAD
        && value.chars().all(|ch| is_key_char(ch) || ch == '.')
        && value
            .rsplit_once('.')
            .is_some_and(|(_, column)| column.eq_ignore_ascii_case(key));
    WORDS.contains(&value.to_ascii_lowercase().as_str())
        || is_parameter
        || is_same_column
        // A parser's `unexpected token: ;`.
        || (kind == KeyKind::Secret && value.chars().all(|ch| ch.is_ascii_punctuation()))
}

// --- HTTP headers -------------------------------------------------------------------------------

/// Schemes followed by one opaque word.
const SINGLE_VALUE_SCHEMES: &[&str] = &[
    "basic",
    "bearer",
    "token",
    "negotiate",
    "ntlm",
    "apikey",
    "jwt",
    "sharedkey",
];

/// Schemes followed by a list of parameters.
const PARAMETER_SCHEMES: &[&str] = &[
    "digest",
    "oauth",
    "hawk",
    "aws4-hmac-sha256",
    "signature",
    "sharedaccesssignature",
];

/// The credentials of an `Authorization` header. A known scheme name stays readable.
fn authorization_value(
    input: &str,
    key: &Range<usize>,
    start: usize,
    separator: char,
) -> Range<usize> {
    let enclosed = enclosed_value(input, start).map(|value| {
        // Go prints headers as `[Basic abc]` and JSON dumps use `["Basic abc"]`. A list with more
        // than one value is hidden completely.
        quoted_value(input, value.start)
            .filter(|inner| {
                !inner.is_empty()
                    && inner.end <= value.end
                    && skip_closing_quote(input, inner.end) >= value.end
            })
            .unwrap_or(value)
    });
    let start = enclosed.as_ref().map_or(start, |value| value.start);
    let scheme_end = (start + end_of(ahead(input, start), 0, char::is_whitespace))
        .min(enclosed.as_ref().map_or(input.len(), |value| value.end));
    let scheme = input[start..scheme_end].to_ascii_lowercase();
    let value_start = skip_inline_whitespace(input, scheme_end);
    let has_parameters = PARAMETER_SCHEMES.contains(&scheme.as_str());
    let has_single_value = SINGLE_VALUE_SCHEMES.contains(&scheme.as_str());
    match enclosed {
        Some(value) if has_parameters || has_single_value => value_start.min(value.end)..value.end,
        // The format is unknown, so hide all of it.
        Some(value) => value,
        None if has_single_value => credentials(input, key.start, value_start),
        None if has_parameters => value_start..header_end(input, key.start, value_start),
        // `key=value` log lines go on with more pairs. A header takes up the rest of its line.
        None if separator == '=' => start..bare_value_end(input, start, true),
        None => start..header_end(input, key.start, start),
    }
}

/// The contents of a `Cookie` or `Set-Cookie` header.
fn cookie_value(input: &str, key: &Range<usize>, start: usize, separator: char) -> Range<usize> {
    if let Some(value) = enclosed_value(input, start) {
        return value;
    }
    if separator == '=' {
        // `cookie=a=1; b=2 status=200`: a cookie goes on after a semicolon only.
        let is_end = |ch: char| ch.is_whitespace() || ch == '"';
        let mut end = end_of(input, start, is_end);
        while input[..end].ends_with(';') && input[end..].starts_with(' ') {
            end = end_of(input, end + 1, is_end);
        }
        return start..end;
    }
    // Prose such as `cookie: not found` has several words, no pair and no bracket.
    let head = ahead(input, start);
    let head = head[..end_of(head, 0, is_line_break)].trim_end();
    if head.contains('=') || !head.contains(char::is_whitespace) || head.starts_with(['[', '{']) {
        start..header_end(input, key.start, start)
    } else {
        start..start
    }
}

/// End of an unquoted header value: the line break, or the quote that closes the whole header.
fn header_end(input: &str, key_start: usize, start: usize) -> usize {
    let in_single_quotes = input[..key_start].ends_with('\'');
    let mut in_quotes = false;
    let mut previous = ' ';
    let mut escapes_start: Option<usize> = None;
    for (offset, ch) in input[start..].char_indices() {
        let position = start + offset;
        match ch {
            '\n' | '\r' => return position,
            '\\' => {
                escapes_start = escapes_start.or(Some(position));
                continue;
            }
            // An escaped line break in a dumped request: `Cookie: a=1\r\nHost: b`.
            'n' | 'r' if !in_quotes && escapes_start.is_some() => {
                return escapes_start.unwrap_or(position);
            }
            '\'' if in_single_quotes => return position,
            '"' if in_quotes => in_quotes = false,
            // A quoted parameter: `Digest username="bob"`.
            '"' if previous == '=' => in_quotes = true,
            '"' => return escapes_start.unwrap_or(position),
            _ => {}
        }
        escapes_start = None;
        previous = ch;
    }
    input.len()
}

// --- Sensitive names -----------------------------------------------------------------------------

fn identifier_words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words = Vec::new();
    let mut current = String::new();
    for (index, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        if !current.is_empty() && ch.is_ascii_uppercase() {
            let previous = chars[index - 1];
            let next_is_lower = chars
                .get(index + 1)
                .is_some_and(|next| next.is_ascii_lowercase());
            let camel_boundary = previous.is_ascii_lowercase()
                || previous.is_ascii_digit()
                || (previous.is_ascii_uppercase() && next_is_lower);
            if camel_boundary {
                words.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

const PII_STATUS_MARKERS: &[&str] = &[
    "verified",
    "unverified",
    "confirmed",
    "count",
    "total",
    "sent",
    "enabled",
    "disabled",
    "valid",
    "invalid",
    "status",
    "flag",
    "exists",
    "present",
    "has",
    "is",
    "was",
    "were",
    "pending",
    "failed",
    "bounced",
    "opened",
    "clicked",
    "subscribed",
];

const TECHNICAL_ADDRESS_QUALIFIERS: &[&str] = &[
    "ip",
    "mac",
    "server",
    "host",
    "socket",
    "bind",
    "listen",
    "source",
    "destination",
    "return",
    "memory",
    "network",
    "remote",
    "url",
    "uri",
    "proxy",
    "gateway",
    "interface",
    "peer",
];

fn is_pii_name(name: &str) -> bool {
    let words = identifier_words(name);
    if words.is_empty() {
        return false;
    }
    let joined = words.join("");
    let has_status = words
        .iter()
        .any(|word| PII_STATUS_MARKERS.contains(&word.as_str()));
    let has_word = |target: &str| words.iter().any(|word| word == target);
    let has_sequence = |sequence: &[&str]| {
        words.windows(sequence.len()).any(|window| {
            window
                .iter()
                .zip(sequence)
                .all(|(word, expected)| word.as_str() == *expected)
        })
    };

    if matches!(
        joined.as_str(),
        "email"
            | "phonenumber"
            | "tckimlik"
            | "nationalid"
            | "taxid"
            | "creditcard"
            | "cardnumber"
            | "birthdate"
            | "dateofbirth"
            | "homeaddress"
            | "streetaddress"
            | "billingaddress"
            | "shippingaddress"
    ) {
        return !has_status;
    }
    if matches!(
        joined.as_str(),
        "dob" | "ssn" | "tckn" | "vkn" | "iban" | "cvv" | "cvc" | "passport"
    ) {
        return !has_status;
    }
    if has_word("email") || has_sequence(&["e", "mail"]) {
        return !has_status;
    }
    if has_word("phone") || has_word("mobile") || has_word("gsm") {
        return !has_status;
    }
    if has_word("ssn")
        || has_word("tckn")
        || has_word("vkn")
        || has_word("iban")
        || has_word("cvv")
        || has_word("cvc")
        || has_word("passport")
        || has_word("dob")
    {
        return !has_status;
    }
    if has_sequence(&["tc", "kimlik"])
        || has_sequence(&["national", "id"])
        || has_sequence(&["tax", "id"])
        || has_sequence(&["credit", "card"])
        || has_sequence(&["card", "number"])
        || has_sequence(&["birth", "date"])
        || has_sequence(&["date", "of", "birth"])
    {
        return !has_status;
    }
    if has_word("address") {
        let technical = words
            .iter()
            .any(|word| TECHNICAL_ADDRESS_QUALIFIERS.contains(&word.as_str()));
        return !technical && !has_status;
    }
    false
}

/// Returns whether a field name, secret key or Redis key looks secret- or PII-bearing.
///
/// Matches delimiter-separated sensitive segments (`db:password:1`, `user_token`) as well as
/// unambiguous substrings (`userPassword`, `apikey`) without over-matching short words like
/// `pass` inside ordinary words. PII names such as `email`, `phoneNumber`, `tckn`, `iban` and
/// `billing_address` are detected case-insensitively across `snake_case`, `kebab-case` and
/// `camelCase`, while status/audit fields such as `email_verified` or technical fields such as
/// `ip_address` are intentionally left alone.
pub fn is_sensitive_name(name: &str) -> bool {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if is_sensitive_key(trimmed) {
        return true;
    }
    if lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|segment| !segment.is_empty())
        .any(is_sensitive_key)
    {
        return true;
    }
    const UNAMBIGUOUS_PATTERNS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "private_key",
        "privatekey",
        "credential",
    ];
    if UNAMBIGUOUS_PATTERNS
        .iter()
        .any(|pattern| lower.contains(pattern))
    {
        return true;
    }
    is_pii_name(trimmed)
}

// --- Personal data -------------------------------------------------------------------------------

fn is_email_local_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '%' | '+' | '-')
}

fn is_email_domain_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.')
}

fn valid_email_local(local: &str) -> bool {
    !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.chars().any(|ch| ch.is_ascii_alphanumeric())
}

fn valid_email_domain(domain: &str) -> bool {
    let labels = domain.split('.').collect::<Vec<_>>();
    if labels.len() < 2 {
        return false;
    }
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    }) {
        return false;
    }
    labels
        .last()
        .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|ch| ch.is_ascii_alphabetic()))
}

fn redact_emails(input: &str) -> String {
    redact_emails_unless(input, |_| false)
}

/// Leaves out an address when `is_code` is true for the text behind it.
fn redact_emails_unless(input: &str, is_code: impl Fn(&str) -> bool) -> String {
    let mut out = Replacer::new(input);
    let mut search_from = 0usize;
    while let Some(offset) = input[search_from..].find('@') {
        let at = search_from + offset;
        let before = input[search_from..at].trim_end_matches(is_email_local_char);
        let start = search_from + before.len();
        let domain_end = end_of(input, at + 1, |ch| !is_email_domain_char(ch));
        let domain = input[at + 1..domain_end].trim_end_matches('.');
        search_from = at + 1;
        if !input[..start].ends_with("://")
            && valid_email_local(&input[start..at])
            && valid_email_domain(domain)
            && !is_code(&input[at + 1 + domain.len()..])
        {
            search_from += domain.len();
            out.replace(start..search_from, REDACTED_EMAIL);
        }
    }
    out.finish()
}

fn has_iban_prefix(input: &str) -> bool {
    let mut chars = input.chars();
    let (Some(first), Some(second), Some(third), Some(fourth)) =
        (chars.next(), chars.next(), chars.next(), chars.next())
    else {
        return false;
    };
    first.is_ascii_uppercase()
        && second.is_ascii_uppercase()
        && third.is_ascii_digit()
        && fourth.is_ascii_digit()
}

fn is_valid_iban(compact: &str) -> bool {
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let bytes = compact.as_bytes();
    if !(bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit())
    {
        return false;
    }
    if !bytes
        .iter()
        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return false;
    }
    let mut remainder = 0u32;
    for &byte in bytes[4..].iter().chain(bytes[..4].iter()) {
        if byte.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(byte - b'0')) % 97;
        } else {
            let value = u32::from(byte - b'A') + 10;
            remainder = (remainder * 100 + value) % 97;
        }
    }
    remainder == 1
}

fn redact_ibans(input: &str) -> String {
    let mut out = Replacer::new(input);
    let mut previous: Option<char> = None;
    let mut index = 0usize;
    while let Some(ch) = input[index..].chars().next() {
        let boundary_before = previous.is_none_or(|ch| !ch.is_ascii_alphanumeric());
        if boundary_before
            && has_iban_prefix(&input[index..])
            && let Some(end) = iban_end(input, index)
        {
            out.replace(index..end, REDACTED_IBAN);
            index = end;
            previous = Some('0');
            continue;
        }
        previous = Some(ch);
        index += ch.len_utf8();
    }
    out.finish()
}

/// End of the valid IBAN at `start`, which can be written in groups separated by single spaces.
fn iban_end(input: &str, start: usize) -> Option<usize> {
    const MAX_LEN: usize = 34;
    let mut compact = String::with_capacity(MAX_LEN);
    let mut end = start;
    for (offset, ch) in input[start..].char_indices() {
        if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
            if compact.len() == MAX_LEN {
                return None;
            }
            compact.push(ch);
            end = start + offset + 1;
        } else if ch != ' ' || end != start + offset {
            break;
        }
    }
    let boundary_after = !input[end..].starts_with(|ch: char| ch.is_ascii_alphanumeric());
    (boundary_after && is_valid_iban(&compact)).then_some(end)
}

fn passes_luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &digit in digits.iter().rev() {
        let mut value = u32::from(digit - b'0');
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Sizes of the groups in which card numbers are printed.
const CARD_GROUPS: &[&[usize]] = &[&[4, 4, 4, 4, 3], &[4, 4, 4, 4], &[4, 6, 5], &[4, 6, 4]];

/// Whether `digits` can be a card number, by its length, first digits and check digit.
///
/// A tenth of all numbers have a valid check digit. Checking the first digits as well keeps
/// timestamps in milliseconds readable, which start with 1.
fn is_card_number(digits: &[u8]) -> bool {
    let is_known_issuer = match digits {
        [b'4', ..] => true,
        [b'3' | b'5' | b'6', ..] => digits.len() > 13,
        [b'2', ..] => {
            digits.len() > 13 && (b"2221".as_slice()..=b"2720".as_slice()).contains(&&digits[..4])
        }
        _ => false,
    };
    (13..=19).contains(&digits.len()) && is_known_issuer && passes_luhn(digits)
}

/// End of the card number that starts at `start`, where a run of `run_len` digits starts.
fn card_end(input: &str, start: usize, run_len: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let grouped = |groups: &[usize]| {
        let mut end = start + groups[0];
        let mut digits = bytes[start..end].to_vec();
        let separator = bytes.get(end).filter(|byte| matches!(byte, b' ' | b'-'))?;
        for len in &groups[1..] {
            let group = bytes.get(end + 1..end + 1 + len)?;
            if bytes[end] != *separator || !group.iter().all(u8::is_ascii_digit) {
                return None;
            }
            digits.extend(group);
            end += 1 + len;
        }
        (!bytes.get(end).is_some_and(u8::is_ascii_digit) && is_card_number(&digits)).then_some(end)
    };
    if run_len == CARD_GROUPS[0][0] {
        CARD_GROUPS.iter().find_map(|groups| grouped(groups))
    } else {
        let end = start + run_len;
        is_card_number(&bytes[start..end]).then_some(end)
    }
}

/// Whether the digits at `span` belong to something longer: a hash, a name or a decimal number.
fn is_inside_word(input: &str, span: &Range<usize>) -> bool {
    let mut before = input[..span.start].chars().rev();
    let mut after = input[span.end..].chars();
    let is_glued = |next: Option<char>, second: Option<char>| match next {
        Some('.') => second.is_some_and(|ch| ch.is_ascii_digit()),
        next => next.is_some_and(|ch| ch.is_ascii_alphanumeric()),
    };
    is_glued(before.next(), before.next()) || is_glued(after.next(), after.next())
}

fn redact_credit_cards(input: &str) -> String {
    let mut out = Replacer::new(input);
    let mut index = 0usize;
    while let Some(offset) = input[index..].find(|ch: char| ch.is_ascii_digit()) {
        let start = index + offset;
        index = end_of(input, start, |ch| !ch.is_ascii_digit());
        if let Some(end) = card_end(input, start, index - start)
            && !is_inside_word(input, &(start..end))
        {
            out.replace(start..end, REDACTED_CARD);
            index = end;
        }
    }
    out.finish()
}

// --- SQL ----------------------------------------------------------------------------------------

/// Redacts SQL and leaves its code as it is, except for what is clearly a secret.
///
/// The model has to repair or explain the statement, so names, numbers and parameters stay as they
/// are: in free text, `a.token = b.id` would look like a leaked token. Only the text inside string
/// literals and comments changes, the digits of `0x…`, which SQL Server uses for password hashes,
/// and what cannot be anything but a secret or personal data: a token, a card number, or a password
/// in a header, a note, a URL or a connection string.
///
/// A literal is hidden completely when it belongs to a sensitive name (`password = 'x'`,
/// `PASSWORD 'x'`, `INSERT … (password) VALUES ('x')`), and is treated as free text otherwise.
pub fn redact_sql(sql: &str, dialect: Dialect) -> String {
    until_stable(sql.to_string(), |sql| {
        // A key or a pair of credentials can be split over several literals or comments.
        let sql = redact_known_tokens(&redact_split_keys(sql));
        redact_shapes(&redact_nested_sql(&sql, dialect, 0))
    })
}

/// Replaces private keys that have both markers, also when quotes or comment signs split them.
fn redact_split_keys(input: &str) -> String {
    let markers = private_key_markers(input);
    let mut out = Replacer::new(input);
    for pair in markers.windows(2) {
        let [first, last] = pair else { continue };
        let is_key = first.begins && !last.begins && {
            let body = &input[first.span.end..last.span.start];
            body.split(|ch| !is_base64_char(ch))
                .any(|word| word.len() >= 40)
        };
        if is_key {
            out.replace(first.span.start..last.span.end, REDACTED_PRIVATE_KEY);
        }
    }
    out.finish()
}

/// Whether the sensitive key at `key` stands where SQL has no names: in the query of a URL, in a
/// connection string, or in a note or header such as `password: x`.
fn is_outside_of_sql(input: &str, key: &Range<usize>) -> bool {
    let Some(before) = line_prefix(input, key.start) else {
        return false;
    };
    let after = ahead(input, key.end);
    let word = before
        .rsplit(char::is_whitespace)
        .next()
        .unwrap_or_default();
    let starts_line = before.trim().is_empty();
    if after.starts_with('=') {
        let is_url = word.contains("://") && before.ends_with(['?', '&']);
        let is_first_pair = || {
            let line = &after[..end_of(after, 0, is_line_break)];
            line.split_once(';')
                .is_some_and(|(_, next)| starts_with_pair(next, ';'))
        };
        is_url || before.trim_end().ends_with(';') || (starts_line && is_first_pair())
    } else {
        // `password::text` is a cast.
        starts_line && after.starts_with(": ")
    }
}

/// Redacts a long token after `Bearer`. A column can have the same name.
fn redact_opaque_bearer_tokens(input: &str) -> String {
    const BEARER: &str = "bearer ";
    let lower = input.to_ascii_lowercase();
    let mut out = Replacer::new(input);
    for (at, _) in lower.match_indices(BEARER) {
        if !word_char_before(input, at)
            && let Some(token) =
                opaque_token(input, skip_inline_whitespace(input, at + BEARER.len()))
        {
            out.replace(token, REDACTED);
        }
    }
    out.finish()
}

/// Redacts what gives itself away by its shape, wherever it stands. An editor holds more than SQL:
/// notes, half a statement, a pasted address.
fn redact_shapes(input: &str) -> String {
    let text = redact_private_keys(input);
    let text = redact_url_credentials(&text);
    let text = redact_opaque_bearer_tokens(&text);
    let text = redact_key_values_where(&text, |key| is_outside_of_sql(&text, key));
    let text = redact_jwts(&text);
    let text = redact_known_tokens(&text);
    let text = redact_emails_unless(&text, |rest| rest.starts_with('('));
    let text = redact_ibans(&text);
    redact_credit_cards(&text)
}

/// How deep function bodies inside function bodies are read as SQL.
const MAX_SQL_NESTING: usize = 3;

fn redact_nested_sql(sql: &str, dialect: Dialect, nesting: usize) -> String {
    let mut out = Replacer::new(sql);
    for (token, is_secret) in classified_sql_tokens(sql, dialect) {
        let text = &sql[token.span.clone()];
        let redacted = match token.kind {
            SqlTokenKind::Word | SqlTokenKind::Symbol => continue,
            SqlTokenKind::QuotedName if !is_secret => continue,
            _ if text.is_empty() || is_placeholder(text) => continue,
            _ if is_secret => REDACTED.to_string(),
            SqlTokenKind::DollarQuoted if nesting < MAX_SQL_NESTING && text.contains(';') => {
                redact_nested_sql(text, dialect, nesting + 1)
            }
            _ => redact_secrets(text),
        };
        out.replace(token.span, &redacted);
    }
    out.finish()
}

/// Texts after which SQL Server repeats row data, and the end of that data.
const REPEATED_ROW_DATA: &[(&str, &str)] = &[
    ("Truncated value: '", "'."),
    ("The duplicate key value is (", ")."),
];

/// Redacts what a server answered to `sql`.
///
/// Servers quote the value they reject, as in `invalid input syntax for type uuid: "abc"`. A value
/// that [`redact_sql`] hides in the statement has to stay hidden here too, also when the server
/// repeats only its beginning.
pub fn redact_sql_error(message: &str, sql: &str, dialect: Dialect) -> String {
    /// Shorter values are only hidden between quotes. They are a part of too many words.
    const MIN_LEN: usize = 4;
    let mut message = message.to_string();
    for (label, end) in REPEATED_ROW_DATA {
        if let Some(at) = message.find(label) {
            let start = at + label.len();
            let end = message[start..].rfind(end);
            message.replace_range(
                start..end.map_or(message.len(), |end| start + end),
                REDACTED,
            );
        }
    }
    let secrets = secret_sql_values(sql, dialect);
    let mut out = Replacer::new(&message);
    let mut index = 0usize;
    while let Some(offset) = message[index..].find(['"', '\'', '(']) {
        index += offset + 1;
        if let Some(len) = quoted_secret_len(&message[index..], &secrets) {
            out.replace(index..index + len, REDACTED);
            index += len;
        }
    }
    let mut message = out.finish();
    for secret in secrets.iter().filter(|secret| secret.len() >= MIN_LEN) {
        if message.contains(secret.as_str()) {
            message = message.replace(secret, REDACTED);
        }
    }
    redact_secrets(&message)
}

/// The literals that [`redact_sql`] hides, as they are written and as the server reads them. The
/// longest one comes first, because it can contain another one.
fn secret_sql_values(sql: &str, dialect: Dialect) -> Vec<String> {
    let mut values = Vec::new();
    for (token, is_secret) in classified_sql_tokens(sql, dialect) {
        let text = &sql[token.span];
        if is_secret && !text.is_empty() && !is_placeholder(text) {
            values.push(text.to_string());
            values.push(text.replace("''", "'"));
            // `E'it\'s'`
            values.push(text.replace("\\'", "'").replace("\\\\", "\\"));
        }
    }
    values.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
    values.dedup();
    values
}

/// Length of the quoted text at the start of `rest`, if it is one of `secrets` or a part of one.
fn quoted_secret_len(rest: &str, secrets: &[String]) -> Option<usize> {
    /// Fewest bytes of a word from the middle of a secret. The parser quotes such a word when the
    /// secret has an apostrophe that is not doubled.
    const MIN_WORD_LEN: usize = 4;
    let ends_at = |len: usize| {
        let rest = &rest[len..];
        rest.is_empty() || rest.starts_with(['"', '\'', ')', '\u{2026}']) || rest.starts_with("...")
    };
    let head = ahead(rest, 0);
    let word = &head[..end_of(head, 0, |ch| matches!(ch, '"' | '\'' | ')'))];
    let is_word = word.len() >= MIN_WORD_LEN && ends_at(word.len());
    secrets
        .iter()
        .filter_map(|secret| {
            let same = rest.bytes().zip(secret.bytes());
            let mut len = same.take_while(|(left, right)| left == right).count();
            while !rest.is_char_boundary(len) {
                len -= 1;
            }
            if len > 0 && ends_at(len) {
                Some(len)
            } else {
                (is_word && secret.contains(word)).then_some(word.len())
            }
        })
        .max()
}

/// The tokens of `sql`, each with whether it is the value of a sensitive name.
///
/// An apostrophe that somebody forgot to double ends a literal too early: `'it's-secret'`. The rest
/// of such a value, up to the next quote, is added to the literal.
fn classified_sql_tokens(sql: &str, dialect: Dialect) -> Vec<(SqlToken, bool)> {
    let tokens = sql_tokens(sql, dialect);
    let mut context = SqlContext::default();
    let secrets: Vec<bool> = tokens
        .iter()
        .enumerate()
        .map(|(index, token)| {
            token.kind != SqlTokenKind::Comment
                && context.visit(
                    token.kind,
                    &sql[token.span.clone()],
                    neighbour(sql, tokens[..index].iter().rev()),
                    neighbour(sql, tokens[index + 1..].iter()),
                )
        })
        .collect();
    let mut classified: Vec<(SqlToken, bool)> = Vec::with_capacity(tokens.len());
    let mut tokens = tokens.into_iter().zip(secrets).peekable();
    while let Some((mut token, is_secret)) = tokens.next() {
        if is_secret && token.kind == SqlTokenKind::Literal {
            let after_quote = token.span.end + 1;
            let is_cut = sql[token.span.end..].starts_with('\'')
                && tokens.peek().is_some_and(|(next, _)| {
                    next.kind == SqlTokenKind::Word && next.span.start == after_quote
                });
            if is_cut {
                while tokens
                    .next_if(|(next, _)| next.kind != SqlTokenKind::Literal)
                    .is_some()
                {}
                token.span.end = tokens
                    .peek()
                    .map_or(sql.len(), |(next, _)| next.span.start - 1);
            }
        }
        classified.push((token, is_secret));
    }
    classified
}

/// Text of the closest token that is not a comment.
fn neighbour<'a, 't>(sql: &'a str, mut tokens: impl Iterator<Item = &'t SqlToken>) -> &'a str {
    tokens
        .find(|token| token.kind != SqlTokenKind::Comment)
        .map_or("", |token| &sql[token.span.clone()])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlTokenKind {
    /// A keyword, name, number or parameter.
    Word,
    /// `"name"` or `[name]`.
    QuotedName,
    /// `'text'` or the digits of `0x02AF`.
    Literal,
    /// `$$text$$`, usually a function body.
    DollarQuoted,
    Comment,
    Symbol,
}

/// A token of a SQL script. The span of quoted text and comments leaves out the delimiters.
struct SqlToken {
    kind: SqlTokenKind,
    span: Range<usize>,
}

/// Splits SQL into tokens. Unclosed text runs to the end, and nothing is an error: the scripts
/// that need help are often broken.
fn sql_tokens(sql: &str, dialect: Dialect) -> Vec<SqlToken> {
    let bytes = sql.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    let mut has_escapes = false;
    while let Some(&byte) = bytes.get(index) {
        let rest = &bytes[index..];
        let (kind, span, end) = match byte {
            _ if byte.is_ascii_whitespace() => {
                index += 1;
                continue;
            }
            b'-' if rest.starts_with(b"--") => {
                let end = end_of(sql, index, is_line_break);
                (SqlTokenKind::Comment, index + 2..end, end)
            }
            b'/' if rest.starts_with(b"/*") => {
                let (span, end) = block_comment(bytes, index + 2);
                (SqlTokenKind::Comment, span, end)
            }
            b'\'' => {
                let (span, end) = quoted_sql(bytes, index + 1, b'\'', has_escapes);
                (SqlTokenKind::Literal, span, end)
            }
            b'"' => {
                let (span, end) = quoted_sql(bytes, index + 1, b'"', false);
                (SqlTokenKind::QuotedName, span, end)
            }
            // Not a name in brackets, but a value that is already hidden.
            b'[' if let Some(len) = placeholder_len(&sql[index..]) => {
                (SqlTokenKind::Symbol, index..index + len, index + len)
            }
            b'[' if dialect == Dialect::TSql => {
                let (span, end) = bracketed_name(sql, index + 1);
                (SqlTokenKind::QuotedName, span, end)
            }
            _ => {
                if let Some(len) = sql_word_len(rest, dialect) {
                    let word = &rest[..len];
                    let is_string_prefix = rest.get(len) == Some(&b'\'')
                        && matches!(word, b"N" | b"n" | b"E" | b"e" | b"B" | b"b" | b"X" | b"x");
                    has_escapes = is_string_prefix
                        && dialect == Dialect::Postgres
                        && word.eq_ignore_ascii_case(b"e");
                    if is_string_prefix {
                        index += len;
                        continue;
                    }
                    let end = index + len;
                    let is_hex = len > 2
                        && word[..2].eq_ignore_ascii_case(b"0x")
                        && word[2..].iter().all(u8::is_ascii_hexdigit);
                    if is_hex {
                        (SqlTokenKind::Literal, index + 2..end, end)
                    } else {
                        (SqlTokenKind::Word, index..end, end)
                    }
                } else if dialect == Dialect::Postgres
                    && let Some(delimiter) = postgres_dollar_delimiter_len(rest)
                    && let Some(quote) = postgres_dollar_quote(rest)
                {
                    let end = index + quote.len;
                    let content_end = if quote.closed { end - delimiter } else { end };
                    (
                        SqlTokenKind::DollarQuoted,
                        index + delimiter..content_end,
                        end,
                    )
                } else {
                    (SqlTokenKind::Symbol, index..index + 1, index + 1)
                }
            }
        };
        has_escapes = false;
        tokens.push(SqlToken { kind, span });
        index = end;
    }
    tokens
}

fn sql_word_len(rest: &[u8], dialect: Dialect) -> Option<usize> {
    if dialect == Dialect::Postgres {
        return postgres_word(rest).map(|word| word.len);
    }
    let len = rest
        .iter()
        .position(|byte| {
            !(byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'@' | b'#' | b'$')
                || !byte.is_ascii())
        })
        .unwrap_or(rest.len());
    (len > 0).then_some(len)
}

/// Contents and end of the quoted text that starts at `start`. A doubled quote is an escaped one.
fn quoted_sql(bytes: &[u8], start: usize, close: u8, has_escapes: bool) -> (Range<usize>, usize) {
    let mut index = start;
    while let Some(&byte) = bytes.get(index) {
        if (has_escapes && byte == b'\\') || (byte == close && bytes.get(index + 1) == Some(&close))
        {
            index += 2;
        } else if byte == close {
            return (start..index, index + 1);
        } else {
            index += 1;
        }
    }
    (start..bytes.len(), bytes.len())
}

/// Contents and end of the `[name]` whose text starts at `start`. The bracket that ends a
/// placeholder in it is not the end of the name: `[[REDACTED]]`.
fn bracketed_name(sql: &str, start: usize) -> (Range<usize>, usize) {
    let bytes = sql.as_bytes();
    let mut index = start;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'[' {
            index += placeholder_len(&sql[index..]).unwrap_or(1);
        } else if byte != b']' {
            index += 1;
        } else if bytes.get(index + 1) == Some(&b']') {
            index += 2;
        } else {
            return (start..index, index + 1);
        }
    }
    (start..bytes.len(), bytes.len())
}

/// Contents and end of the possibly nested block comment whose text starts at `start`.
fn block_comment(bytes: &[u8], start: usize) -> (Range<usize>, usize) {
    let mut depth = 1usize;
    let mut index = start;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"/*") {
            depth += 1;
            index += 2;
        } else if bytes[index..].starts_with(b"*/") {
            depth -= 1;
            if depth == 0 {
                return (start..index, index + 2);
            }
            index += 2;
        } else {
            index += 1;
        }
    }
    (start..bytes.len(), bytes.len())
}

/// Follows a script closely enough to know which literal is the value of a sensitive name.
#[derive(Default)]
struct SqlContext {
    /// The open parentheses, each with whether a sensitive name was read inside it.
    open: Vec<bool>,
    /// Parenthesis depth of the sensitive name whose expression is being read.
    secret_depth: Option<usize>,
    /// Whether that expression already had its literal.
    has_literal: bool,
    /// Whether the next name is a table, type or function rather than a column.
    names_object: bool,
    insert: InsertState,
}

/// Position inside `INSERT INTO t (columns) VALUES (values)`.
#[derive(Default)]
enum InsertState {
    #[default]
    None,
    /// Reading the column list at `depth`; one flag per column.
    Columns { depth: usize, secret: Vec<bool> },
    /// Reading values at `depth`. There is no column after `FROM` and `UNION`, where the next
    /// `SELECT` or `VALUES` starts with the first one again.
    Values {
        depth: usize,
        secret: Vec<bool>,
        column: Option<usize>,
    },
}

/// Keywords that end an expression such as `password = 'x'`.
const EXPRESSION_ENDS: &[&str] = &[
    "AND",
    "OR",
    "WHERE",
    "FROM",
    "SET",
    "ON",
    "USING",
    "GROUP",
    "ORDER",
    "HAVING",
    "LIMIT",
    "RETURNING",
    "WHEN",
    "THEN",
    "ELSE",
    "VALUES",
    "SELECT",
    "UNION",
    "JOIN",
    "INTO",
];

/// Keywords followed by the name of an object instead of a column.
const OBJECT_KEYWORDS: &[&str] = &[
    "TABLE",
    "VIEW",
    "INDEX",
    "TYPE",
    "FUNCTION",
    "PROCEDURE",
    "EXISTS",
    "FROM",
    "JOIN",
    "INTO",
    "UPDATE",
    "ONLY",
];

/// Whether an expression in parentheses goes on with `next`, as in `lower(password) = 'x'`.
fn continues_expression(next: &str) -> bool {
    const WORDS: &[&str] = &[
        "IN", "LIKE", "ILIKE", "SIMILAR", "NOT", "IS", "BETWEEN", "COLLATE",
    ];
    next.starts_with(|ch: char| {
        ch.is_ascii_punctuation() && !matches!(ch, '(' | ')' | ',' | ';' | '.')
    }) || WORDS.iter().any(|word| next.eq_ignore_ascii_case(word))
}

impl SqlContext {
    /// Reads the next token and returns whether it is the value of a sensitive name.
    fn visit(&mut self, kind: SqlTokenKind, text: &str, previous: &str, next: &str) -> bool {
        match kind {
            SqlTokenKind::Comment => false,
            SqlTokenKind::Symbol => {
                self.visit_symbol(text, next);
                false
            }
            SqlTokenKind::Word => {
                let keyword = text.to_ascii_uppercase();
                // `a IS DISTINCT FROM b` compares two values.
                if keyword != "FROM" || !previous.eq_ignore_ascii_case("DISTINCT") {
                    self.visit_keyword(&keyword);
                    self.visit_name(text, next);
                }
                false
            }
            SqlTokenKind::QuotedName => {
                // `password = "x"` is a common mistake for `password = 'x'`.
                let is_value = self.secret_depth.is_some()
                    && previous == "="
                    && next != "."
                    && !is_sensitive_name(text);
                if !is_value {
                    self.visit_name(text, next);
                }
                is_value
            }
            SqlTokenKind::Literal | SqlTokenKind::DollarQuoted => {
                let is_secret = self.secret_depth.is_some() || self.is_secret_insert_value();
                self.has_literal = true;
                // `data ->> 'password' = 'x'`: the literal is itself a name.
                if !is_secret && previous == ">" && is_sensitive_name(text) {
                    self.visit_sensitive_name();
                }
                is_secret
            }
        }
    }

    /// Parenthesis depth of the current token.
    fn depth(&self) -> usize {
        self.open.len()
    }

    fn visit_sensitive_name(&mut self) {
        self.expect_secret();
        if let Some(group) = self.open.last_mut() {
            *group = true;
        }
    }

    fn expect_secret(&mut self) {
        let depth = self.depth();
        // In `password = concat(token, 'x')`, the whole expression stays secret.
        self.secret_depth = Some(self.secret_depth.map_or(depth, |outer| outer.min(depth)));
        self.has_literal = false;
    }

    /// Ends the current expression, unless this is only a part of it in deeper parentheses.
    fn end_expression(&mut self) {
        if self.secret_depth.is_some_and(|depth| self.depth() <= depth) {
            self.secret_depth = None;
        }
    }

    fn visit_symbol(&mut self, symbol: &str, next: &str) {
        if symbol != "." {
            // `type` is also a common column name, as in `SET type = 'a', password = 'x'`.
            self.names_object = false;
        }
        match symbol {
            "(" => {
                self.open.push(false);
                if let InsertState::Values { depth, column, .. } = &mut self.insert
                    && *depth == self.open.len()
                {
                    *column = column.map(|_| 0);
                }
            }
            ")" => {
                let has_secret_name = self.open.pop().unwrap_or(false);
                let depth = self.depth();
                if self.secret_depth.is_some_and(|secret| secret > depth) {
                    self.secret_depth = None;
                }
                if has_secret_name {
                    if let Some(outer) = self.open.last_mut() {
                        *outer = true;
                    }
                    // `(name, password) = ('bob', 'x')`: any value of the list can be the secret.
                    if continues_expression(next) {
                        self.expect_secret();
                    }
                }
            }
            "," => {
                self.end_expression();
                match &mut self.insert {
                    InsertState::Columns { depth, secret } if *depth == self.open.len() => {
                        secret.push(false);
                    }
                    InsertState::Values { depth, column, .. } if *depth == self.open.len() => {
                        *column = column.map(|column| column + 1);
                    }
                    _ => {}
                }
            }
            ";" => *self = Self::default(),
            // The literal is only the first part of a concatenation.
            "|" | "+" => self.has_literal = false,
            _ => {}
        }
    }

    fn visit_keyword(&mut self, keyword: &str) {
        if self.has_literal || EXPRESSION_ENDS.contains(&keyword) {
            self.end_expression();
        }
        match keyword {
            "INSERT" => {
                self.insert = InsertState::Columns {
                    depth: self.depth() + 1,
                    secret: vec![false],
                };
            }
            // `INSERT INTO t (a, b) SELECT 'x', 'y' FROM …`: the values end here.
            "FROM" | "UNION" | "EXCEPT" | "INTERSECT" => {
                if let InsertState::Values { depth, column, .. } = &mut self.insert
                    && self.open.len() <= *depth
                {
                    *column = None;
                }
            }
            "VALUES" | "SELECT" => {
                let secret = match &mut self.insert {
                    InsertState::Columns { secret, .. } => std::mem::take(secret),
                    // After a common table expression or `FROM`. Any other query is a part of the
                    // value of one column.
                    InsertState::Values {
                        depth,
                        secret,
                        column,
                    } if column.is_none() || self.open.len() < *depth => std::mem::take(secret),
                    _ => return,
                };
                self.insert = InsertState::Values {
                    depth: self.depth() + usize::from(keyword == "VALUES"),
                    secret,
                    column: Some(0),
                };
            }
            _ => {}
        }
    }

    fn visit_name(&mut self, name: &str, next: &str) {
        if next == "." {
            return;
        }
        let names_object = std::mem::replace(
            &mut self.names_object,
            OBJECT_KEYWORDS.contains(&name.to_ascii_uppercase().as_str()),
        );
        if names_object || !(is_sensitive_name(name) || name.eq_ignore_ascii_case("IDENTIFIED")) {
            return;
        }
        self.visit_sensitive_name();
        if let InsertState::Columns { depth, secret } = &mut self.insert
            && *depth == self.open.len()
            && let Some(last) = secret.last_mut()
        {
            *last = true;
        }
    }

    fn is_secret_insert_value(&self) -> bool {
        match &self.insert {
            InsertState::Values {
                depth,
                secret,
                column,
            } => {
                self.depth() >= *depth
                    && column
                        .and_then(|column| secret.get(column))
                        .copied()
                        .unwrap_or(false)
            }
            _ => false,
        }
    }
}

/// Result columns that show a sensitive column, whatever their own name says.
///
/// This reads the text of the query, not the catalog of the server. A view, or a whole row used as
/// one value (`SELECT u FROM users u`), can still hide where a value came from.
#[derive(Debug, Default)]
pub struct SensitiveColumns {
    /// Positions in the outermost select list.
    positions: HashSet<usize>,
    /// Whether a sensitive value can be in any column.
    all: bool,
}

impl SensitiveColumns {
    /// Finds the result columns of `sql` that use a name for which `is_sensitive` is true.
    ///
    /// For `SELECT id, password AS x FROM users` that is the second column. A subquery or common
    /// table expression can pass a value on under any name and at any position, so a sensitive name
    /// in its select list affects every column.
    pub fn find(sql: &str, dialect: Dialect, is_sensitive: impl Fn(&str) -> bool) -> Self {
        let mut tokens = sql_tokens(sql, dialect);
        tokens.retain(|token| token.kind != SqlTokenKind::Comment);
        let mut found = Self::default();
        let mut are_positions_known = true;
        let mut position = 0usize;
        let mut enclosing: Vec<QueryScope> = Vec::new();
        let mut scope = QueryScope {
            part: QueryPart::Source,
            is_query: true,
            is_returned: true,
            has_passed_name: false,
        };
        for (index, token) in tokens.iter().enumerate() {
            let text = &sql[token.span.clone()];
            let next = tokens
                .get(index + 1)
                .map_or("", |token| &sql[token.span.clone()]);
            let is_outermost = enclosing.is_empty();
            let new_part = query_part(sql, &tokens, index, dialect, scope.part);
            match (token.kind, text) {
                (SqlTokenKind::Symbol, "(") => {
                    enclosing.push(scope);
                    scope = QueryScope {
                        is_query: false,
                        // `WHERE id IN (SELECT …)` returns nothing of what it reads.
                        is_returned: scope.is_returned
                            && matches!(scope.part, QueryPart::Source | QueryPart::List),
                        ..scope
                    };
                }
                (SqlTokenKind::Symbol, ")") => {
                    if let Some(outer) = enclosing.pop() {
                        scope = QueryScope {
                            has_passed_name: outer.has_passed_name || scope.has_passed_name,
                            ..outer
                        };
                    }
                }
                (SqlTokenKind::Symbol, ",") => {
                    if is_outermost {
                        position += 1;
                    }
                    // `FROM a JOIN b ON a.id = b.id, c`
                    if scope.part == QueryPart::Condition && scope.is_query {
                        scope.part = QueryPart::Source;
                    }
                }
                // `*` stands for an unknown number of columns, unless it multiplies.
                (SqlTokenKind::Symbol, "*")
                    if is_outermost
                        && (next == ","
                            || next.is_empty()
                            || query_part(sql, &tokens, index + 1, dialect, scope.part)
                                .is_some()) =>
                {
                    are_positions_known = false;
                }
                // `FOR JSON` packs every column into one.
                (SqlTokenKind::Word, _) if is_outermost && text.eq_ignore_ascii_case("FOR") => {
                    are_positions_known = false;
                }
                (SqlTokenKind::Word | SqlTokenKind::QuotedName, _) => {
                    if let Some(part) = new_part {
                        if part == QueryPart::List && is_outermost {
                            position = 0;
                            // The commas between the values of a row are inside parentheses. And
                            // PostgreSQL accepts `SELECT a select, b`, where this is an alias.
                            are_positions_known &= scope.part != QueryPart::List
                                && !text.eq_ignore_ascii_case("VALUES");
                        }
                        // A second `FROM` means that a keyword before it was not one, so the names
                        // since then can be a part of the select list.
                        found.all |= text.eq_ignore_ascii_case("FROM") && scope.has_skipped_name();
                        scope.enter(part);
                    } else if next != "." && next != "(" && is_sensitive(text) {
                        // `users.` in `users.id` and the function in `token_count(id)` are not
                        // columns.
                        let outermost = enclosing.first().unwrap_or(&scope);
                        // `FROM users u, lower(u.password) x` returns the argument as `x`.
                        let is_source = scope.part == QueryPart::Source && !scope.is_query;
                        if scope.part != QueryPart::List && !is_source {
                            scope.has_passed_name = true;
                        } else if scope.is_returned && outermost.part == QueryPart::List {
                            found.positions.insert(position);
                        } else {
                            found.all |= scope.is_returned;
                        }
                    }
                }
                _ => {}
            }
        }
        found.all |= !are_positions_known && !found.positions.is_empty();
        found
    }

    /// Whether the result column at `position` can show a sensitive value.
    pub fn contains(&self, position: usize) -> bool {
        self.all || self.positions.contains(&position)
    }

    /// Whether every column is affected, because the text does not say which one is.
    pub fn is_every_column(&self) -> bool {
        self.all
    }
}

/// Part of a query, by what happens to the values named in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryPart {
    /// `WITH` and `FROM`. A subquery or function here passes its columns on to the query around it.
    Source,
    /// The select list, which is what the query returns.
    List,
    /// The condition of a join, up to the next table. None of it is returned.
    Condition,
    /// `WHERE` and everything after it. None of it is returned.
    Filter,
}

/// The part of a query that starts with the token at `index`, if that is a keyword.
///
/// The same words are used inside expressions and as names. Taking such a word for a keyword would
/// end the select list too early and miss the sensitive columns after it.
fn query_part(
    sql: &str,
    tokens: &[SqlToken],
    index: usize,
    dialect: Dialect,
    current: QueryPart,
) -> Option<QueryPart> {
    let word = |index: Option<usize>| {
        index
            .and_then(|index| tokens.get(index))
            .filter(|token| matches!(token.kind, SqlTokenKind::Word | SqlTokenKind::Symbol))
            .map_or("", |token| &sql[token.span.clone()])
    };
    let is = |text: &str, expected: &str| text.eq_ignore_ascii_case(expected);
    let previous = word(index.checked_sub(1));
    let next = word(Some(index + 1));
    // `u.limit` and `name AS group`
    if previous == "." || (current == QueryPart::List && is(previous, "AS")) {
        return None;
    }
    match word(Some(index)).to_ascii_uppercase().as_str() {
        "SELECT" => Some(QueryPart::List),
        // PostgreSQL allows a column called `values`.
        "VALUES" if next == "(" => Some(QueryPart::List),
        // `a IS DISTINCT FROM b`
        "FROM" if is(previous, "DISTINCT") => None,
        "FROM" | "INTO" | "UNION" | "EXCEPT" | "INTERSECT" => Some(QueryPart::Source),
        // `mode() WITHIN GROUP (ORDER BY password)` returns the password.
        "ORDER" if previous == "(" && is(word(index.checked_sub(2)), "GROUP") => None,
        "ORDER" | "GROUP" if is(next, "BY") => Some(QueryPart::Filter),
        // An ordinary name in T-SQL.
        "LIMIT" if dialect == Dialect::Postgres => Some(QueryPart::Filter),
        "WHERE" | "HAVING" => Some(QueryPart::Filter),
        "ON" | "USING" if current == QueryPart::Source => Some(QueryPart::Condition),
        "JOIN" | "APPLY" if current == QueryPart::Condition => Some(QueryPart::Source),
        _ => None,
    }
}

/// A query, or one pair of parentheses inside it.
#[derive(Clone, Copy)]
struct QueryScope {
    part: QueryPart,
    /// Whether this is a query and not the arguments of a function.
    is_query: bool,
    /// Whether the query around it can return what this one reads.
    is_returned: bool,
    /// Whether a sensitive name was read after the select list.
    has_passed_name: bool,
}

impl QueryScope {
    fn enter(&mut self, part: QueryPart) {
        match part {
            QueryPart::List => {
                self.is_query = true;
                self.has_passed_name = false;
                self.part = part;
            }
            // `extract(year FROM birth_date)` goes on with an argument.
            QueryPart::Source if !self.is_query => {}
            _ => self.part = part,
        }
    }

    /// Whether a `FROM` here would follow a sensitive name that was not taken for a column.
    fn has_skipped_name(&self) -> bool {
        self.is_query && self.is_returned && self.part != QueryPart::List && self.has_passed_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_jwt_tokens() {
        let input =
            "authorization failed for eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature_abc-123.";
        let redacted = redact_secrets(input);
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(redacted.contains(REDACTED_JWT));
        assert!(redacted.ends_with('.'));
    }

    #[test]
    fn redacts_bearer_tokens() {
        let redacted = redact_secrets("Authorization: Bearer sk-super-secret-token\nnext line");
        assert_eq!(redacted, "Authorization: Bearer [REDACTED]\nnext line");
        let quoted = redact_secrets("header bearer \"abc123\" done");
        assert_eq!(quoted, "header bearer \"[REDACTED]\" done");
    }

    #[test]
    fn redacts_private_key_pem_blocks() {
        let input = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\nabc==\n-----END RSA PRIVATE KEY-----\nafter";
        let redacted = redact_secrets(input);
        assert_eq!(redacted, format!("before\n{REDACTED_PRIVATE_KEY}\nafter"));
        let unclosed = "x -----BEGIN PRIVATE KEY-----\nabc";
        let redacted = redact_secrets(unclosed);
        assert!(redacted.contains(REDACTED_PRIVATE_KEY));
        assert!(!redacted.contains("abc"));
    }

    #[test]
    fn redacts_password_and_key_value_patterns() {
        let redacted = redact_secrets("Server=db;User Id=app;Password=hunter2;Database=app");
        assert!(redacted.contains("Password=[REDACTED]"));
        assert!(!redacted.contains("hunter2"));

        let json =
            redact_secrets(r#"{"user":"app","password":"secret value","api_key": "abc123"}"#);
        assert_eq!(
            json,
            r#"{"user":"app","password":"[REDACTED]","api_key": "[REDACTED]"}"#
        );

        let logs = redact_secrets("password=topsecret token: abc123 secret=xyz api_key=key1");
        assert!(!logs.contains("topsecret"));
        assert!(!logs.contains("abc123"));
        assert!(!logs.contains("xyz"));
        assert!(!logs.contains("key1"));

        let db = redact_secrets("db_password=foo client_secret=bar pwd:baz");
        assert!(!db.contains("foo"));
        assert!(!db.contains("bar"));
        assert!(!db.contains("baz"));
    }

    #[test]
    fn redacts_connection_string_credentials() {
        let redacted = redact_secrets("postgres://app_user:s3cr3t@db.internal:5432/app?ssl=true");
        assert_eq!(
            redacted,
            "postgres://app_user:[REDACTED]@db.internal:5432/app?ssl=true"
        );
    }

    #[test]
    fn redacts_escaped_quotes_in_serialized_json() {
        let input = r#"payload={\"user\":\"alice\",\"password\":\"hunter2\"}"#;
        let redacted = redact_secrets(input);
        assert!(redacted.contains("alice"), "{redacted}");
        assert!(!redacted.contains("hunter2"), "{redacted}");
        assert!(
            redacted.contains(r#"\"password\":\"[REDACTED]\""#),
            "{redacted}"
        );

        let unquoted = redact_secrets(r#"token=\"abc123\" next"#);
        assert!(!unquoted.contains("abc123"), "{unquoted}");
        assert!(unquoted.contains("[REDACTED]"), "{unquoted}");
    }

    #[test]
    fn classifies_sensitive_names_for_keys_and_fields() {
        assert!(is_sensitive_name("db:password:1"));
        assert!(is_sensitive_name("session_token"));
        assert!(is_sensitive_name("userPassword"));
        assert!(is_sensitive_name("db:api-key"));
        assert!(is_sensitive_name("credentials:7"));
        assert!(!is_sensitive_name("user:1"));
        assert!(!is_sensitive_name("compass"));
        assert!(!is_sensitive_name(""));
    }

    #[test]
    fn detects_pii_column_and_field_names() {
        for name in [
            "email",
            "user_email",
            "emailAddress",
            "email_address",
            "e_mail",
            "phone",
            "phoneNumber",
            "phone_number",
            "mobile",
            "gsm",
            "ssn",
            "tckn",
            "tc_kimlik",
            "tcKimlik",
            "national_id",
            "tax_id",
            "vkn",
            "iban",
            "credit_card",
            "creditCard",
            "card_number",
            "cardNumber",
            "cvv",
            "cvc",
            "passport",
            "passport_number",
            "birth_date",
            "birthDate",
            "date_of_birth",
            "dob",
            "home_address",
            "street_address",
            "billing_address",
            "shippingAddress",
            "address",
        ] {
            assert!(is_sensitive_name(name), "{name} must be sensitive");
        }
    }

    #[test]
    fn does_not_flag_non_pii_metadata_or_status_names() {
        for name in [
            "ip_address",
            "ipAddress",
            "IPAddress",
            "mac_address",
            "MACAddress",
            "server_address",
            "host_address",
            "socket_address",
            "bind_address",
            "listen_address",
            "source_address",
            "destination_address",
            "return_address",
            "email_verified",
            "emailVerified",
            "email_confirmed",
            "email_count",
            "email_sent",
            "email_enabled",
            "phone_verified",
            "phoneVerified",
            "has_email",
            "hasEmail",
            "is_email_verified",
            "isEmailVerified",
            "order_id",
            "created_at",
        ] {
            assert!(!is_sensitive_name(name), "{name} must not be sensitive");
        }
    }

    #[test]
    fn redacts_email_addresses() {
        assert_eq!(
            redact_secrets("Contact alice@example.com for details."),
            "Contact [REDACTED_EMAIL] for details."
        );
        assert_eq!(
            redact_secrets("a@b.co, first.last+tag@sub.example.co.uk"),
            "[REDACTED_EMAIL], [REDACTED_EMAIL]"
        );
        assert_eq!(
            redact_secrets(r#"{"email":"alice@example.com"}"#),
            r#"{"email":"[REDACTED_EMAIL]"}"#
        );
        assert_eq!(
            redact_secrets("amqp://user@rabbitmq:5672"),
            "amqp://user@rabbitmq:5672"
        );
        assert_eq!(
            redact_secrets("postgres://app_user:[REDACTED]@db.internal:5432/app"),
            "postgres://app_user:[REDACTED]@db.internal:5432/app"
        );
        assert_eq!(
            redact_secrets("local.at.example.com"),
            "local.at.example.com"
        );
    }

    #[test]
    fn redacts_valid_ibans() {
        assert_eq!(
            redact_secrets("IBAN TR330006100519786457841326 approved"),
            "IBAN [REDACTED_IBAN] approved"
        );
        assert_eq!(
            redact_secrets("Pay to DE89 3704 0044 0532 0130 00 on Monday"),
            "Pay to [REDACTED_IBAN] on Monday"
        );
        assert_eq!(
            redact_secrets("invalid TR330006100519786457841327 stays"),
            "invalid TR330006100519786457841327 stays"
        );
        assert_eq!(
            redact_secrets("short DE89 3704 stays"),
            "short DE89 3704 stays"
        );
    }

    #[test]
    fn redacts_luhn_valid_card_numbers_only() {
        for input in [
            "card 4111 1111 1111 1111 ok",
            "card 4111-1111-1111-1111 ok",
            "card 4111111111111111 ok",
            "card 5555 5555 5555 4444 ok",
        ] {
            let redacted = redact_secrets(input);
            assert_eq!(redacted, "card [REDACTED_CARD] ok", "{input}: {redacted}");
        }
        for untouched in [
            "id 4111111111111112 stays",
            "id 1234567890123456 stays",
            "uuid 123e4567-e89b-12d3-a456-426614174000 stays",
            "ts 1700000000000 stays",
            "order 1234567890123 stays",
        ] {
            assert_eq!(redact_secrets(untouched), untouched);
        }
    }

    #[test]
    fn finds_card_numbers_between_other_text() {
        for (input, expected) in [
            (
                "POST /pay 4111111111111111 200 12",
                "POST /pay [REDACTED_CARD] 200 12",
            ),
            ("42 4111 1111 1111 1111 200", "42 [REDACTED_CARD] 200"),
            (
                "card-4111111111111111, id_4111111111111111.",
                "card-[REDACTED_CARD], id_[REDACTED_CARD].",
            ),
            (
                "3782 822463 10005 and 378282246310005",
                "[REDACTED_CARD] and [REDACTED_CARD]",
            ),
            (
                "2221000000000009 6011000990139424",
                "[REDACTED_CARD] [REDACTED_CARD]",
            ),
        ] {
            check(input, expected);
        }
        // Every number here has a valid check digit.
        for number in [
            "1767491644798",
            "2026010210114",
            "5000000000006",
            "9999999999999995",
            "a4111111111111111",
            "4111111111111111f",
            "0.4111111111111111",
            "4111111111111111.5",
            "4111 11111111 1111",
        ] {
            check_untouched(number);
        }
    }

    #[test]
    fn leaves_ordinary_text_and_sql_untouched() {
        let input = "SELECT id, password FROM users WHERE name = 'alice'";
        assert_eq!(redact_secrets(input), input);
        let plain = "Query succeeded in 42 ms; 3 rows returned.";
        assert_eq!(redact_secrets(plain), plain);
    }

    /// Asserts that `redact_secrets(input)` is exactly `expected`, and stays so when repeated.
    #[track_caller]
    fn check(input: &str, expected: &str) {
        let redacted = redact_secrets(input);
        assert_eq!(redacted, expected, "input: {input}");
        assert_eq!(redact_secrets(&redacted), expected, "not stable: {input}");
    }

    #[track_caller]
    fn check_untouched(input: &str) {
        check(input, input);
    }

    fn lines(text: &str) -> Vec<String> {
        text.split('\n').map(str::to_string).collect()
    }

    #[test]
    fn redacts_aws_keys() {
        check(
            "user AKIAIOSFODNN7EXAMPLE and ASIAIOSFODNN7EXAMPLE, denied",
            "user [REDACTED_AWS_KEY] and [REDACTED_AWS_KEY], denied",
        );
        check(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "AWS_SECRET_ACCESS_KEY=[REDACTED]",
        );
        check(
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "aws_secret_access_key = [REDACTED]",
        );
        check(
            r#"{"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}"#,
            r#"{"SecretAccessKey": "[REDACTED]"}"#,
        );
        check(
            "alice,AKIAIOSFODNN7EXAMPLE,wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "alice,[REDACTED_AWS_KEY],[REDACTED_AWS_KEY]",
        );
        check(
            "GET /b/k?X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101&X-Amz-Signature=ab12&X-Amz-Date=1",
            "GET /b/k?X-Amz-Credential=[REDACTED_AWS_KEY]%2F20260101&X-Amz-Signature=[REDACTED]&X-Amz-Date=1",
        );
        check_untouched("the AKIA prefix, AKIAIOSFODNN7EXAMPLETOOLONG and AIDAIOSFODNN7EXAMPLE");
    }

    #[test]
    fn redacts_tokens_by_shape() {
        for token in [
            "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
            "gho_16C7e42F292c6912E7710c838347Ae178B4a",
            "github_pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789",
            // In two pieces, or secret scanners take the samples for real tokens.
            concat!("glpat", "-ABCdef123456_7890xyz"),
            concat!("glrt", "-ABCdef123456-7890xyz"),
            "xoxb-123456789012-abcdefABCDEF",
            "xoxp-123456789012-123456789012-abcdef",
            "xapp-1-A0123456789-0123456789-abcdef",
            "sk-proj-Abc123Def456Ghi789Jkl012",
            "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b7dWRWJTmaaJObG",
            "SCRAM-SHA-256$4096:c2FsdHNhbHQ=$c3RvcmVkc3RvcmVk:c2VydmVyc2VydmVy",
        ] {
            check(
                &format!("push failed ({token}) for main"),
                "push failed ([REDACTED_TOKEN]) for main",
            );
        }
        check(
            "POST https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXX 404",
            "POST https://[REDACTED_TOKEN] 404",
        );
        check_untouched("branch ghp_short, chart sk-learn-inference-service-frontend, xoxb-");
    }

    #[test]
    fn redacts_environment_variables() {
        for (input, expected) in [
            (
                "PGPASSWORD=hunter2 psql -h db",
                "PGPASSWORD=[REDACTED] psql -h db",
            ),
            (
                "export PGPASSWORD='my long pass'",
                "export PGPASSWORD='[REDACTED]'",
            ),
            ("PGPASSWORD=a,b;c&d)e psql", "PGPASSWORD=[REDACTED] psql"),
            (
                "docker run -e \"PGPASSWORD=my pass\" pg",
                "docker run -e \"PGPASSWORD=[REDACTED]\" pg",
            ),
            (
                r#"["PGPASSWORD=a b","PGHOST=db"]"#,
                r#"["PGPASSWORD=[REDACTED]","PGHOST=db"]"#,
            ),
            (
                "MYSQL_PWD=x1 REDISCLI_AUTH=x2 SSHPASS=x3 ok",
                "MYSQL_PWD=[REDACTED] REDISCLI_AUTH=[REDACTED] SSHPASS=[REDACTED] ok",
            ),
            (
                "RABBITMQ_DEFAULT_PASS=guest1",
                "RABBITMQ_DEFAULT_PASS=[REDACTED]",
            ),
            (
                "RABBITMQ_ERLANG_COOKIE=QWERTY",
                "RABBITMQ_ERLANG_COOKIE=[REDACTED]",
            ),
            ("GITHUB_TOKEN=abc123", "GITHUB_TOKEN=[REDACTED]"),
            (r"PGPASSWORD=my\ secret psql", "PGPASSWORD=[REDACTED] psql"),
            (r"PGPASSWORD=abc\\ psql", "PGPASSWORD=[REDACTED] psql"),
            (
                r"PGPASSWORD='it'\''s mine' psql",
                "PGPASSWORD='[REDACTED]' psql",
            ),
            (
                r#"PGPASSWORD='it'"'"'s mine' psql"#,
                "PGPASSWORD='[REDACTED]' psql",
            ),
        ] {
            check(input, expected);
        }
        check_untouched("PGHOST=db PGUSER=app POSTGRES_PASSWORD_FILE=/run/secrets/pg");
    }

    #[test]
    fn redacts_every_kind_of_authorization_header() {
        for (input, expected) in [
            (
                "Authorization: Basic YWxpY2U6aHVudGVyMg==",
                "Authorization: Basic [REDACTED]",
            ),
            (
                "authorization: bearer abc status=401",
                "authorization: bearer [REDACTED] status=401",
            ),
            (
                "Proxy-Authorization: Basic YWxpY2U6",
                "Proxy-Authorization: Basic [REDACTED]",
            ),
            (
                "Authorization: ApiKey abc:def",
                "Authorization: ApiKey [REDACTED]",
            ),
            ("Authorization: Custom abc def", "Authorization: [REDACTED]"),
            ("Authorization: rawtoken", "Authorization: [REDACTED]"),
            (
                "Authorization: Digest username=\"bob\", nonce=\"n1\", response=\"r1\"\nHost: a",
                "Authorization: Digest [REDACTED]\nHost: a",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=X/2026, SignedHeaders=host, Signature=fe5f",
                "Authorization: AWS4-HMAC-SHA256 [REDACTED]",
            ),
            (
                "curl -H 'Authorization: Token abc' -H \"Authorization: secret one\" https://a",
                "curl -H 'Authorization: Token [REDACTED]' -H \"Authorization: [REDACTED]\" https://a",
            ),
            (
                r#"{"Authorization": "Basic YWxp", "Accept": "*/*"}"#,
                r#"{"Authorization": "Basic [REDACTED]", "Accept": "*/*"}"#,
            ),
            (
                r#"{"Authorization":["Custom a b"],"Accept":["*/*"]}"#,
                r#"{"Authorization":["[REDACTED]"],"Accept":["*/*"]}"#,
            ),
            (
                "map[Accept:[*/*] Authorization:[Basic YWxp] Host:[a]]",
                "map[Accept:[*/*] Authorization:[Basic [REDACTED]] Host:[a]]",
            ),
            (
                "{b'Authorization': b'Basic YWxp', b'Host': b'a'}",
                "{b'Authorization': b'Basic [REDACTED]', b'Host': b'a'}",
            ),
            (
                r#"req="GET / HTTP/1.1\r\nAuthorization: Custom a b\r\nHost: a""#,
                r#"req="GET / HTTP/1.1\r\nAuthorization: [REDACTED]\r\nHost: a""#,
            ),
            (
                "authorization=abc123 status=401",
                "authorization=[REDACTED] status=401",
            ),
            (
                r#"Authorization: Token token="abc123secret", nonce="def""#,
                "Authorization: Token [REDACTED]",
            ),
            (
                "Authorization: Token token=abc123secret, nonce=def",
                "Authorization: Token [REDACTED]",
            ),
            (
                r#"Authorization: ApiKey key="abc123secret""#,
                "Authorization: ApiKey [REDACTED]",
            ),
            (
                r#"Authorization: Bearer token="abc123secret""#,
                "Authorization: Bearer [REDACTED]",
            ),
            (
                r#"Authorization: Bearer key="abc123secret", id="1""#,
                "Authorization: Bearer [REDACTED]",
            ),
            (
                "Authorization: Basic 'abc123secret'",
                "Authorization: Basic '[REDACTED]'",
            ),
            (
                r#"curl -H "Authorization: Token token=\"abc123secret\"" https://a"#,
                r#"curl -H "Authorization: Token [REDACTED]" https://a"#,
            ),
            (
                r#"curl -H 'Authorization: Token token="abc123secret"' https://a"#,
                "curl -H 'Authorization: Token [REDACTED]' https://a",
            ),
            (
                r#"{"line":"Authorization: Basic YWxpY2U=","status":401}"#,
                r#"{"line":"Authorization: Basic [REDACTED]","status":401}"#,
            ),
            (
                r#"{"Authorization":["Basic YWxp","Basic Ym9i"]}"#,
                r#"{"Authorization":[[REDACTED]]}"#,
            ),
        ] {
            check(input, expected);
        }
        check_untouched("Access-Control-Allow-Headers: Authorization, Content-Type");
        check_untouched("security.authorization: enabled");
    }

    #[test]
    fn bearer_prose_and_challenges_stay_readable() {
        check_untouched("401: bearer token is missing");
        check_untouched(r#"WWW-Authenticate: Bearer realm="api", error="invalid_token""#);
        check(
            "using bearer token: abc123",
            "using bearer token: [REDACTED]",
        );
        check("got bearer token|abc123", "got bearer [REDACTED]");
        check(r#"auth=\"Bearer abc123\""#, r#"auth=\"Bearer [REDACTED]\""#);
        check(r#"sent bearer key="abc def""#, "sent bearer [REDACTED]");
    }

    #[test]
    fn a_token_on_the_line_after_bearer_is_hidden() {
        for (input, expected) in [
            (
                "Authorization: Bearer\nabcdef0123456789abcdef",
                "Authorization: Bearer\n[REDACTED]",
            ),
            (
                "-H 'Authorization: Bearer \r\n  abc.DEF-123_456~789+/=='",
                "-H 'Authorization: Bearer \r\n  [REDACTED]'",
            ),
            (
                "sent bearer\n\nabcdef0123456789, done",
                "sent bearer\n\n[REDACTED], done",
            ),
            (
                "Authorization: Bearer\n  \"abc123def456ghi789\"",
                "Authorization: Bearer\n  \"[REDACTED]\"",
            ),
            (
                "Authorization: Bearer\u{a0}abc123def456ghi789",
                "Authorization: Bearer\u{a0}[REDACTED]",
            ),
        ] {
            check(input, expected);
        }
        for prose in [
            "auth type: bearer\nretrying in 30 seconds",
            "auth type: bearer\n2026-12-26T10:11:12Z connected",
            "auth type: bearer\ninternationalization is on",
            "auth type: bearer\n20261226101112131415 rows",
            "auth type: bearer\n",
            "auth type: bearer",
        ] {
            check_untouched(prose);
        }
    }

    #[test]
    fn redacts_cookies() {
        for (input, expected) in [
            (
                "Cookie: sid=abc; theme=\"dark mode\"; id=7",
                "Cookie: [REDACTED]",
            ),
            (
                "Set-Cookie: sid=abc; Path=/; HttpOnly",
                "Set-Cookie: [REDACTED]",
            ),
            ("Cookie: abc123", "Cookie: [REDACTED]"),
            (
                r#""Set-Cookie": "sid=a b; Path=/""#,
                r#""Set-Cookie": "[REDACTED]""#,
            ),
            (
                "curl -H 'Cookie: a=1; b=2' https://a",
                "curl -H 'Cookie: [REDACTED]' https://a",
            ),
            (
                r#"header: "Cookie: a=1; b=2", client: 10.0.0.1"#,
                r#"header: "Cookie: [REDACTED]", client: 10.0.0.1"#,
            ),
            ("cookie=a=1; b=2 status=200", "cookie=[REDACTED] status=200"),
            ("cookies={'sid': 'abc123'}", "cookies={[REDACTED]}"),
            ("Cookie: [abc]def ghi", "Cookie: [REDACTED]"),
        ] {
            check(input, expected);
        }
        check_untouched("cookie: not found for this request");
    }

    #[test]
    fn redacts_passwords_inside_urls() {
        for (input, expected) in [
            (
                "redis://:hunter2@cache:6379/0",
                "redis://:[REDACTED]@cache:6379/0",
            ),
            ("amqp://u:p%40ss@mq/v", "amqp://u:[REDACTED]@mq/v"),
            (
                "postgres://u:pa/ss#1@db:5432/app",
                "postgres://u:[REDACTED]@db:5432/app",
            ),
            (
                "mongodb://u:p@h1:27017,h2:27017/db",
                "mongodb://u:[REDACTED]@h1:27017,h2:27017/db",
            ),
            (
                concat!(
                    "https://oauth2:glpat",
                    "-ABCdef123456_7890xyz@git.example.com/a.git"
                ),
                "https://oauth2:[REDACTED]@git.example.com/a.git",
            ),
            (
                "https://x-access-token:abc@git.example.com/a.git",
                "https://x-access-token:[REDACTED]@git.example.com/a.git",
            ),
            (
                "https://a/cb?access_token=abc&state=1",
                "https://a/cb?access_token=[REDACTED]&state=1",
            ),
        ] {
            check(input, expected);
        }
        check_untouched("http://[::1]:8080/a http://host:8080/@scope/pkg kafka://a:1,b:2/x@y");
    }

    #[test]
    fn redacts_unsigned_jwts_and_ignores_similar_names() {
        check(
            "id eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0. end",
            "id [REDACTED_JWT]. end",
        );
        check_untouched("at com.example.KeyJoin.run.now and eyJust.a word");
    }

    #[test]
    fn redacts_quoted_values_with_spaces_and_escapes() {
        for (input, expected) in [
            (
                r#"{"password": "correct horse"}"#,
                r#"{"password": "[REDACTED]"}"#,
            ),
            (
                r#"{"password":"a\"b c","user":"x"}"#,
                r#"{"password":"[REDACTED]","user":"x"}"#,
            ),
            (
                r#"{"password":"","user":"x"}"#,
                r#"{"password":"","user":"x"}"#,
            ),
            (
                r#"{"db.password":"x y"}"#,
                r#"{"db.password":"[REDACTED]"}"#,
            ),
            (
                r#"{"userPassword":"x y"}"#,
                r#"{"userPassword":"[REDACTED]"}"#,
            ),
            (
                "password: 'it''s mine' # note",
                "password: '[REDACTED]' # note",
            ),
            (
                r#"msg="{\"a\":{\"token\":\"x y\"}}" ok"#,
                r#"msg="{\"a\":{\"token\":\"[REDACTED]\"}}" ok"#,
            ),
            (
                r#"{\\\"password\\\":\\\"x\\\",\\\"a\\\":1}"#,
                r#"{\\\"password\\\":\\\"[REDACTED]\\\",\\\"a\\\":1}"#,
            ),
            (
                r#""tokens": 5, "token": ["a","b"]"#,
                r#""tokens": 5, "token": [[REDACTED]]"#,
            ),
            (
                r#""secret": {"password": "x"}"#,
                r#""secret": {"password": "[REDACTED]"}"#,
            ),
            (
                "CREATE USER a WITH PASSWORD 'x y'",
                "CREATE USER a WITH PASSWORD '[REDACTED]'",
            ),
            (
                "CREATE LOGIN a WITH PASSWORD = N'x y'",
                "CREATE LOGIN a WITH PASSWORD = N'[REDACTED]'",
            ),
            (
                "password='it's hunter2' for bob",
                "password='[REDACTED]' for bob",
            ),
        ] {
            check(input, expected);
        }
    }

    #[test]
    fn a_password_can_start_with_brackets() {
        for (input, expected) in [
            (
                "spring.security.user.password={noop}hunter2",
                "spring.security.user.password=[REDACTED]",
            ),
            ("password: {noop}hunter2", "password: [REDACTED]"),
            (
                "userPassword: {SSHA}DkMTwBl+a/3DQTxCYEApdUtNXGgdUac3",
                "userPassword: [REDACTED]",
            ),
            (
                "userPassword:: e1NTSEF9RGtNVHdCbA==",
                "userPassword:: [REDACTED]",
            ),
            ("password=[ab]cd12", "password=[REDACTED]"),
            ("password=[a, b]cd12 ok", "password=[REDACTED] ok"),
            ("PGPASSWORD={a b}c psql", "PGPASSWORD=[REDACTED] psql"),
            ("password: {hunter2}", "password: {[REDACTED]}"),
            ("token: [a, b]. Next", "token: [REDACTED] Next"),
        ] {
            check(input, expected);
        }
        check_untouched(r#""token": {}, "secret": {"name": "db", "keys": 2}"#);
    }

    #[test]
    fn redacts_less_common_key_names() {
        for (input, expected) in [
            (
                "SECRET_KEY_BASE=0123456789abcdef",
                "SECRET_KEY_BASE=[REDACTED]",
            ),
            (
                "password1=hunter2&password2=hunter2&id=1",
                "password1=[REDACTED]&password2=[REDACTED]&id=1",
            ),
            (
                "DB_PASS_2=x1 TOKEN2=x2",
                "DB_PASS_2=[REDACTED] TOKEN2=[REDACTED]",
            ),
            (
                "user_password_confirmation: hunter2",
                "user_password_confirmation: [REDACTED]",
            ),
            (
                "user[password]=hunter2&user[name]=bob",
                "user[password]=[REDACTED]&user[name]=bob",
            ),
            (
                "user%5Bpassword%5D=hunter2&user%5Bname%5D=bob",
                "user%5Bpassword%5D=[REDACTED]&user%5Bname%5D=bob",
            ),
            (
                "config['password'] = 'hunter2'",
                "config['password'] = '[REDACTED]'",
            ),
            ("  PASS: hunter2", "  PASS: [REDACTED]"),
            ("PASS: Test1234", "PASS: [REDACTED]"),
            ("pass: 123456", "pass: [REDACTED]"),
        ] {
            check(input, expected);
        }
    }

    #[test]
    fn redacts_unquoted_values_up_to_their_real_end() {
        for (input, expected) in [
            ("password: correct horse battery", "password: [REDACTED]"),
            (
                "  password: correct horse # note",
                "  password: [REDACTED] # note",
            ),
            (
                "[2026-01-01T10:00:00Z] [api-0] password: correct horse",
                "[2026-01-01T10:00:00Z] [api-0] password: [REDACTED]",
            ),
            (
                "login with password: hunter2 failed for bob",
                "login with password: [REDACTED] failed for bob",
            ),
            ("password=a,b;c for bob", "password=[REDACTED] for bob"),
            (
                "{password: a,b, user: bob}",
                "{password: [REDACTED], user: bob}",
            ),
            (
                "connect(password=a)b, host=c)",
                "connect(password=[REDACTED], host=c)",
            ),
            (
                "Server=db;Password=my pass word;User Id=app",
                "Server=db;Password=[REDACTED];User Id=app",
            ),
            (
                "mysqldump --password hunter2 --host db",
                "mysqldump --password [REDACTED] --host db",
            ),
            (
                "deploy --token=abc --dry-run",
                "deploy --token=[REDACTED] --dry-run",
            ),
            ("token := \"abc\"", "token := \"[REDACTED]\""),
            (
                "Key (tenant, token)=(5, abc) already exists.",
                "Key (tenant, token)=([REDACTED]) already exists.",
            ),
        ] {
            check(input, expected);
        }
    }

    #[test]
    fn a_placeholder_does_not_protect_text_glued_to_it() {
        check("password=[REDACTED]tail", "password=[REDACTED]");
        check(
            "password=ghp_16C7e42F292c6912E7710c838347Ae178B4a.tail",
            "password=[REDACTED]",
        );
        check("Authorization: [REDACTED]tail", "Authorization: [REDACTED]");
        check("bearer [REDACTED]tail", "bearer [REDACTED]");
        check("Cookie: [REDACTED_JWT]; sid=abc", "Cookie: [REDACTED]");
        check(
            "tokens: 2, token: [AKIAIOSFODNN7EXAMPLE, abc]",
            "tokens: 2, token: [[REDACTED]]",
        );
    }

    #[test]
    fn recognises_text_with_a_placeholder() {
        assert!(has_placeholder("SET a = '[REDACTED' || '[REDACTED_EMAIL]'"));
        assert!(!has_placeholder("SELECT [REDACTED, [REDACTED 1] FROM t"));
    }

    #[test]
    fn redacts_key_blocks_with_a_missing_marker() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        check(
            &format!("a\n-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n{body}\nready to serve"),
            "a\n[REDACTED_PRIVATE_KEY]\nready to serve",
        );
        check(
            &format!("all is well here\n{body}\nAb12==\n-----END PRIVATE KEY-----\nb"),
            "all is well here\n[REDACTED_PRIVATE_KEY]\nb",
        );
        check(
            &format!(
                r#"{{"private_key":"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n","id":1}}"#
            ),
            r#"{"private_key":"[REDACTED]","id":1}"#,
        );
        check(
            "the -----BEGIN PRIVATE KEY----- header is missing\nretry",
            "the [REDACTED_PRIVATE_KEY] header is missing\nretry",
        );
        check_untouched(&format!(
            "-----BEGIN CERTIFICATE-----\n{body}\n{body}\nAb12==\n-----END CERTIFICATE-----"
        ));
    }

    #[test]
    fn redacts_a_private_key_split_over_prefixed_log_lines() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        let raw = lines(&format!(
            "[10:00] [api] loading key\n[10:00] [api] -----BEGIN RSA PRIVATE KEY-----\n\
             [10:00] [api] {body}\n[10:00] [api] Ab12==\n[10:00] [api] -----END RSA PRIVATE KEY-----\n\
             [10:01] [api] ready"
        ));
        assert_eq!(
            redact_lines(&raw),
            [
                "[10:00] [api] loading key",
                "[10:00] [api] [REDACTED_PRIVATE_KEY]",
                "[10:01] [api] ready",
            ]
        );

        // Only the middle of the key is in the selection.
        let raw = lines(&format!(
            "[10:00] [api] {body}\n[10:00] [api] {body}\n[10:01] [api] ready"
        ));
        assert_eq!(
            redact_lines(&raw),
            [
                "[10:00] [api] [REDACTED_PRIVATE_KEY]",
                "[10:01] [api] ready",
            ]
        );
    }

    #[test]
    fn an_unclosed_quote_in_one_log_line_does_not_hide_the_next_lines() {
        let raw = lines("password=\"cut off here\nERROR disk full\nsaid \"hello\"");
        assert_eq!(
            redact_lines(&raw),
            ["password=\"[REDACTED]", "ERROR disk full", "said \"hello\"",]
        );
        assert!(redact_lines(&[]).is_empty());
        assert_eq!(redact_lines(&[String::new()]), [""]);
    }

    #[test]
    fn color_codes_do_not_hide_a_secret() {
        let colored = "\u{1b}[2m10:00\u{1b}[0m \u{1b}[3mpassword\u{1b}[0m\u{1b}[2m=\u{1b}[0mhunter2 \u{1b}[1;31mERROR\u{1b}[0m";
        assert_eq!(redact_secrets(colored), "10:00 password=[REDACTED] ERROR");
        assert_eq!(
            redact_lines(&[colored.to_string()]),
            ["10:00 password=[REDACTED] ERROR"]
        );
        check_untouched("cut off \u{1b}[1;3");
    }

    #[test]
    fn keeps_useful_log_text() {
        for text in [
            "commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4 (HEAD -> main)",
            "image app@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "md5 d41d8cd98f00b204e9800998ecf8427e  dump.sql",
            "integrity sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==",
            "trace 123e4567-e89b-12d3-a456-426614174000 span 00f067aa0ba902b7",
            "pod payments-api-7d9f8c6b5-x2k9p restarted 3 times",
            "    at com.example.auth.TokenService.validate(TokenService.java:42)",
            "Caused by: java.lang.NullPointerException: tokenStore is null",
            "thread 'main' panicked at src/auth/token.rs:42:5: index out of bounds",
            "   3: infradeck::auth::token::parse",
            "  File \"/app/auth/password.py\", line 12, in check_password",
            "System.Data, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089",
            "FATAL:  password authentication failed for user \"app\"",
            "ERROR:  column \"password\" does not exist at character 8",
            "secret \"db-credentials\" not found",
            "LOG:  execute <unnamed>: UPDATE t SET token = $1 WHERE id = $2",
            "SELECT * FROM a JOIN b ON a.token = b.token WHERE a.id = 5",
            "password=null, token: undefined, hasPassword=true",
            "SyntaxError: Unexpected token: ;",
            "--- PASS: TestLogin (0.00s)",
            "pass: 12 fail: 0",
            "monkey: bananas, compass=north, bypass=on, keyboard: us",
            "2026-01-01T10:00:00Z GET /api/users/42?page=2 200 12ms",
            r#"{"ts":1767491644798,"msg":"x"}"#,
            "request 313874cd-dfbc-423d-b246-548991270564 took 0.4916338506082832 s",
        ] {
            check_untouched(text);
        }
    }

    #[test]
    fn handles_text_that_is_not_ascii() {
        for (input, expected) in [
            (
                "parola için password=şifre€123 geçersiz",
                "parola için password=[REDACTED] geçersiz",
            ),
            (
                "{\"password\":\"日本語 パスワード\",\"ş\":1}",
                "{\"password\":\"[REDACTED]\",\"ş\":1}",
            ),
            (
                "é://ü:ö@ä ghp_é 🔑token=🔑",
                "é://ü:[REDACTED]@ä ghp_é 🔑token=[REDACTED]",
            ),
            ("Cookie: ş=é; b=ü\nü", "Cookie: [REDACTED]\nü"),
        ] {
            check(input, expected);
        }
        check_untouched("Zażółć gęślą jaźń — 東京 👩‍💻 é");
    }

    /// Fragments that start, end or confuse every scanner.
    const FRAGMENTS: &[&str] = &[
        "password",
        "token",
        "Authorization",
        "Cookie",
        "PGPASSWORD",
        "pass",
        "=",
        ":",
        " ",
        "\"",
        "'",
        "\\",
        "\\\"",
        "\\n",
        "\n",
        "\u{1b}[0m",
        "[",
        "]",
        "{",
        "}",
        "(",
        ")",
        ",",
        ";",
        "&",
        "|",
        "-",
        "--",
        "Basic",
        "Digest",
        "bearer",
        "x",
        "abc 1",
        "é",
        "🔑",
        "://",
        "@",
        "u:p@h.io",
        "eyJa.b.c",
        "eyJ",
        ".",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_16C7e42F292c6912E7710c8",
        "[REDACTED]",
        "[REDACTED",
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
        "TR330006100519786457841326",
        "4111111111111111",
        "SELECT",
        "FROM",
        "INSERT",
        "VALUES",
        "$$",
        "$",
        "/*",
        "*/",
        "*",
        "N",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj",
        "Token ",
        "key=\"a",
        "{noop}",
        "'\\''",
        "'x'",
        "\\ ",
        "%5D",
        "::",
        "--- PASS",
        "4111 1111 1111 1111",
        "(password, a)",
        "UNION",
        "ORDER BY",
        "GROUP (",
        "DISTINCT",
        "IN",
        "0xAB",
    ];

    #[test]
    fn redacting_twice_changes_nothing() {
        // The text a user approves must be the text that is sent, and the AI crate redacts again.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % bound as u64).expect("a small index")
        };
        for _ in 0..8_000 {
            let len = 1 + next(12);
            let text: String = (0..len).map(|_| FRAGMENTS[next(FRAGMENTS.len())]).collect();

            let once = redact_secrets(&text);
            assert_eq!(redact_secrets(&once), once, "input: {text:?}");
            let once = redact_lines(&lines(&text));
            assert_eq!(redact_lines(&once), once, "input: {text:?}");
            for dialect in [Dialect::Postgres, Dialect::TSql] {
                let once = redact_sql(&text, dialect);
                assert_eq!(redact_sql(&once, dialect), once, "input: {text:?}");
                SensitiveColumns::find(&text, dialect, is_sensitive_name);
                redact_sql_error(&text, &text, dialect);
            }
        }
    }

    #[test]
    fn very_long_lines_take_linear_time() {
        const LEN: usize = 128 * 1024;
        /// A linear scan of one line needs a fraction of a second, even in an unoptimized build. A
        /// quadratic one needs minutes.
        const LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

        let measure = |fragment: &str, end: &str, redact: &dyn Fn(&str)| {
            let text = fragment.repeat(LEN / fragment.len()) + end;
            // A busy machine can delay one run, but not every run of a linear scan.
            let is_linear = (0..3).any(|_| {
                let started = std::time::Instant::now();
                redact(&text);
                started.elapsed() < LIMIT
            });
            assert!(is_linear, "`{fragment}` took more than {LIMIT:?}");
        };
        for fragment in [
            "a",
            "-",
            "9 ",
            "AA11 ",
            "a.a@a.",
            "eyJ-",
            "eyJ.eyJ",
            "$2a$",
            "sk-",
            "\u{1b}[1",
            "AKIAIOSFODNN7EXAMPLE ",
            "://u:p",
            "://u:p/",
            "bearer \"",
            "bearer\n",
            "bearer\na1",
            "-----BEGIN ",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\n",
            "-----END PRIVATE KEY-----\n",
            "password ",
            "password=",
            "password='",
            "password=a,",
            "password=a;b",
            "password: x ",
            "password=[REDACTED] ",
            "token: [",
            "token={[REDACTED] ",
            "token: [[REDACTED",
            "Cookie: a ",
            "cookie=a; ",
            "cookie=a,",
            "authorization:",
            "authorization=a,",
            "Authorization: Basic x ",
            "Authorization: Digest [REDACTED] ",
            "Authorization: Token a=\"",
            "authorization:[\"\"",
            "bearer a=\"b",
            "bearer realm=\"b",
            "bearer \"token= ",
            "PASS:",
            "--- PASS:",
            "token={a}",
            "password:{",
            "password=[a]b",
            "password=\\ ",
            "password='a'\\''",
            "4111 ",
        ] {
            measure(fragment, "", &|text| {
                redact_lines(&lines(text));
            });
        }
        for (fragment, end) in [
            ("token=", ".token"),
            ("token=a.token,b", ""),
            ("cookie: [", "]x"),
            ("password=[", "]x"),
        ] {
            measure(fragment, end, &|text| {
                redact_lines(&lines(text));
            });
        }
        for fragment in [
            "a ",
            "/**/",
            "/*",
            "$a$",
            "$a ",
            "(",
            "'password=",
            "token = 'x' ",
            "(SELECT password x,",
            "INSERT (password) VALUES (",
            "INSERT (password) SELECT 'a' UNION ",
            "(password) = ('x'), ",
            "token = 'x'y",
        ] {
            measure(fragment, "", &|text| {
                redact_sql(text, Dialect::Postgres);
                SensitiveColumns::find(text, Dialect::TSql, is_sensitive_name);
            });
        }
    }

    #[track_caller]
    fn check_sql(sql: &str, expected: &str) {
        for dialect in [Dialect::Postgres, Dialect::TSql] {
            let redacted = redact_sql(sql, dialect);
            assert_eq!(redacted, expected, "{dialect:?}: {sql}");
            assert_eq!(
                redact_sql(&redacted, dialect),
                expected,
                "not stable: {sql}"
            );
        }
    }

    #[test]
    fn redacts_sql_literals_of_sensitive_columns() {
        for (sql, expected) in [
            (
                "UPDATE users SET password = 'x', name = 'bob' WHERE id = 7",
                "UPDATE users SET password = '[REDACTED]', name = 'bob' WHERE id = 7",
            ),
            (
                "SET password_hash = crypt('x', gen_salt('bf')), name = 'bob'",
                "SET password_hash = crypt('[REDACTED]', gen_salt('[REDACTED]')), name = 'bob'",
            ),
            (
                "WHERE u.api_token IN ('a', 'b') AND status = 'active'",
                "WHERE u.api_token IN ('[REDACTED]', '[REDACTED]') AND status = 'active'",
            ),
            (
                "WHERE \"password\" LIKE N'%it''s%' OR city = 'Paris'",
                "WHERE \"password\" LIKE N'[REDACTED]' OR city = 'Paris'",
            ),
            (
                "UPDATE users SET type = 'a', password = 'x'",
                "UPDATE users SET type = 'a', password = '[REDACTED]'",
            ),
            (
                "INSERT INTO users (type, password) VALUES ('a', 'x')",
                "INSERT INTO users (type, password) VALUES ('a', '[REDACTED]')",
            ),
            (
                "SET secret = 'a' || 'b' WHERE city = 'Paris'",
                "SET secret = '[REDACTED]' || '[REDACTED]' WHERE city = 'Paris'",
            ),
            (
                "WHERE password = \"hunter2\"",
                "WHERE password = \"[REDACTED]\"",
            ),
            (
                "WHERE data ->> 'password' = 'x' AND data ->> 'city' = 'Paris'",
                "WHERE data ->> 'password' = '[REDACTED]' AND data ->> 'city' = 'Paris'",
            ),
            (
                "CREATE ROLE bob LOGIN PASSWORD 'x' VALID UNTIL '2027-01-01'",
                "CREATE ROLE bob LOGIN PASSWORD '[REDACTED]' VALID UNTIL '2027-01-01'",
            ),
            (
                "CREATE LOGIN bob WITH PASSWORD = N'x', DEFAULT_LANGUAGE = 'us'",
                "CREATE LOGIN bob WITH PASSWORD = N'[REDACTED]', DEFAULT_LANGUAGE = 'us'",
            ),
            (
                "INSERT INTO users (name, password, city) VALUES ('bob', 'x', 'Paris'), ('al', 'y', 'Rome')",
                "INSERT INTO users (name, password, city) VALUES ('bob', '[REDACTED]', 'Paris'), ('al', '[REDACTED]', 'Rome')",
            ),
            (
                "INSERT INTO users (name, password) SELECT 'bob', 'x' FROM t WHERE city = 'Paris'",
                "INSERT INTO users (name, password) SELECT 'bob', '[REDACTED]' FROM t WHERE city = 'Paris'",
            ),
            (
                "SELECT dblink('host=db password=x y=1') -- password: old one\n, 'a@example.com'",
                "SELECT dblink('host=db password=[REDACTED] y=1') -- password: [REDACTED]\n, '[REDACTED_EMAIL]'",
            ),
            (
                "SELECT 'unclosed password=x",
                "SELECT 'unclosed password=[REDACTED]",
            ),
        ] {
            check_sql(sql, expected);
        }
    }

    #[test]
    fn follows_the_columns_of_an_insert_through_every_query() {
        for (sql, expected) in [
            (
                "INSERT INTO users (name, password) SELECT 'a', 'x' UNION ALL SELECT 'b', 'y'",
                "INSERT INTO users (name, password) SELECT 'a', '[REDACTED]' UNION ALL SELECT 'b', '[REDACTED]'",
            ),
            (
                "INSERT INTO users (name, password) SELECT 'a', 'x' FROM t UNION SELECT 'b', 'y' FROM t",
                "INSERT INTO users (name, password) SELECT 'a', '[REDACTED]' FROM t UNION SELECT 'b', '[REDACTED]' FROM t",
            ),
            (
                "INSERT INTO users (name, password) SELECT 'a', 'x' UNION DISTINCT SELECT 'b', 'y'",
                "INSERT INTO users (name, password) SELECT 'a', '[REDACTED]' UNION DISTINCT SELECT 'b', '[REDACTED]'",
            ),
            (
                "INSERT INTO users (name, password) SELECT 'a', 'x' FROM t UNION (SELECT 'b', 'y')",
                "INSERT INTO users (name, password) SELECT 'a', '[REDACTED]' FROM t UNION (SELECT 'b', '[REDACTED]')",
            ),
            (
                "INSERT INTO users (name, password) WITH c AS (SELECT 1) SELECT 'a', 'x' FROM c",
                "INSERT INTO users (name, password) WITH c AS (SELECT 1) SELECT 'a', '[REDACTED]' FROM c",
            ),
            (
                "INSERT INTO users (name, password) SELECT * FROM (VALUES ('a', 'x'), ('b', 'y')) v",
                "INSERT INTO users (name, password) SELECT * FROM (VALUES ('a', '[REDACTED]'), ('b', '[REDACTED]')) v",
            ),
        ] {
            check_sql(sql, expected);
        }
    }

    #[test]
    fn redacts_values_compared_with_a_list_or_an_expression_in_parentheses() {
        for (sql, expected) in [
            (
                "UPDATE users SET (name, password) = ('bob', 'x') WHERE city = 'Paris'",
                "UPDATE users SET (name, password) = ('[REDACTED]', '[REDACTED]') WHERE city = 'Paris'",
            ),
            (
                "UPDATE users SET (password, name) = ROW('x', 'bob') WHERE city = 'Paris'",
                "UPDATE users SET (password, name) = ROW('[REDACTED]', '[REDACTED]') WHERE city = 'Paris'",
            ),
            (
                "WHERE (name, password) IN (('bob', 'x'), ('al', 'y')) AND city = 'Paris'",
                "WHERE (name, password) IN (('[REDACTED]', '[REDACTED]'), ('[REDACTED]', '[REDACTED]')) AND city = 'Paris'",
            ),
            (
                "WHERE lower(password) = 'x' AND (data ->> 'token') LIKE 'y%' AND city = 'Paris'",
                "WHERE lower(password) = '[REDACTED]' AND (data ->> 'token') LIKE '[REDACTED]' AND city = 'Paris'",
            ),
            (
                "WHERE password IS DISTINCT FROM 'x' AND city IS DISTINCT FROM 'Paris'",
                "WHERE password IS DISTINCT FROM '[REDACTED]' AND city IS DISTINCT FROM 'Paris'",
            ),
            (
                "SET password = concat(token, 'x'), city = 'Paris'",
                "SET password = concat(token, '[REDACTED]'), city = 'Paris'",
            ),
        ] {
            check_sql(sql, expected);
        }
    }

    #[test]
    fn redacts_hexadecimal_password_hashes() {
        check_sql(
            "CREATE LOGIN app WITH PASSWORD = 0x02003B8F9A7C HASHED, SID = 0x2F",
            "CREATE LOGIN app WITH PASSWORD = 0x[REDACTED] HASHED, SID = 0x2F",
        );
        check_sql(
            "INSERT INTO users (id, password_hash) VALUES (0x01, 0x0200AB)",
            "INSERT INTO users (id, password_hash) VALUES (0x01, 0x[REDACTED])",
        );
    }

    #[test]
    fn redacts_a_password_with_an_apostrophe_that_is_not_doubled() {
        for (sql, expected) in [
            (
                "UPDATE u SET password = 'it's-hunter2' WHERE id = 1",
                "UPDATE u SET password = '[REDACTED]' WHERE id = 1",
            ),
            (
                "UPDATE u SET password = 'it's hunter2', name = 'bob'",
                "UPDATE u SET password = '[REDACTED]', name = 'bob'",
            ),
            (
                "UPDATE u SET password = 'it's-hunter2",
                "UPDATE u SET password = '[REDACTED]",
            ),
        ] {
            check_sql(sql, expected);
        }
    }

    #[test]
    fn redacts_postgres_strings_with_escapes_and_dollar_quotes() {
        for (sql, expected) in [
            (
                r"SET password = E'a\'b', city = 'Paris'",
                r"SET password = E'[REDACTED]', city = 'Paris'",
            ),
            (
                "SET password = $$x$$, city = $$Paris$$",
                "SET password = $$[REDACTED]$$, city = $$Paris$$",
            ),
            (
                "DO $f$ BEGIN UPDATE u SET token = NEW.token, password = 'x' WHERE id = 1; END $f$",
                "DO $f$ BEGIN UPDATE u SET token = NEW.token, password = '[REDACTED]' WHERE id = 1; END $f$",
            ),
        ] {
            assert_eq!(redact_sql(sql, Dialect::Postgres), expected);
        }
    }

    #[test]
    fn never_changes_sql_code() {
        for sql in [
            "SELECT id, password FROM users WHERE name = 'alice'",
            "SELECT * FROM a JOIN b ON a.token = b.api_token AND a.secret = b.key",
            "UPDATE users SET password = crypt($1, gen_salt($2)), token = DEFAULT WHERE id = 4111111111111112",
            "SELECT [token], [secret] FROM [auth].[tokens] WHERE kind = 'refresh'",
            "CREATE TABLE auth.tokens (id bigint, kind text DEFAULT 'refresh')",
            "SELECT count(token) FROM t WHERE status = 'active' ORDER BY token LIMIT 5",
            "INSERT INTO cities (name) VALUES ('Paris')",
            "SELECT 'it''s', E'\\n', N'ü' /* note /* nested */ */ -- end",
            "CREATE FUNCTION f(p_token text) RETURNS text LANGUAGE sql AS 'SELECT 1'",
            "SELECT 0x4111AF FROM t WHERE (token IS NULL OR city = 'Paris') AND name = 'Bob'",
            "",
        ] {
            check_sql(sql, sql);
        }
    }

    #[test]
    fn hides_secrets_outside_of_quotes_in_an_editor() {
        for (text, expected) in [
            (
                "postgres://app:hunter2@db/orders\nSELECT a.token = b.id",
                "postgres://app:[REDACTED]@db/orders\nSELECT a.token = b.id",
            ),
            (
                "SELECT 1; ghp_0123456789abcdefghijklmnopqrstuvwxyz",
                "SELECT 1; [REDACTED_TOKEN]",
            ),
            (
                "SELECT * FROM t WHERE card = 4111111111111111",
                "SELECT * FROM t WHERE card = [REDACTED_CARD]",
            ),
            (
                "ask bob@example.com\nSELECT 1",
                "ask [REDACTED_EMAIL]\nSELECT 1",
            ),
            (
                "Authorization: Bearer abc123def456ghi789\nSELECT 1",
                "Authorization: Bearer [REDACTED]\nSELECT 1",
            ),
            (
                "Host=db;Username=app;Password=hunter2;Database=x\nSELECT 1",
                "Host=db;Username=app;Password=[REDACTED];Database=x\nSELECT 1",
            ),
            (
                "password: hunter2\nSELECT 1",
                "password: [REDACTED]\nSELECT 1",
            ),
            (
                "https://h/?token=abc123def456\nSELECT 1",
                "https://h/?token=[REDACTED]\nSELECT 1",
            ),
        ] {
            check_sql(text, expected);
        }
    }

    #[test]
    fn code_that_looks_like_a_secret_stays_in_the_sql() {
        for sql in [
            "SELECT * FROM ghs_hazard_statement_codes_2024 WHERE id = 1",
            "SELECT gho_indicator_values_by_country FROM t",
            "SELECT col+@x.value('a','int') FROM t",
            "SELECT\npassword::text\nFROM t",
            "SELECT * FROM t WHERE flags&token=5",
            "UPDATE t SET\npassword = new_hash,\nchanged = now()",
            "SELECT bearer customer_name FROM t",
        ] {
            check_sql(sql, sql);
        }
    }

    #[test]
    fn hiding_a_value_keeps_the_rest_of_the_statement() {
        for (sql, expected) in [
            (
                "DELETE FROM p WHERE credit_card = 4111111111111111 AND status = 'open'",
                "DELETE FROM p WHERE credit_card = [REDACTED_CARD] AND status = 'open'",
            ),
            (
                "UPDATE t SET password = [REDACTED] WHERE id = 1 AND [city] = 'Paris'",
                "UPDATE t SET password = [REDACTED] WHERE id = 1 AND [city] = 'Paris'",
            ),
            (
                "SELECT * FROM t WHERE token = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123 \
                 AND id = 5 ORDER BY [name]",
                "SELECT * FROM t WHERE token = [REDACTED_JWT] AND id = 5 ORDER BY [name]",
            ),
        ] {
            check_sql(sql, expected);
        }
        for (sql, expected) in [
            (
                "UPDATE u SET password = [new_value] FROM u JOIN s ON s.id = u.id WHERE u.id = 1",
                "UPDATE u SET password = [[REDACTED]] FROM u JOIN s ON s.id = u.id WHERE u.id = 1",
            ),
            (
                "SELECT a FROM t WHERE password = [a]]b] AND status = 'open' ORDER BY [name]",
                "SELECT a FROM t WHERE password = [[REDACTED]] AND status = 'open' ORDER BY [name]",
            ),
        ] {
            let redacted = redact_sql(sql, Dialect::TSql);
            assert_eq!(redacted, expected);
            assert_eq!(redact_sql(&redacted, Dialect::TSql), expected);
        }
    }

    #[test]
    fn hides_a_secret_that_is_split_over_comments_or_literals() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        for sql in [
            format!(
                "-- -----BEGIN PRIVATE KEY-----\n-- {body}\n-- -----END PRIVATE KEY-----\nSELECT 1"
            ),
            format!(
                "INSERT INTO k VALUES ('-----BEGIN RSA PRIVATE KEY-----' || chr(10) || '{body}' \
                 || chr(10) || '-----END RSA PRIVATE KEY-----')"
            ),
            format!(
                "INSERT INTO k VALUES ('-----BEGIN PRIVATE KEY-----\\n'\n'{body}\\n'\n\
                 '-----END PRIVATE KEY-----')"
            ),
        ] {
            for dialect in [Dialect::Postgres, Dialect::TSql] {
                let redacted = redact_sql(&sql, dialect);
                assert!(!redacted.contains(&body[..20]), "{dialect:?}: {redacted}");
                assert!(redacted.contains(REDACTED_PRIVATE_KEY), "{redacted}");
            }
        }
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let sql = format!("INSERT INTO creds VALUES ('AKIAIOSFODNN7EXAMPLE', '{secret}')");
        for dialect in [Dialect::Postgres, Dialect::TSql] {
            assert!(!redact_sql(&sql, dialect).contains(secret));
        }
        // The code between two search patterns is not a key.
        let search = "SELECT a FROM t WHERE a LIKE '%-----BEGIN PRIVATE KEY-----%' AND b = 5 \
             OR a LIKE '%-----END PRIVATE KEY-----%'";
        assert!(redact_sql(search, Dialect::Postgres).contains("AND b = 5"));
    }

    /// Positions of the first three result columns that are sensitive.
    fn sensitive_columns(sql: &str, dialect: Dialect) -> Vec<usize> {
        let columns = SensitiveColumns::find(sql, dialect, is_sensitive_name);
        (0..3).filter(|index| columns.contains(*index)).collect()
    }

    #[test]
    fn finds_result_columns_that_show_a_sensitive_column_under_another_name() {
        for sql in [
            "SELECT id, password AS x, name FROM users",
            "SELECT id, u.password x, name FROM users u",
            "SELECT id, \"password\" x, name FROM users u",
            "SELECT DISTINCT id, substr(upper(u.password), 1, 3), name FROM users u",
            "SELECT id, trim(both 'a' FROM password) AS x, name FROM users",
            "SELECT id, (SELECT max(token) FROM t) AS x, name FROM users",
            "SELECT 2 * id, password AS x, name FROM users",
            "SELECT 1, 'a' AS x, 'b' UNION ALL SELECT id, password, name FROM users",
            "SELECT 1 FROM t WHERE id = 5 UNION SELECT id, password, name FROM users",
            // Words that look like the end of the select list, but are not.
            "SELECT status IS DISTINCT FROM 'active' AS inactive, password AS x FROM users",
            "SELECT a IS NOT DISTINCT FROM b, password AS x FROM users",
            "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY age) AS p, max(password) AS x FROM users",
            "SELECT id, mode() WITHIN GROUP (ORDER BY password) AS x FROM users",
            "SELECT g.name AS group, u.password AS x FROM users u",
            "SELECT id AS select, password AS x FROM users",
            "SELECT a.limit, a.password AS x FROM accounts a",
            "SELECT values, password AS x FROM accounts",
        ] {
            assert_eq!(sensitive_columns(sql, Dialect::Postgres), [1], "{sql}");
        }
        for (sql, expected) in [
            ("SELECT TOP (5) x = [password], id FROM u", 0),
            ("SELECT id, limit, password AS x FROM accounts", 2),
            (
                "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY name) AS names, \
                 MAX(password) AS x FROM users",
                1,
            ),
        ] {
            assert_eq!(sensitive_columns(sql, Dialect::TSql), [expected], "{sql}");
        }
    }

    #[test]
    fn a_sensitive_column_without_a_known_position_can_be_in_any_result_column() {
        for sql in [
            "SELECT id, x FROM (SELECT id, password AS x FROM users) t",
            "WITH c(a, b) AS (SELECT id, password FROM users) SELECT a, b FROM c",
            "WITH c AS (SELECT name AS n FROM a UNION SELECT token FROM b) SELECT n FROM c",
            "SELECT x.* FROM users CROSS JOIN LATERAL (VALUES (password)) x",
            "SELECT *, lower(password) AS x FROM users",
            "(SELECT password AS x FROM users)",
            "SELECT id, password AS x FROM users FOR JSON AUTO",
            "SELECT x FROM users u CROSS JOIN LATERAL lower(u.password) x",
            "SELECT x FROM users u JOIN t ON t.id = u.id, lower(u.password) x",
            "SELECT x FROM t JOIN u ON t.id = u.id, (SELECT password AS x FROM users) p",
            "SELECT x FROM t JOIN u ON t.id = u.id LEFT JOIN (SELECT password AS x FROM v) p ON true",
            "VALUES (1, (SELECT password FROM users LIMIT 1))",
            "SELECT id, name select, password x FROM users",
            // The first `FROM` cannot be the end of the select list.
            "SELECT id, a FROM b, password AS x FROM users",
            "SELECT n FROM (SELECT id, a FROM b, lower(password) AS n FROM users) t",
        ] {
            assert_eq!(
                sensitive_columns(sql, Dialect::Postgres),
                [0, 1, 2],
                "{sql}"
            );
        }
    }

    #[test]
    fn leaves_result_columns_that_do_not_show_a_sensitive_column() {
        for sql in [
            "SELECT id, name AS x FROM users WHERE password IS NOT NULL ORDER BY token",
            "SELECT count(*), 'password' AS x FROM users",
            "SELECT count(*) FILTER (WHERE token IS NULL) FROM users",
            "SELECT tokens.id, tokens.kind::text FROM tokens",
            "SELECT id, name FROM users -- password",
            "SELECT * FROM users WHERE id IN (SELECT id FROM t WHERE token = 'a')",
            "SELECT id FROM users WHERE email IN (SELECT email FROM banned)",
            "SELECT id FROM a JOIN b ON a.token = b.token",
            "SELECT id FROM a JOIN b ON (lower(a.token) = lower(b.token)) JOIN c USING (token)",
            "SELECT id FROM a JOIN b ON a.id = (SELECT id FROM c WHERE token = 'a')",
            "SELECT id FROM t WHERE token = 'a' AND a IS DISTINCT FROM b",
            "SELECT id FROM t WHERE token = 'a' UNION SELECT id FROM u",
        ] {
            assert!(
                sensitive_columns(sql, Dialect::Postgres).is_empty(),
                "{sql}"
            );
        }
    }

    #[test]
    fn a_server_error_does_not_reveal_a_value_with_backslashes() {
        assert_eq!(
            redact_sql_error(
                r#"invalid input syntax for type uuid: "it's\hunter2""#,
                r"UPDATE users SET password = E'it\'s\\hunter2'",
                Dialect::Postgres
            ),
            r#"invalid input syntax for type uuid: "[REDACTED]""#
        );
    }

    #[test]
    fn a_server_error_does_not_reveal_a_value_hidden_in_the_statement() {
        for (sql, message, expected) in [
            (
                "SELECT * FROM t WHERE token = 'abc' AND city = 'Paris'",
                "invalid input syntax for type uuid: \"abc\" near \"Paris\"",
                "invalid input syntax for type uuid: \"[REDACTED]\" near \"Paris\"",
            ),
            (
                "SELECT * FROM t WHERE password = \"abc\"",
                "column \"abc\" does not exist",
                "column \"[REDACTED]\" does not exist",
            ),
            (
                "UPDATE t SET token = 'abc', city = ''",
                "Conversion failed when converting the varchar value 'abc' to data type int. ''",
                "Conversion failed when converting the varchar value '[REDACTED]' to data type int. ''",
            ),
            (
                "SELECT 1",
                "connection to postgres://u:abc@h failed",
                "connection to postgres://u:[REDACTED]@h failed",
            ),
            (
                "INSERT INTO users (id, password) VALUES (1, 'hunter2hunter2')",
                "String or binary data would be truncated in table 'users', column 'password'. \
                 Truncated value: 'hunter2h'. The statement has been terminated.",
                "String or binary data would be truncated in table 'users', column 'password'. \
                 Truncated value: '[REDACTED]'. The statement has been terminated.",
            ),
            (
                // The value comes from a table and not from the statement.
                "INSERT INTO users (name) SELECT name FROM staging",
                "Truncated value: 'O'Brien's 'x' (y). (SQL Server error 2628)",
                "Truncated value: '[REDACTED]",
            ),
            (
                "INSERT INTO users (id, token) VALUES (1, 'hunter2')",
                "Cannot insert duplicate key in object 'dbo.users'. The duplicate key value is \
                 (hunter2, f(1)). (SQL Server error 2627)",
                "Cannot insert duplicate key in object 'dbo.users'. The duplicate key value is \
                 ([REDACTED]). (SQL Server error 2627)",
            ),
            (
                "UPDATE users SET password = 'hunter2 WHERE id = 1",
                "unterminated quoted string at or near \"'hunter2 WHERE id = 1\" (SQLSTATE 42601)",
                "unterminated quoted string at or near \"'[REDACTED]\" (SQLSTATE 42601)",
            ),
            (
                "UPDATE users SET password = 'it''s-hunter2'",
                "invalid input syntax for type uuid: \"it's-hunter2\"",
                "invalid input syntax for type uuid: \"[REDACTED]\"",
            ),
            (
                "UPDATE users SET password = 'hunter2-and-more'",
                "bad value \"hunter2-an\", bad value 'hunter2...', bad value hunter2-and-more.",
                "bad value \"[REDACTED]\", bad value '[REDACTED]...', bad value [REDACTED].",
            ),
            (
                "UPDATE users SET password = 'ab'cdefgh'",
                "syntax error at or near \"cdefgh\" in \"users\"",
                "syntax error at or near \"[REDACTED]\" in \"users\"",
            ),
            (
                "UPDATE users SET token = 'x' WHERE city = 'Paris'",
                "relation \"xylophones\" does not exist near 'Paris'",
                "relation \"xylophones\" does not exist near 'Paris'",
            ),
        ] {
            for dialect in [Dialect::Postgres, Dialect::TSql] {
                assert_eq!(redact_sql_error(message, sql, dialect), expected);
            }
        }
    }
}
