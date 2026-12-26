//! Pure presentation helpers shared by the domain panels.
//!
//! Everything here is free of GPUI types so the formatting rules can be unit tested without a
//! window: the KV, queue, bucket and CI/CD panels all render values, sizes and durations through
//! these functions instead of growing their own copies.

/// Deepest JSON nesting that is pretty-printed.
///
/// Every level adds two spaces to each line, so a tiny but very deep document would otherwise
/// grow without bound.
const MAX_JSON_DEPTH: usize = 128;

/// Largest pretty-printed text; a document that would grow beyond it is shown as stored.
const MAX_PRETTY_BYTES: usize = 8 * 1024 * 1024;

/// Pretty-prints `input` when it is valid JSON.
///
/// Only the whitespace between tokens changes. Every number, string, escape sequence, key order
/// and duplicate key is copied from `input` as written, because parsing into a
/// [`serde_json::Value`] would round `12345678901234567890123` and sort or merge keys.
///
/// The boolean reports whether the body was formatted as JSON. Invalid JSON (a plain string, a
/// binary placeholder, an empty editor) is returned unchanged so the caller can keep the user's
/// bytes.
pub fn pretty_json_or_raw(input: &str) -> (String, bool) {
    let is_json = serde_json::from_str::<serde::de::IgnoredAny>(input).is_ok();
    match is_json.then(|| indent_json(input)).flatten() {
        Some(pretty) => (pretty, true),
        None => (input.to_string(), false),
    }
}

/// Re-indents valid JSON token by token, or `None` when it is too deep or grows too large.
fn indent_json(input: &str) -> Option<String> {
    let mut pretty = String::with_capacity(input.len() + input.len() / 2);
    let mut depth = 0usize;
    let mut rest = input.trim_start();
    while let Some(first) = rest.chars().next() {
        let token = &rest[..json_token_len(rest)];
        rest = rest[token.len()..].trim_start();
        match first {
            '{' | '[' => {
                pretty.push(first);
                // An empty container stays on one line.
                if rest.starts_with(['}', ']']) {
                    pretty.push_str(&rest[..1]);
                    rest = rest[1..].trim_start();
                } else {
                    depth += 1;
                    if depth > MAX_JSON_DEPTH {
                        return None;
                    }
                    push_json_line(&mut pretty, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                push_json_line(&mut pretty, depth);
                pretty.push(first);
            }
            ',' => {
                pretty.push(first);
                push_json_line(&mut pretty, depth);
            }
            ':' => pretty.push_str(": "),
            _ => pretty.push_str(token),
        }
        if pretty.len() > MAX_PRETTY_BYTES {
            return None;
        }
    }
    Some(pretty)
}

/// Byte length of the JSON token at the start of `rest`.
fn json_token_len(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    match bytes[0] {
        b'"' => {
            let mut index = 1;
            while index < bytes.len() && bytes[index] != b'"' {
                index += if bytes[index] == b'\\' { 2 } else { 1 };
            }
            (index + 1).min(bytes.len())
        }
        b'{' | b'}' | b'[' | b']' | b',' | b':' => 1,
        // A number, `true`, `false` or `null` runs until the next structural character.
        _ => rest
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ':' | ']' | '}'))
            .unwrap_or(rest.len()),
    }
}

/// Starts a new line indented by `depth` levels.
fn push_json_line(pretty: &mut String, depth: usize) {
    pretty.push('\n');
    for _ in 0..depth {
        pretty.push_str("  ");
    }
}

/// Formats a byte count with binary units and one decimal for everything above a kilobyte.
///
/// `0 B`, `512 B`, `1.4 KB`, `12.3 MB`, `2.1 GB`.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Formats a millisecond duration for a build or operation row.
///
/// `420 ms`, `12.4 s`, `3m 15s`, `1h 5m`.
pub fn human_duration(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms} ms");
    }
    if ms < 60_000 {
        return format!("{:.1} s", ms as f64 / 1_000.0);
    }

    let total_secs = ((ms as f64) / 1_000.0).round() as u64;
    let hours = total_secs / 3_600;
    let minutes = (total_secs % 3_600) / 60;
    let seconds = total_secs % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m {seconds}s")
    }
}

/// Turns a user-typed key filter into a glob pattern for a key scan.
///
/// An empty filter scans everything (`*`). A filter that already contains a glob metacharacter
/// (`*`, `?`, `[`) is used verbatim, so `user:*` stays a prefix scan instead of becoming
/// `user:\**`. A plain string is escaped and gets a trailing `*` so typing `user:` keeps matching
/// as the user types.
pub fn normalize_scan_pattern(input: &str) -> String {
    if input.is_empty() {
        return "*".to_string();
    }
    if input.contains(['*', '?', '[']) {
        return input.to_string();
    }

    let mut pattern = String::with_capacity(input.len() + 2);
    for character in input.chars() {
        match character {
            // The branch above already established that `*`, `?` and `[` are absent; these are
            // the remaining metacharacters Redis' glob matcher interprets.
            '\\' | ']' | '^' | '-' => {
                pattern.push('\\');
                pattern.push(character);
            }
            other => pattern.push(other),
        }
    }
    pattern.push('*');
    pattern
}

/// Splits an object prefix into clickable breadcrumb segments.
///
/// Every pair is `(label, full_prefix_with_trailing_slash)`, so a breadcrumb can navigate to any
/// ancestor by assigning its full prefix. A leading, trailing or repeated `/` is ignored.
pub fn split_prefix_breadcrumbs(prefix: &str) -> Vec<(String, String)> {
    let mut crumbs = Vec::new();
    let mut full = String::new();
    for segment in prefix.split('/') {
        if segment.is_empty() {
            continue;
        }
        full.push_str(segment);
        full.push('/');
        crumbs.push((segment.to_string(), full.clone()));
    }
    crumbs
}

#[cfg(test)]
mod tests {
    use super::{
        human_bytes, human_duration, normalize_scan_pattern, pretty_json_or_raw,
        split_prefix_breadcrumbs,
    };

    #[test]
    fn valid_json_is_pretty_printed_and_reported() {
        let (pretty, is_json) = pretty_json_or_raw(r#"{"name":"infradeck","ports":[1,2]}"#);
        assert!(is_json);
        assert_eq!(
            pretty,
            "{\n  \"name\": \"infradeck\",\n  \"ports\": [\n    1,\n    2\n  ]\n}"
        );

        let (scalar, is_json) = pretty_json_or_raw("42");
        assert!(is_json);
        assert_eq!(scalar, "42");
    }

    #[test]
    fn invalid_json_is_returned_unchanged() {
        for raw in ["", "hello world", "{\"unterminated\":", "  plain text\n"] {
            let (text, is_json) = pretty_json_or_raw(raw);
            assert!(!is_json, "{raw:?} must not parse as JSON");
            assert_eq!(text, raw);
        }
    }

    #[test]
    fn formatting_json_only_changes_whitespace_between_tokens() {
        let raw = r#"{"big":12345678901234567890123,"one":1.0,"exp":1E+2,"huge":1e999,"b":1,"a":2,"b":3,"text":"a, \"b\": {c}\\","esc":"\u00e9\/","neg":-0}"#;
        let (pretty, is_json) = pretty_json_or_raw(raw);
        assert!(is_json);
        assert_eq!(
            pretty,
            [
                "{",
                "  \"big\": 12345678901234567890123,",
                "  \"one\": 1.0,",
                "  \"exp\": 1E+2,",
                "  \"huge\": 1e999,",
                "  \"b\": 1,",
                "  \"a\": 2,",
                "  \"b\": 3,",
                r#"  "text": "a, \"b\": {c}\\","#,
                r#"  "esc": "\u00e9\/","#,
                "  \"neg\": -0",
                "}",
            ]
            .join("\n")
        );
    }

    #[test]
    fn formatting_json_is_stable_and_keeps_empty_containers_short() {
        let raw = " [ { } , [ ] , [ [ ] , { \"é\" : null } ] , true ]\r\n";
        let (pretty, is_json) = pretty_json_or_raw(raw);
        assert!(is_json);
        assert_eq!(
            pretty,
            "[\n  {},\n  [],\n  [\n    [],\n    {\n      \"é\": null\n    }\n  ],\n  true\n]"
        );
        assert_eq!(pretty_json_or_raw(&pretty), (pretty.clone(), true));
    }

    #[test]
    fn json_that_would_explode_when_indented_is_left_alone() {
        let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
        assert_eq!(pretty_json_or_raw(&deep), (deep.clone(), false));

        let wide = format!(
            "{}{}0{}",
            "[".repeat(100),
            "1,".repeat(100_000),
            "]".repeat(100)
        );
        assert_eq!(pretty_json_or_raw(&wide), (wide.clone(), false));
    }

    #[test]
    fn byte_counts_use_binary_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(1_434), "1.4 KB");
        assert_eq!(human_bytes(12_899_533), "12.3 MB");
        assert_eq!(human_bytes(2_254_857_830), "2.1 GB");
    }

    #[test]
    fn durations_read_like_a_build_row() {
        assert_eq!(human_duration(0), "0 ms");
        assert_eq!(human_duration(420), "420 ms");
        assert_eq!(human_duration(999), "999 ms");
        assert_eq!(human_duration(1_000), "1.0 s");
        assert_eq!(human_duration(12_400), "12.4 s");
        assert_eq!(human_duration(59_000), "59.0 s");
        assert_eq!(human_duration(195_000), "3m 15s");
        assert_eq!(human_duration(3_900_000), "1h 5m");
    }

    #[test]
    fn empty_scan_pattern_matches_everything() {
        assert_eq!(normalize_scan_pattern(""), "*");
    }

    #[test]
    fn explicit_globs_are_kept_verbatim() {
        assert_eq!(normalize_scan_pattern("user:*"), "user:*");
        assert_eq!(normalize_scan_pattern("user:?"), "user:?");
        assert_eq!(normalize_scan_pattern("user:[ab]"), "user:[ab]");
    }

    #[test]
    fn plain_filters_become_prefix_scans() {
        assert_eq!(normalize_scan_pattern("user:"), "user:*");
        assert_eq!(normalize_scan_pattern("session"), "session*");
    }

    #[test]
    fn glob_metacharacters_in_plain_filters_are_escaped() {
        assert_eq!(normalize_scan_pattern(r"a\b"), r"a\\b*");
        assert_eq!(normalize_scan_pattern("a]b"), r"a\]b*");
        assert_eq!(normalize_scan_pattern("a-b"), r"a\-b*");
        assert_eq!(normalize_scan_pattern("a^b"), r"a\^b*");
    }

    #[test]
    fn breadcrumbs_carry_the_full_prefix() {
        assert_eq!(
            split_prefix_breadcrumbs("photos/2024/01/"),
            vec![
                ("photos".to_string(), "photos/".to_string()),
                ("2024".to_string(), "photos/2024/".to_string()),
                ("01".to_string(), "photos/2024/01/".to_string()),
            ]
        );
        assert_eq!(
            split_prefix_breadcrumbs("/photos//2024"),
            vec![
                ("photos".to_string(), "photos/".to_string()),
                ("2024".to_string(), "photos/2024/".to_string()),
            ]
        );
    }

    #[test]
    fn empty_prefixes_have_no_breadcrumbs() {
        assert!(split_prefix_breadcrumbs("").is_empty());
        assert!(split_prefix_breadcrumbs("/").is_empty());
    }
}
