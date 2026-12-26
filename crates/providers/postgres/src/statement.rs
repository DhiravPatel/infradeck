//! What the text of a request says about it, before the server has seen it.
//!
//! This decides how a statement runs and how a stopped one is reported. It is not a security
//! check: read-only mode relies on [`infradeck_core::sql_guard`] and on read-only transactions.

use infradeck_core::sql_guard;
use infradeck_core::sql_lex::{postgres_dollar_quote, postgres_word, split_postgres_statements};

/// The text of a request and how it has to run.
#[derive(Debug)]
pub(crate) struct Shape<'a> {
    pub(crate) sql: &'a str,
    /// Certainly more than one statement.
    pub(crate) is_script: bool,
    /// Whether it is certain how many statements there are.
    pub(crate) is_certain: bool,
    /// Whether it only reads, as far as its words tell. It then runs in a transaction or behind a
    /// savepoint of its own.
    pub(crate) reads: bool,
    /// Whether a single statement ends the transaction.
    pub(crate) ends: Option<TransactionEnd>,
    /// Whether it moves data over the connection itself, which the console cannot do.
    pub(crate) copies_over_connection: bool,
    /// Whether it leaves something behind that is lost with the connection: a setting, a temporary
    /// table or an advisory lock.
    pub(crate) changes_settings: bool,
    /// Whether one of several statements ends the transaction.
    ends_halfway: bool,
    has_partial_commits: bool,
}

impl<'a> Shape<'a> {
    pub(crate) fn of(sql: &'a str, read_only: bool) -> Self {
        let statements: Option<Vec<&str>> = split_postgres_statements(sql)
            .ok()
            .map(|ranges| ranges.into_iter().map(|range| &sql[range]).collect());
        let is_script = statements.as_ref().is_some_and(|found| found.len() > 1);
        let reads = if is_script {
            sql_guard::ensure_read_only(sql).is_ok()
        } else {
            is_single_statement(sql) && is_read(sql)
        };
        let is_certain = statements.is_some() || is_single_statement(sql);
        let words = words(sql);
        let statements = statements.unwrap_or_else(|| vec![sql]);
        Self {
            sql,
            is_script,
            is_certain,
            reads: read_only || reads,
            ends: if is_script || !is_certain {
                None
            } else {
                transaction_end(sql)
            },
            copies_over_connection: copies_over_connection(&words),
            changes_settings: changes_settings(&words)
                || statements.iter().any(|statement| {
                    do_block(statement).is_some_and(|block| changes_settings(&block))
                }),
            ends_halfway: is_script
                && statements
                    .iter()
                    .any(|statement| transaction_end(statement).is_some()),
            has_partial_commits: statements.into_iter().any(has_partial_commits),
        }
    }

    /// Whether this is a single statement that commits the open transaction.
    pub(crate) fn commits(&self) -> bool {
        matches!(
            self.ends,
            Some(TransactionEnd::Commit | TransactionEnd::CommitAndChain)
        )
    }

    /// Whether part of the work may be committed, or the user's transaction gone, before the text
    /// has run to its end.
    ///
    /// `as_script` says that the server may find several statements in it.
    pub(crate) fn commits_in_steps(&self, in_transaction: bool, as_script: bool) -> bool {
        self.ends_halfway
            || (self.has_partial_commits && !in_transaction)
            || (as_script && !self.is_certain)
    }
}

/// How a statement ends the open transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransactionEnd {
    Commit,
    /// Commits and starts the next transaction.
    CommitAndChain,
    /// Rolls everything back and leaves no transaction open.
    Rollback,
}

/// Whether the single statement `sql` ends the open transaction.
fn transaction_end(sql: &str) -> Option<TransactionEnd> {
    let words = leading_keywords(sql, 5);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let (command, rest) = words.split_first()?;
    let options = match rest {
        ["WORK" | "TRANSACTION", options @ ..] => options,
        options => options,
    };
    match (*command, options) {
        // Hands the transaction over to `COMMIT PREPARED`.
        ("PREPARE", _) if rest.first() == Some(&"TRANSACTION") => Some(TransactionEnd::Commit),
        ("COMMIT" | "END", [] | ["AND", "NO", "CHAIN"]) => Some(TransactionEnd::Commit),
        ("COMMIT" | "END", ["AND", "CHAIN"]) => Some(TransactionEnd::CommitAndChain),
        ("ROLLBACK" | "ABORT", [] | ["AND", "NO", "CHAIN"]) => Some(TransactionEnd::Rollback),
        _ => None,
    }
}

/// Whether a statement commits part of its work before it ends when no transaction is open.
fn has_partial_commits(sql: &str) -> bool {
    match first_keyword(sql).as_deref() {
        Some("CALL" | "DO" | "VACUUM" | "ANALYZE" | "ANALYSE" | "REINDEX" | "CLUSTER") => true,
        Some("CREATE" | "DROP" | "ALTER") => sql.to_ascii_uppercase().contains("CONCURRENTLY"),
        _ => false,
    }
}

/// Whether `sql` is `DISCARD ALL`, which also forgets the statements the client library prepared
/// for its own use.
pub(crate) fn is_discard_all(sql: &str) -> bool {
    leading_keywords(sql, 3) == ["DISCARD", "ALL"]
}

/// Whether `sql` is `DEALLOCATE ALL` and nothing else.
pub(crate) fn is_deallocate_all(sql: &str) -> bool {
    let words = leading_keywords(sql, 4);
    (words == ["DEALLOCATE", "ALL"] || words == ["DEALLOCATE", "PREPARE", "ALL"])
        && split_postgres_statements(sql).is_ok_and(|statements| statements.len() == 1)
}

/// Whether a single statement only reads, as far as its words tell.
///
/// Functions it calls may still write. The read-only guard is stricter: it also refuses text it
/// cannot judge, for example a regular expression with a backslash.
fn is_read(sql: &str) -> bool {
    let is_query = has_cursor_support(sql)
        || matches!(
            first_keyword(sql).as_deref(),
            Some("SHOW" | "EXPLAIN" | "DESCRIBE" | "DESC")
        );
    // The function refuses to run behind a savepoint.
    is_query && !writes(&words(sql)) && !sql.to_ascii_lowercase().contains("pg_export_snapshot")
}

fn writes(words: &[Word]) -> bool {
    let words: Vec<&str> = words.iter().map(|word| word.text.as_str()).collect();
    words.iter().enumerate().any(|(index, word)| match *word {
        "INSERT" | "DELETE" | "MERGE" | "INTO" => true,
        // Row locks. `KEY` alone proves nothing, because a column can have that name too.
        "UPDATE" => !matches!(words[..index], [.., "FOR"] | [.., "FOR", "NO", "KEY"]),
        _ => false,
    })
}

/// Whether `sql` has a row-locking clause such as `FOR UPDATE`.
fn locks_rows(words: &[Word]) -> bool {
    words.windows(2).any(|pair| {
        pair[0].text == "FOR" && matches!(pair[1].text.as_str(), "UPDATE" | "SHARE" | "NO" | "KEY")
    })
}

/// Whether the server may stop at the row limit without changing what the statement does.
///
/// Only one plain query can stop early. Writes must run to their end, and a row lock is wanted on
/// every row the query finds.
pub(crate) fn can_use_portal_limit(sql: &str, max_rows: usize) -> bool {
    max_rows != 0 && is_single_statement(sql) && is_read(sql) && !locks_rows(&words(sql))
}

/// Whether `sql` starts like a query, which is what an SQL cursor accepts.
pub(crate) fn has_cursor_support(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut start = skip_sql_trivia(bytes, 0);
    while bytes.get(start) == Some(&b'(') {
        start = skip_sql_trivia(bytes, start + 1);
    }
    matches!(
        first_keyword(&sql[start..]).as_deref(),
        Some("SELECT" | "WITH" | "TABLE" | "VALUES")
    )
}

/// Whether `sql` contains exactly one non-empty statement.
///
/// Semicolons inside string literals, quoted identifiers, dollar-quoted bodies and comments do
/// not split statements. When the text cannot be split with certainty, only text without any
/// semicolon before its end counts as one statement.
fn is_single_statement(sql: &str) -> bool {
    match split_postgres_statements(sql) {
        Ok(statements) => statements.len() == 1,
        Err(_) => !sql
            .trim_end_matches(|c: char| c == ';' || c.is_ascii_whitespace())
            .contains(';'),
    }
}

/// Whether one of the statements is `COPY ... FROM STDIN` or `COPY ... TO STDOUT`.
fn copies_over_connection(words: &[Word]) -> bool {
    words
        .split(|word| word.text == ";")
        .filter(|statement| statement.first().is_some_and(|word| word.text == "COPY"))
        .any(|statement| {
            let outer: Vec<&str> = statement
                .iter()
                .filter(|word| word.depth == 0)
                .map(|word| word.text.as_str())
                .collect();
            outer
                .windows(2)
                .any(|pair| matches!(pair, ["FROM" | "TO", "STDIN" | "STDOUT"]))
        })
}

/// Functions that leave a setting or a lock behind in the session.
const SESSION_FUNCTIONS: &[&str] = &[
    "SET_CONFIG",
    "PG_ADVISORY_LOCK",
    "PG_ADVISORY_LOCK_SHARED",
    "PG_TRY_ADVISORY_LOCK",
    "PG_TRY_ADVISORY_LOCK_SHARED",
];

/// Whether a statement leaves something behind in the session that a new connection does not have,
/// and without which later statements could do something else.
fn changes_settings(words: &[Word]) -> bool {
    words.split(|word| word.text == ";").any(|statement| {
        let words: Vec<&str> = statement.iter().map(|word| word.text.as_str()).collect();
        let sets = match words.as_slice() {
            // These end with the transaction.
            ["SET", "LOCAL" | "TRANSACTION" | "CONSTRAINTS", ..] => false,
            ["SET", ..] => true,
            ["CREATE", rest @ ..] => creates_temporary(rest),
            _ => false,
        };
        // `SELECT ... INTO TEMP t`. The table in `INSERT INTO temp` exists already.
        let selects_into_temporary = words.windows(3).any(|triple| {
            !matches!(triple[0], "INSERT" | "MERGE")
                && triple[1] == "INTO"
                && matches!(triple[2], "TEMP" | "TEMPORARY" | "PG_TEMP")
        });
        sets || selects_into_temporary || words.iter().any(|word| SESSION_FUNCTIONS.contains(word))
    })
}

/// Whether the words after `CREATE` make a temporary object. `TEMP` can also be an ordinary name.
fn creates_temporary(words: &[&str]) -> bool {
    /// `TABLE IF NOT EXISTS pg_temp.t` has the schema in the fifth place.
    const SCHEMA_WITHIN: usize = 6;
    let kind = words
        .iter()
        .find(|word| !matches!(**word, "OR" | "REPLACE" | "LOCAL" | "GLOBAL"));
    matches!(kind, Some(&("TEMP" | "TEMPORARY")))
        || words
            .iter()
            .take(SCHEMA_WITHIN)
            .any(|word| *word == "PG_TEMP")
}

/// The words in the body of a `DO` statement, with a `;` in front of every statement of it.
fn do_block(sql: &str) -> Option<Vec<Word>> {
    if first_keyword(sql)? != "DO" {
        return None;
    }
    let bytes = sql.as_bytes();
    let start = (0..bytes.len()).find(|at| matches!(bytes[*at], b'$' | b'\''))?;
    let quote = postgres_dollar_quote(&bytes[start..]);
    let len = quote.map_or(sql.len() - start, |quote| quote.len);
    let body = sql[start..start + len].trim_matches(['$', '\'']);
    let mut block = words(body);
    for word in &mut block {
        if matches!(word.text.as_str(), "BEGIN" | "THEN" | "ELSE" | "LOOP") {
            word.text = ";".to_string();
        }
    }
    Some(block)
}

/// An unquoted word, or the `;` between two statements.
#[derive(Debug, PartialEq, Eq)]
struct Word {
    /// In upper case.
    text: String,
    /// How many parentheses are open around it.
    depth: usize,
}

/// The unquoted words of `sql`, without comments.
///
/// Reads a backslash the way PostgreSQL does by default: only `E'...'` strings use it as an escape.
fn words(sql: &str) -> Vec<Word> {
    let bytes = sql.as_bytes();
    let mut words = Vec::new();
    let mut depth = 0usize;
    let mut index = skip_sql_trivia(bytes, 0);
    while index < bytes.len() {
        let rest = &bytes[index..];
        if let Some(word) = postgres_word(rest) {
            let text = sql[index..index + word.len].to_ascii_uppercase();
            index += word.len;
            if text == "E" && bytes.get(index) == Some(&b'\'') {
                index = skip_quoted(bytes, index, true);
            } else {
                words.push(Word { text, depth });
            }
        } else if let Some(quote) = postgres_dollar_quote(rest) {
            index += quote.len;
        } else {
            match rest[0] {
                b'\'' | b'"' => index = skip_quoted(bytes, index, false),
                byte => {
                    match byte {
                        b'(' => depth += 1,
                        b')' => depth = depth.saturating_sub(1),
                        b';' => {
                            depth = 0;
                            words.push(Word {
                                text: ";".to_string(),
                                depth,
                            });
                        }
                        _ => {}
                    }
                    index += 1;
                }
            }
        }
        index = skip_sql_trivia(bytes, index);
    }
    words
}

/// The end of the quoted token at `start`.
///
/// A doubled quote needs no special care: it ends one token and starts the next.
fn skip_quoted(bytes: &[u8], start: usize, has_escapes: bool) -> usize {
    let quote = bytes[start];
    let mut index = start + 1;
    while index < bytes.len() {
        if has_escapes && bytes[index] == b'\\' {
            index += 1;
        } else if bytes[index] == quote {
            return index + 1;
        }
        index += 1;
    }
    bytes.len()
}

/// The first keyword of `sql`, ignoring leading whitespace and comments.
fn first_keyword(sql: &str) -> Option<String> {
    leading_keywords(sql, 1).pop()
}

/// Up to `limit` words at the start of `sql`, in upper case and without the comments between them.
fn leading_keywords(sql: &str, limit: usize) -> Vec<String> {
    let bytes = sql.as_bytes();
    let mut words = Vec::new();
    let mut index = skip_sql_trivia(bytes, 0);
    while words.len() < limit
        && let Some(word) = postgres_word(&bytes[index..])
    {
        words.push(sql[index..index + word.len].to_ascii_uppercase());
        index = skip_sql_trivia(bytes, index + word.len);
    }
    words
}

fn skip_sql_trivia(bytes: &[u8], mut index: usize) -> usize {
    loop {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if bytes.get(index) == Some(&b'-') && bytes.get(index + 1) == Some(&b'-') {
            index += 2;
            while index < bytes.len() && !matches!(bytes[index], b'\n' | b'\r') {
                index += 1;
            }
            continue;
        }
        if bytes.get(index) == Some(&b'/') && bytes.get(index + 1) == Some(&b'*') {
            index = skip_block_comment(bytes, index);
            continue;
        }
        return index;
    }
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 2;
    let mut depth = 1usize;
    while index < bytes.len() {
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return index;
            }
        } else {
            index += 1;
        }
    }
    bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_limit_accepts_single_read_only_statements() {
        for sql in [
            "SELECT * FROM users",
            "  -- leading comment\nSELECT 1",
            "/* leading */ WITH recent AS (SELECT 1) SELECT * FROM recent",
            "TABLE users",
            "VALUES (1), (2)",
            "SELECT 1;",
            "SELECT ';' AS separator",
            "SELECT $$a;b$$ AS body",
            "SELECT 1 /* ; */",
        ] {
            assert!(can_use_portal_limit(sql, 500), "{sql:?}");
        }
        for sql in ["(SELECT 1)", "( /* a */ (select 1) union (select 2))"] {
            assert!(can_use_portal_limit(sql, 500), "{sql:?}");
        }
    }

    #[test]
    fn portal_limit_rejects_writes_multi_statements_and_zero_limit() {
        assert!(!can_use_portal_limit("SELECT * FROM users", 0));
        assert!(!can_use_portal_limit("SELECT 1; SELECT 2", 500));
        assert!(!can_use_portal_limit("SELECT 1; -- comment\nSELECT 2", 500));
        assert!(!can_use_portal_limit(
            "INSERT INTO users (name) VALUES ('a') RETURNING id",
            500
        ));
        assert!(!can_use_portal_limit(
            "UPDATE users SET active = true RETURNING id",
            500
        ));
        assert!(!can_use_portal_limit("DELETE FROM users", 500));
        assert!(!can_use_portal_limit("CREATE TABLE t (id int)", 500));
        assert!(!can_use_portal_limit("SELECT 1 FOR UPDATE", 500));
        assert!(!can_use_portal_limit("-- only a comment", 500));
        assert!(!can_use_portal_limit("", 500));
    }

    #[test]
    fn recognizes_the_end_of_a_transaction() {
        use TransactionEnd::*;
        for (sql, expected) in [
            ("COMMIT", Some(Commit)),
            ("commit work;", Some(Commit)),
            ("-- done\nEND TRANSACTION AND NO CHAIN", Some(Commit)),
            ("COMMIT AND CHAIN", Some(CommitAndChain)),
            ("PREPARE TRANSACTION 'x'", Some(Commit)),
            ("ROLLBACK;", Some(Rollback)),
            ("ABORT /* it */ WORK", Some(Rollback)),
            // These leave a transaction open, or need none.
            ("ROLLBACK AND CHAIN", None),
            ("ROLLBACK TO SAVEPOINT a", None),
            ("ROLLBACK WORK TO a", None),
            ("COMMIT PREPARED 'x'", None),
            ("ROLLBACK PREPARED 'x'", None),
            ("PREPARE plan AS SELECT 1", None),
            ("BEGIN", None),
            ("SELECT 1", None),
            ("", None),
        ] {
            assert_eq!(transaction_end(sql), expected, "{sql:?}");
        }
    }

    #[test]
    fn recognizes_reads_the_guard_cannot_judge() {
        for (sql, reads, limited) in [
            (r"SELECT * FROM t WHERE v ~ '\d';", true, true),
            (
                r"SELECT * FROM t WHERE v = E'it\'s; INSERT INTO'",
                false,
                false,
            ),
            (
                r"SELECT * FROM t WHERE v = E'it\'s INSERT INTO'",
                true,
                true,
            ),
            ("SELECT doc #>> '{a}' FROM t", true, true),
            (
                "SELECT copy, \"insert\", 'delete' FROM t -- update",
                true,
                true,
            ),
            ("EXPLAIN ANALYZE SELECT 1", true, true),
            ("SELECT * FROM t FOR NO KEY UPDATE", true, false),
            ("SELECT * FROM t FOR UPDATE", true, false),
            ("SELECT * INTO u FROM t", false, false),
            (
                "WITH s AS (SELECT key FROM u GROUP BY key) UPDATE t SET v = 1 FROM s",
                false,
                false,
            ),
            (
                "WITH d AS (UPDATE t SET a = 1 RETURNING a) SELECT * FROM d",
                false,
                false,
            ),
            ("EXPLAIN ANALYZE DELETE FROM t", false, false),
            ("SELECT PG_EXPORT_SNAPSHOT()", false, false),
            (r"SELECT '\'; DELETE FROM t", false, false),
            ("CREATE VIEW v AS SELECT 1", false, false),
        ] {
            assert_eq!(Shape::of(sql, false).reads, reads, "{sql:?}");
            assert_eq!(can_use_portal_limit(sql, 500), limited, "{sql:?}");
        }
    }

    #[test]
    fn recognizes_a_copy_over_the_connection() {
        for (sql, expected) in [
            ("COPY t FROM STDIN", true),
            ("copy t (a, b) from stdin with (format csv)", true),
            ("COPY (SELECT 1) TO STDOUT;", true),
            ("SELECT 1; /* now */ COPY t TO stdout", true),
            (r"SELECT E'\''; COPY t TO STDOUT", true),
            (r"SELECT '\'; COPY t TO STDOUT", true),
            ("COPY t TO '/tmp/stdout'", false),
            ("COPY t FROM PROGRAM 'cat stdin'", false),
            ("COPY stdin FROM '/tmp/t'", false),
            ("COPY (SELECT a FROM stdin) TO '/tmp/t'", false),
            ("SELECT 'x; COPY t TO STDOUT'", false),
            ("SELECT copy FROM stdin", false),
        ] {
            assert_eq!(copies_over_connection(&words(sql)), expected, "{sql:?}");
        }
    }

    #[test]
    fn recognizes_what_a_new_connection_would_not_have() {
        for (sql, expected) in [
            ("SET search_path = s", true),
            ("SELECT 1; set role admin", true),
            ("SELECT set_config('search_path', 's', false)", true),
            ("CREATE TEMP TABLE t (a int)", true),
            ("CREATE OR REPLACE LOCAL TEMPORARY VIEW v AS SELECT 1", true),
            ("SELECT * INTO TEMP TABLE t FROM u", true),
            ("SET LOCAL search_path = s", false),
            ("SET TRANSACTION READ ONLY", false),
            ("UPDATE t SET a = 1", false),
            ("SELECT temp FROM weather", false),
            ("CREATE TABLE weather (city text, temp int)", false),
            ("SELECT 'SET x = 1; SET y = 2'", false),
            ("CREATE TABLE IF NOT EXISTS pg_temp.t (a int)", true),
            ("WITH a AS (SELECT 1) SELECT * INTO pg_temp.t FROM a", true),
            ("CREATE TABLE weather (temp int)", false),
            ("INSERT INTO temp SELECT 1", false),
            ("SELECT pg_try_advisory_lock(1)", true),
            ("SELECT pg_advisory_xact_lock(1)", false),
            // The body of a block runs in the session as well.
            ("DO $$ BEGIN CREATE TEMP TABLE t (a int); END $$", true),
            (
                "DO $x$ BEGIN IF true THEN SET search_path = s; END IF; END $x$",
                true,
            ),
            (
                "DO 'BEGIN PERFORM set_config(''search_path'', ''s'', false); END'",
                true,
            ),
            (
                "DO $$ BEGIN UPDATE t SET a = 1; SET LOCAL x = 1; END $$",
                false,
            ),
            (
                "CREATE FUNCTION f() RETURNS void LANGUAGE sql AS $$ SET a = 1 $$",
                false,
            ),
        ] {
            assert_eq!(Shape::of(sql, false).changes_settings, expected, "{sql:?}");
        }
    }

    #[test]
    fn recognizes_deallocate_all() {
        for sql in ["DEALLOCATE ALL;", "deallocate prepare /* it */ all"] {
            assert!(is_deallocate_all(sql), "{sql:?}");
        }
        for sql in [
            "DEALLOCATE a",
            "DEALLOCATE \"ALL\"",
            "DEALLOCATE all1",
            "DEALLOCATE ALL$",
            "DEALLOCATE allé",
            "DEALLOCATE ALL; SELECT 1",
            r"DEALLOCATE ALL; SELECT 'C:\x'",
            "DEALLOCATE ALL /* open",
            "DEALLOCATE",
            "SELECT 1",
        ] {
            assert!(!is_deallocate_all(sql), "{sql:?}");
        }
    }

    #[test]
    fn recognizes_discard_all() {
        assert!(is_discard_all("discard /* it */ all;"));
        for sql in ["DISCARD PLANS", "DISCARD ALL1", "DISCARD", "SELECT 1", ""] {
            assert!(!is_discard_all(sql), "{sql:?}");
        }
    }

    #[test]
    fn only_a_text_that_is_certainly_one_statement_ends_the_transaction() {
        assert_eq!(
            Shape::of("ROLLBACK", false).ends,
            Some(TransactionEnd::Rollback)
        );
        for sql in [
            "ROLLBACK; DELETE FROM t",
            r"ROLLBACK; INSERT INTO t VALUES ('C:\')",
        ] {
            assert_eq!(Shape::of(sql, false).ends, None, "{sql:?}");
        }
    }
}
