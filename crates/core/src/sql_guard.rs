//! Best-effort SQL read-only guard.
//!
//! This is a defense-in-depth check for the UI layer, not a SQL parser. It strips comments and
//! string literals, splits the input into statements, verifies that every statement starts with a
//! read-only keyword and that no write/DDL/transaction keyword appears as a standalone token.
//!
//! Two dialects are supported: PostgreSQL and T-SQL. The T-SQL path additionally splits scripts
//! on `GO` batch separators and restricts `SET` to session options that cannot weaken read-only
//! execution.
//!
//! Providers must still enforce read-only mode at the protocol level (for example by opening
//! read-only transactions), because every string based guard can be bypassed by creative SQL.

use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::plan::ExplainMode;
use crate::provider::QueryRequest;
use crate::sql_lex;

/// SQL dialect whose read-only rules the guard applies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    /// PostgreSQL.
    #[default]
    Postgres,
    /// Microsoft SQL Server (T-SQL).
    TSql,
}

/// Keywords that may start a read-only PostgreSQL statement.
///
/// `SET` is intentionally absent: `SET default_transaction_read_only = off`, `SET ROLE` and
/// `SET SESSION AUTHORIZATION` all change session state and can weaken the read-only guarantee.
const POSTGRES_ALLOWED_PREFIXES: &[&str] = &[
    "SELECT", "WITH", "SHOW", "EXPLAIN", "VALUES", "TABLE", "DESCRIBE", "DESC",
];

/// Keywords that may start a read-only T-SQL statement.
///
/// `SET` is accepted only for the session options listed in [`TSQL_SAFE_SET_OPTIONS`].
const TSQL_ALLOWED_PREFIXES: &[&str] = &["SELECT", "WITH", "DECLARE", "SET", "PRINT"];

/// Keywords that must never appear as standalone tokens in a read-only PostgreSQL statement.
const POSTGRES_FORBIDDEN_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "EXEC",
    "EXECUTE",
    "CALL",
    "COPY",
    "INTO",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "VACUUM",
    "REINDEX",
    "LOCK",
    "UPSERT",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    // The function form of `SET`. With NULL it switches off the read-only transaction on
    // PostgreSQL 14.
    SET_CONFIG,
];

/// Token of the function `set_config`, however it is quoted.
const SET_CONFIG: &str = "SET_CONFIG";

/// Keywords that must never appear as standalone tokens in a read-only T-SQL statement.
///
/// `INTO` rejects `SELECT ... INTO`, which materializes a new table. The procedural entries block
/// access paths that leave the current database (`EXEC`, `OPENQUERY`, `OPENROWSET`,
/// `OPENDATASOURCE`), server administration (`DBCC`, `BACKUP`, `RESTORE`) and explicit
/// transaction control. `sp_*`/`xp_*` procedures are rejected separately by prefix.
const TSQL_FORBIDDEN_KEYWORDS: &[&str] = &[
    "INTO",
    "EXEC",
    "EXECUTE",
    "MERGE",
    "OPENQUERY",
    "OPENROWSET",
    "OPENDATASOURCE",
    "BULK",
    "DBCC",
    "BACKUP",
    "RESTORE",
    "USE",
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE",
    "ALTER",
    "DROP",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "CALL",
    "COPY",
    "UPSERT",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "VACUUM",
    "REINDEX",
    "LOCK",
    "KILL",
    "SHUTDOWN",
    "RECONFIGURE",
    "WAITFOR",
    "DENY",
    "WRITETEXT",
    "UPDATETEXT",
    "ENABLE",
    "DISABLE",
    "SETUSER",
    "REVERT",
    "CHECKPOINT",
    // Blocks `NEXT VALUE FOR`, which advances a sequence.
    "NEXT",
    // Starts `ADD SENSITIVITY CLASSIFICATION` and `ADD SIGNATURE`.
    "ADD",
];

/// T-SQL `SET` options that only affect parsing, formatting or diagnostics for the session.
const TSQL_SAFE_SET_OPTIONS: &[&str] = &[
    "NOCOUNT",
    "LANGUAGE",
    "DATEFORMAT",
    "QUOTED_IDENTIFIER",
    "ARITHABORT",
];

/// Prefixes for the `SET ANSI_*` family of session options.
const TSQL_SAFE_SET_PREFIXES: &[&str] = &["ANSI_"];

/// Statement prefixes allowed in writable T-SQL actual execution-plan mode.
const TSQL_EXPLAIN_ALLOWED_PREFIXES: &[&str] = &[
    "SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "DECLARE", "SET",
];

/// Keywords rejected in writable T-SQL actual execution-plan mode.
const TSQL_EXPLAIN_FORBIDDEN_KEYWORDS: &[&str] = &[
    "COMMIT",
    "ROLLBACK",
    "SAVE",
    "SAVEPOINT",
    "BEGIN",
    "EXEC",
    "EXECUTE",
    "OPENQUERY",
    "OPENROWSET",
    "OPENDATASOURCE",
    "XACT_ABORT",
    "IMPLICIT_TRANSACTIONS",
    "SHUTDOWN",
    "KILL",
    "BACKUP",
    "RESTORE",
    "RECONFIGURE",
    "DBCC",
    "CREATE",
    "ALTER",
    "DROP",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "USE",
    "BULK",
    "WAITFOR",
    "DENY",
    "CHECKPOINT",
    "WRITETEXT",
    "UPDATETEXT",
    "SETUSER",
    "REVERT",
];

/// Tokens that control SQL Server plan collection itself.
const TSQL_SHOWPLAN_TOKENS: &[&str] = &[
    "SHOWPLAN_ALL",
    "SHOWPLAN_TEXT",
    "SHOWPLAN_XML",
    "STATISTICS",
];

/// Resolves the effective read-only mode for `request` and rejects write statements when it is
/// active, applying the PostgreSQL rules.
///
/// Providers call this before any network I/O so a read-only violation never reaches the server.
/// Returns the effective read-only flag so callers can select the matching execution path.
pub fn enforce(request: &QueryRequest, provider_read_only: bool) -> CoreResult<bool> {
    enforce_dialect(request, provider_read_only, Dialect::Postgres)
}

/// Resolves the effective read-only mode for `request` and rejects write statements when it is
/// active, applying the rules of `dialect`.
pub fn enforce_dialect(
    request: &QueryRequest,
    session_read_only: bool,
    dialect: Dialect,
) -> CoreResult<bool> {
    let read_only = request.effective_read_only(session_read_only);
    if read_only {
        ensure_read_only_dialect(&request.sql, dialect)?;
    }
    Ok(read_only)
}

/// Ensures `sql` only contains read-only PostgreSQL statements.
///
/// Empty, whitespace-only and comment-only input is accepted.
pub fn ensure_read_only(sql: &str) -> CoreResult<()> {
    ensure_read_only_dialect(sql, Dialect::Postgres)
}

/// Whether `sql` contains only read-only statements for `dialect`.
///
/// Empty, whitespace-only and comment-only input is accepted as read-only.
pub fn is_read_only_dialect(sql: &str, dialect: Dialect) -> bool {
    ensure_read_only_dialect(sql, dialect).is_ok()
}

/// Ensures `sql` only contains read-only statements for `dialect`.
///
/// Empty, whitespace-only and comment-only input is accepted. In T-SQL the script is first split
/// into `GO` batches so each batch is validated on its own.
pub fn ensure_read_only_dialect(sql: &str, dialect: Dialect) -> CoreResult<()> {
    let check = |sql: &str| {
        let cleaned = strip_literals_and_comments(sql, dialect, true)?;
        check_script(&cleaned, dialect)
    };
    match dialect {
        Dialect::Postgres => check(sql),
        // Split the text as it was written, because that is what the provider does. Without its
        // comments, a line such as `*/ GO` would look like a separator only here.
        Dialect::TSql => split_batches(sql).into_iter().try_for_each(check),
    }
}

/// Validates that `sql` can be wrapped in an execution-plan request for `dialect`.
///
/// The provider adds the server-specific explain syntax, so the SQL must not already contain a
/// leading `EXPLAIN` (PostgreSQL) or session-level `SHOWPLAN` / `STATISTICS` options (T-SQL).
/// Actual execution plans on read-only connections must satisfy the read-only guard; writable
/// T-SQL actual plans also reject batch separators and statements that can escape the intended
/// single-statement execution context.
pub fn ensure_explainable(
    sql: &str,
    mode: ExplainMode,
    read_only: bool,
    dialect: Dialect,
) -> CoreResult<()> {
    if sql.trim().is_empty() {
        return Err(CoreError::Query("SQL is empty".into()));
    }

    if first_keyword_ignoring_comments(sql).as_deref() == Some("EXPLAIN") {
        return Err(CoreError::Query(
            "Remove the leading EXPLAIN keyword; Infradeck adds it automatically.".into(),
        ));
    }

    if mode == ExplainMode::Actual && read_only {
        ensure_read_only_dialect(sql, dialect)?;
    }

    match dialect {
        Dialect::Postgres => Ok(()),
        Dialect::TSql => {
            if has_go_separator_line(sql) {
                return Err(CoreError::Query(
                    "T-SQL execution plans must be a single batch without GO batch separators"
                        .into(),
                ));
            }

            let strict_scan = mode == ExplainMode::Actual && read_only;
            let cleaned = strip_literals_and_comments(sql, Dialect::TSql, strict_scan)?;
            let tokens = tokenize(&cleaned);
            if tokens
                .iter()
                .any(|token| TSQL_SHOWPLAN_TOKENS.contains(&token.as_str()))
            {
                return Err(CoreError::Query(
                    "Remove SET SHOWPLAN_* and SET STATISTICS from the SQL; Infradeck manages \
                     showplan collection automatically"
                        .into(),
                ));
            }

            for statement in cleaned.split(';') {
                let statement_tokens = tokenize(statement);
                let Some(first) = statement_tokens.first() else {
                    continue;
                };
                if first == "__QIDENT__" {
                    return Err(CoreError::Query(
                        "Statements starting with a quoted identifier are not allowed in T-SQL \
                         execution plan mode"
                            .into(),
                    ));
                }
                if mode == ExplainMode::Actual && !read_only {
                    if !TSQL_EXPLAIN_ALLOWED_PREFIXES.contains(&first.as_str()) {
                        return Err(CoreError::Query(format!(
                            "Statement starting with `{first}` is not allowed in T-SQL actual \
                             execution plan mode"
                        )));
                    }
                    if statement_tokens.windows(3).any(|window| {
                        window[0] == "NEXT" && window[1] == "VALUE" && window[2] == "FOR"
                    }) {
                        return Err(CoreError::Query(
                            "Sequence `NEXT VALUE FOR` is not allowed in T-SQL actual execution \
                             plan mode"
                                .into(),
                        ));
                    }
                    if let Some(token) = statement_tokens.iter().find(|token| {
                        TSQL_EXPLAIN_FORBIDDEN_KEYWORDS.contains(&token.as_str())
                            || token.starts_with("SP_")
                            || token.starts_with("XP_")
                    }) {
                        return Err(CoreError::Query(format!(
                            "Keyword `{token}` is not allowed in T-SQL actual execution plan mode"
                        )));
                    }
                }
            }

            Ok(())
        }
    }
}

/// Returns the first SQL keyword ignoring leading whitespace and comments.
fn first_keyword_ignoring_comments(sql: &str) -> Option<String> {
    let chars: Vec<char> = sql.chars().collect();
    let mut index = 0usize;
    loop {
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if index + 1 < chars.len() && chars[index] == '-' && chars[index + 1] == '-' {
            index += 2;
            while index < chars.len() && chars[index] != '\n' && chars[index] != '\r' {
                index += 1;
            }
            continue;
        }
        if index + 1 < chars.len() && chars[index] == '/' && chars[index + 1] == '*' {
            index += 2;
            let mut depth = 1usize;
            while index < chars.len() && depth > 0 {
                if index + 1 < chars.len() && chars[index] == '/' && chars[index + 1] == '*' {
                    depth += 1;
                    index += 2;
                } else if index + 1 < chars.len() && chars[index] == '*' && chars[index + 1] == '/'
                {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            continue;
        }
        break;
    }

    let start = index;
    while index < chars.len()
        && (chars[index].is_alphanumeric() || chars[index] == '_' || chars[index] == '$')
    {
        index += 1;
    }
    (index > start).then(|| {
        chars[start..index]
            .iter()
            .collect::<String>()
            .to_ascii_uppercase()
    })
}

/// Whether the script contains a standalone `GO` batch separator line outside literals/comments.
fn has_go_separator_line(sql: &str) -> bool {
    let mut state = ScanState::default();
    sql.split_inclusive('\n')
        .any(|line| scan_go_line(line, &mut state).is_some())
}

/// Splits a T-SQL script on `GO` batch separators.
///
/// Returns the text of the batches that [`go_batches`] finds.
pub fn split_batches(sql: &str) -> Vec<&str> {
    go_batches(sql)
        .into_iter()
        .map(|batch| &sql[batch.range])
        .collect()
}

/// One batch of a T-SQL script, as found by [`go_batches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBatch {
    /// Where the batch is in the script, without surrounding whitespace.
    pub range: Range<usize>,
    /// Digits on the `GO <count>` line that ends the batch, which may exceed any integer type.
    pub count: Option<String>,
}

/// Finds the batches of a T-SQL script, leaving out empty ones.
///
/// A separator is a line whose trimmed content is `GO` or `GO <count>`, case-insensitively, next to
/// nothing but comments that begin and end on that line. A line that opens, continues or closes a
/// string, a quoted or `[...]` name or a `/* ... */` comment belongs to that construct and never
/// separates: cutting there would turn quoted text into statements.
///
/// This is the only definition of a separator. The read-only guard, the console and the provider
/// all use it, so what was checked is what is sent.
pub fn go_batches(sql: &str) -> Vec<GoBatch> {
    let mut batches = Vec::new();
    let mut state = ScanState::default();
    let mut batch_start = 0;
    let mut line_start = 0;

    for line in sql.split_inclusive('\n') {
        let line_end = line_start + line.len();
        if let Some(count) = scan_go_line(line, &mut state) {
            push_batch(&mut batches, sql, batch_start..line_start, count);
            batch_start = line_end;
        }
        line_start = line_end;
    }

    push_batch(&mut batches, sql, batch_start..sql.len(), None);
    batches
}

/// Validates every `;` separated statement in `cleaned`.
fn check_script(cleaned: &str, dialect: Dialect) -> CoreResult<()> {
    for statement in cleaned.split(';') {
        let tokens = tokenize(statement);
        let Some(first) = tokens.first() else {
            // Empty statement (for example a trailing or doubled semicolon).
            continue;
        };

        let allowed = match dialect {
            Dialect::Postgres => POSTGRES_ALLOWED_PREFIXES,
            Dialect::TSql => TSQL_ALLOWED_PREFIXES,
        };
        if !allowed.contains(&first.as_str()) {
            return Err(CoreError::ReadOnlyViolation(
                "statement is not read-only".into(),
            ));
        }

        match dialect {
            Dialect::Postgres => check_postgres_statement(&tokens)?,
            Dialect::TSql => check_tsql_statement(&tokens)?,
        }
    }

    Ok(())
}

/// Applies the PostgreSQL-specific token rules.
fn check_postgres_statement(tokens: &[String]) -> CoreResult<()> {
    let Some(first) = tokens.first() else {
        return Ok(());
    };

    // EXPLAIN ANALYZE actually executes the statement, so it is never read-only safe. Some
    // clients/spellings use the British "ANALYSE".
    if first == "EXPLAIN"
        && tokens
            .iter()
            .any(|token| token == "ANALYZE" || token == "ANALYSE")
    {
        return Err(CoreError::ReadOnlyViolation(
            "statement is not read-only".into(),
        ));
    }

    // Row-locking clauses (`FOR UPDATE`, `FOR SHARE`, `FOR NO KEY UPDATE`, `FOR KEY SHARE`) take
    // locks and are not read-only safe.
    if has_row_lock(tokens) {
        return Err(CoreError::ReadOnlyViolation(
            "statement is not read-only".into(),
        ));
    }

    if tokens
        .iter()
        .any(|token| POSTGRES_FORBIDDEN_KEYWORDS.contains(&token.as_str()))
    {
        return Err(CoreError::ReadOnlyViolation(
            "statement is not read-only".into(),
        ));
    }

    Ok(())
}

/// Applies the T-SQL-specific token rules.
fn check_tsql_statement(tokens: &[String]) -> CoreResult<()> {
    // T-SQL does not require semicolons, so a `SET` can follow another statement in the same token
    // stream. Every occurrence must be a safe option; `SELECT 1 SET NOCOUNT ON` is fine while
    // `SELECT 1 SET IMPLICIT_TRANSACTIONS ON` must be rejected.
    for (index, token) in tokens.iter().enumerate() {
        if token == "SET" && !tsql_set_is_safe(&tokens[index..]) {
            return Err(CoreError::ReadOnlyViolation(
                "statement is not read-only".into(),
            ));
        }
    }

    // `END` and `CONVERSATION` are fine alone: one closes a `CASE`, the other can be a table.
    let changes_conversation = tokens
        .windows(2)
        .any(|pair| matches!(pair[0].as_str(), "END" | "MOVE") && pair[1] == "CONVERSATION");
    if changes_conversation
        || tokens.iter().any(|token| {
            token.starts_with("SP_")
                || token.starts_with("XP_")
                || TSQL_FORBIDDEN_KEYWORDS.contains(&token.as_str())
        })
    {
        return Err(not_read_only());
    }

    Ok(())
}

/// Whether a `SET` statement only touches safe session options.
///
/// `tokens` starts at the `SET` keyword, which may follow another statement without a semicolon.
fn tsql_set_is_safe(tokens: &[String]) -> bool {
    if tokens.len() < 3 {
        return false;
    }

    let option = tokens[1].as_str();
    if option == "TRANSACTION" {
        return tokens.get(2).is_some_and(|token| token == "ISOLATION")
            && tokens.get(3).is_some_and(|token| token == "LEVEL");
    }

    let is_safe = |option: &str| {
        TSQL_SAFE_SET_OPTIONS.contains(&option)
            || TSQL_SAFE_SET_PREFIXES
                .iter()
                .any(|prefix| option.starts_with(prefix))
                // Turns on `IMPLICIT_TRANSACTIONS` as well.
                && option != "ANSI_DEFAULTS"
    };
    // `SET ANSI_NULLS, NOEXEC ON` switches several options at once.
    let takes_value = matches!(option, "LANGUAGE" | "DATEFORMAT");
    is_safe(option)
        && (takes_value
            || tokens[1..]
                .iter()
                .take_while(|token| !matches!(token.as_str(), "ON" | "OFF"))
                .all(|option| is_safe(option)))
}

/// Detects `FOR UPDATE`/`FOR SHARE`/`FOR NO KEY UPDATE`/`FOR KEY SHARE` locking clauses.
fn has_row_lock(tokens: &[String]) -> bool {
    tokens.windows(2).any(|pair| {
        pair[0] == "FOR" && matches!(pair[1].as_str(), "UPDATE" | "SHARE" | "NO" | "KEY")
    })
}

/// Quote/comment state carried across lines while scanning for `GO` separators.
///
/// The default is the state outside every string, quoted name and block comment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ScanState {
    /// Delimiter that ends the open string or quoted name.
    quoted_until: Option<char>,
    /// Number of open block comments.
    block_depth: usize,
}

/// Moves `state` over `line` and returns the count when the line is a `GO` separator.
///
/// The outer `Option` tells whether it is one, the inner one whether it has a count.
fn scan_go_line(line: &str, state: &mut ScanState) -> Option<Option<String>> {
    let outside = ScanState::default();
    let starts_outside = *state == outside;
    let sanitized = sanitize_line(line, state);
    if !starts_outside || *state != outside {
        return None;
    }

    let mut parts = sanitized.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("GO") {
        return None;
    }
    let count = parts.next();
    let is_separator = parts.next().is_none()
        && count.is_none_or(|count| count.bytes().all(|byte| byte.is_ascii_digit()));
    is_separator.then(|| count.map(str::to_string))
}

/// Blanks the literals and comments in `line`, carrying `state` across lines.
///
/// The returned text keeps the line's length (in characters) so callers can still reason about
/// positions. Comments become spaces, like the server reads them. Strings and quoted names keep
/// their delimiters, because they are text of their own that no separator line can contain.
fn sanitize_line(line: &str, state: &mut ScanState) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();

    while let Some(current) = chars.next() {
        if state.block_depth > 0 {
            if current == '/' && chars.peek() == Some(&'*') {
                chars.next();
                state.block_depth += 1;
                out.push_str("  ");
            } else if current == '*' && chars.peek() == Some(&'/') {
                chars.next();
                state.block_depth -= 1;
                out.push_str("  ");
            } else {
                out.push(' ');
            }
            continue;
        }

        if let Some(end) = state.quoted_until {
            if current != end {
                out.push(' ');
            } else if chars.next_if_eq(&end).is_some() {
                // A doubled delimiter stands for itself and does not end the text.
                out.push_str("  ");
            } else {
                state.quoted_until = None;
                out.push(end);
            }
            continue;
        }

        match current {
            '[' | '\'' | '"' => {
                state.quoted_until = Some(if current == '[' { ']' } else { current });
                out.push(current);
            }
            '-' if chars.peek() == Some(&'-') => {
                chars.next();
                out.push_str("  ");
                while let Some(ch) = chars.peek().copied() {
                    if ch == '\r' || ch == '\n' {
                        break;
                    }
                    chars.next();
                    out.push(' ');
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                state.block_depth = 1;
                out.push_str("  ");
            }
            _ => out.push(current),
        }
    }

    out
}

/// Adds the batch at `range` of `sql` unless it is empty after trimming.
fn push_batch(batches: &mut Vec<GoBatch>, sql: &str, range: Range<usize>, count: Option<String>) {
    let text = &sql[range.clone()];
    let trimmed = text.trim_start();
    let start = range.end - trimmed.len();
    let len = trimmed.trim_end().len();
    if len > 0 {
        batches.push(GoBatch {
            range: start..start + len,
            count,
        });
    }
}

/// Removes line comments, block comments (including nested ones), single-quoted literals,
/// double-quoted literals/identifiers and dollar-quoted strings, replacing each with a single
/// space so tokens cannot merge.
///
/// In [`Dialect::TSql`] `[` ... `]` delimited identifiers are skipped as well (with `]]` as the
/// escaped closing bracket) and Postgres dollar-quoting is disabled, matching the quoting rules of
/// SQL Server. This keeps `[a--b]` from opening a comment and `[it's]` from opening a string.
/// Quoted T-SQL identifiers are replaced with a `__QIDENT__` placeholder token instead of blank
/// space so a bare procedure call such as `[dbo].[p]` is still visible as the first token of its
/// statement, while `[commit]` in column position stays an ordinary identifier to the guard.
///
/// The scanner is deliberately conservative. Constructs whose meaning differs between database
/// dialects (backslash escapes, `#` comments, backtick identifiers) are rejected instead of being
/// guessed at, so two different servers can never disagree about where a literal ends.
fn strip_literals_and_comments(sql: &str, dialect: Dialect, strict: bool) -> CoreResult<String> {
    let chars: Vec<char> = sql.chars().collect();
    let mut cleaned = String::with_capacity(sql.len());
    let mut i = 0;

    while i < chars.len() {
        // Consume a whole word at once. `$` is an identifier character, so `a$$` must not be read
        // as the start of a dollar quote that hides the statements after it.
        let rest = &chars[i..];
        let word_len = match dialect {
            Dialect::Postgres => match sql_lex::postgres_word(rest) {
                // Server versions disagree about where this word ends.
                Some(word) if word.ambiguous => return Err(not_read_only()),
                word => word.map(|word| word.len),
            },
            Dialect::TSql => sql_lex::tsql_word_len(rest),
        };
        if let Some(len) = word_len {
            let (word, behind) = rest.split_at(len);
            if strict && dialect == Dialect::TSql && word.contains(&'#') {
                // `#` starts a comment in MySQL. Writable actual plans may name `#temp` tables.
                return Err(not_read_only());
            }
            cleaned.extend(word);
            i += len;
            if sql_lex::number_len(word).is_some() {
                // The letters behind a number are a word of their own: `1DROP`.
                cleaned.push(' ');
                if let ['e' | 'E', behind @ ..] = behind {
                    // SQL Server may take `1e` for the number, so `1eDROP` can be `DROP` as well.
                    let letters = sql_lex::tsql_word_len(behind).unwrap_or(0);
                    cleaned.extend(&behind[..letters]);
                    cleaned.push(' ');
                }
            }
            continue;
        }

        match chars[i] {
            '-' if chars.get(i + 1) == Some(&'-') => {
                i += 2;
                while i < chars.len() && chars[i] != '\n' && chars[i] != '\r' {
                    i += 1;
                }
                let lone_return = chars.get(i) == Some(&'\r') && chars.get(i + 1) != Some(&'\n');
                if strict && dialect == Dialect::TSql && lone_return {
                    // Not documented whether this ends the comment for SQL Server. A quote behind
                    // it could hide the next line from this check only.
                    return Err(not_read_only());
                }
                cleaned.push(' ');
            }
            '/' if chars.get(i + 1) == Some(&'*') => {
                i += 2;
                let mut depth = 1usize;
                while i < chars.len() && depth > 0 {
                    if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if depth > 0 {
                    return Err(CoreError::ReadOnlyViolation(
                        "statement is not read-only".into(),
                    ));
                }
                cleaned.push(' ');
            }
            // T-SQL delimited identifier. Postgres has no such quoting, so the same scanner is
            // only applied to the T-SQL dialect.
            '[' if dialect == Dialect::TSql => {
                i += 1;
                loop {
                    let Some(&current) = chars.get(i) else {
                        // Unterminated identifier; refuse to guess what the server would do.
                        return Err(CoreError::ReadOnlyViolation(
                            "statement is not read-only".into(),
                        ));
                    };
                    if current == ']' {
                        if chars.get(i + 1) == Some(&']') {
                            // `]]` is an escaped closing bracket inside the identifier.
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                cleaned.push_str(" __QIDENT__ ");
            }
            '$' if dialect == Dialect::Postgres => {
                match sql_lex::postgres_dollar_quote(&chars[i..]) {
                    Some(quote) if quote.closed => {
                        cleaned.push(' ');
                        if calls_set_config(&chars[i..i + quote.len]) {
                            cleaned.push_str(&format!(" {SET_CONFIG} "));
                        }
                        i += quote.len;
                    }
                    // Unterminated dollar-quoted string; refuse to guess what the server would do
                    // with the rest of the input.
                    Some(_) => return Err(not_read_only()),
                    None => {
                        cleaned.push('$');
                        i += 1;
                    }
                }
            }
            quote @ ('\'' | '"') => {
                let single_quoted = quote == '\'';
                let start = i;
                i += 1;
                loop {
                    let Some(&current) = chars.get(i) else {
                        // Unterminated literal; refuse to guess what the server would do.
                        return Err(CoreError::ReadOnlyViolation(
                            "statement is not read-only".into(),
                        ));
                    };
                    if current == quote {
                        if chars.get(i + 1) == Some(&quote) {
                            // Doubled quote is an escaped quote inside the literal.
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else if single_quoted && current == '\\' {
                        if dialect == Dialect::TSql && !strict {
                            // T-SQL string literals do not use backslash escapes, so paths such
                            // as 'C:\temp' are scanned as ordinary text.
                            i += 1;
                        } else {
                            // Postgres `E'...'` strings and MySQL string literals treat backslashes
                            // as escapes while standard strings do not. Rejecting any backslash
                            // keeps quote pairing unambiguous across dialects.
                            return Err(CoreError::ReadOnlyViolation(
                                "statement is not read-only".into(),
                            ));
                        }
                    } else {
                        i += 1;
                    }
                }
                if dialect == Dialect::TSql && !single_quoted {
                    cleaned.push_str(" __QIDENT__ ");
                } else if dialect == Dialect::Postgres
                    && (if single_quoted {
                        matches!(chars[..start], [.., 'u' | 'U', '&'])
                            || calls_set_config(&chars[start..i])
                    } else {
                        may_name_set_config(&chars, start..i)
                    })
                {
                    cleaned.push_str(&format!(" {SET_CONFIG} "));
                } else {
                    cleaned.push(' ');
                }
            }
            // Backtick identifiers and `#` line comments are MySQL syntax. Postgres treats `#` as
            // an operator (XOR), so stripping it could hide statements from the guard. Reject both.
            // A `#` in T-SQL is part of a word and was handled above.
            '`' | '#' => return Err(not_read_only()),
            current => {
                cleaned.push(current);
                i += 1;
            }
        }
    }

    Ok(cleaned)
}

/// Whether the quoted PostgreSQL name at `span` is, or may be, `set_config`.
fn may_name_set_config(chars: &[char], span: Range<usize>) -> bool {
    // `U&"..."` can spell any name with escapes, and nobody needs that to read a table.
    let has_escapes = matches!(chars[..span.start], [.., 'u' | 'U', '&']);
    has_escapes || chars[span].iter().copied().eq("\"set_config\"".chars())
}

/// Whether a string is SQL that calls `set_config`. Functions such as `query_to_xml` run it.
///
/// This cannot find a text that is put together from pieces.
fn calls_set_config(chars: &[char]) -> bool {
    // `U&"..."` and `U&'...'` can spell the name with escapes.
    let has_escapes = chars.windows(3).enumerate().any(|(at, window)| {
        matches!(window, ['u' | 'U', '&', '"' | '\''])
            // The `u` in `menu&"x"` is the end of a longer name.
            && !chars[..at]
                .last()
                .is_some_and(|before| before.is_alphabetic() || *before == '_')
    });
    if has_escapes {
        return true;
    }
    // No SQL starts with the `%` of a `LIKE` pattern.
    if chars.get(1) == Some(&'%') {
        return false;
    }
    let name_len = SET_CONFIG.len();
    chars.windows(name_len).enumerate().any(|(at, window)| {
        let is_name = window
            .iter()
            .zip(SET_CONFIG.chars())
            .all(|(left, right)| left.eq_ignore_ascii_case(&right));
        // An argument list, or a comment in front of one.
        is_name
            && chars[at + name_len..]
                .iter()
                .find(|c| !c.is_whitespace() && **c != '"')
                .is_some_and(|next| matches!(next, '(' | '/' | '-'))
    })
}

fn not_read_only() -> CoreError {
    CoreError::ReadOnlyViolation("statement is not read-only".into())
}

/// Splits a cleaned statement into uppercase alphanumeric tokens.
fn tokenize(statement: &str) -> Vec<String> {
    statement
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .filter(|token| !token.is_empty())
        .map(|token| token.to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(sql: &str) {
        ensure_read_only(sql)
            .unwrap_or_else(|err| panic!("expected `{sql}` to be allowed, got {err:?}"));
    }

    fn blocked(sql: &str) {
        assert!(
            matches!(ensure_read_only(sql), Err(CoreError::ReadOnlyViolation(_))),
            "expected `{sql}` to be rejected"
        );
    }

    fn allowed_tsql(sql: &str) {
        ensure_read_only_dialect(sql, Dialect::TSql)
            .unwrap_or_else(|err| panic!("expected `{sql}` to be allowed, got {err:?}"));
    }

    fn blocked_tsql(sql: &str) {
        assert!(
            matches!(
                ensure_read_only_dialect(sql, Dialect::TSql),
                Err(CoreError::ReadOnlyViolation(_))
            ),
            "expected `{sql}` to be rejected"
        );
    }

    #[test]
    fn allows_empty_and_comment_only_input() {
        allowed("");
        allowed("   \n\t ");
        allowed(";");
        allowed(" ; ; ");
        allowed("-- just a comment");
        allowed("/* just a comment */");
        allowed("/* TODO */  -- later\n");
    }

    #[test]
    fn allows_simple_reads() {
        allowed("SELECT 1");
        allowed("select id, name from users where id = 1");
        allowed("SELECT * FROM users ORDER BY created_at DESC");
    }

    #[test]
    fn allows_cte_reads() {
        allowed("WITH x AS (SELECT 1) SELECT * FROM x");
        allowed("WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT n FROM t");
    }

    #[test]
    fn allows_explain_without_analyze() {
        allowed("EXPLAIN SELECT * FROM users");
        allowed("EXPLAIN (FORMAT JSON) SELECT 1");
        allowed("explain verbose select 1");
    }

    #[test]
    fn allows_metadata_statements() {
        allowed("SHOW search_path");
        allowed("VALUES (1), (2)");
        allowed("TABLE users");
        allowed("DESCRIBE users");
        allowed("DESC users");
    }

    #[test]
    fn blocks_set_statements() {
        blocked("SET search_path = public");
        blocked("SET statement_timeout = 0;");
        blocked("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY");
        blocked("SET default_transaction_read_only = off");
        blocked("SET ROLE admin");
        blocked("SET SESSION AUTHORIZATION admin");
    }

    #[test]
    fn blocks_the_function_form_of_set() {
        for name in [
            "set_config",
            "SET_CONFIG",
            "pg_catalog.set_config",
            r#""set_config""#,
            r#"pg_catalog . "set_config""#,
            r#"U&"\0073et_config""#,
            r#"u&"!0073et_config" UESCAPE '!' "#,
        ] {
            blocked(&format!(
                "SELECT {name}('transaction_read_only', NULL, true), setval('s', 5)"
            ));
        }
        allowed("SELECT current_setting('search_path')");
        allowed(r#"SELECT 'set_config', "my_set_config" FROM t"#);
        // Some functions run SQL that they get as a text.
        for text in [
            "'SELECT set_config(''transaction_read_only'', NULL, true)'",
            "$$SELECT pg_catalog.\"set_config\" ('transaction_read_only', NULL, true)$$",
            "$q$SELECT SET_CONFIG/* */('transaction_read_only', NULL, true)$q$",
        ] {
            blocked(&format!(
                "SELECT query_to_xml({text}, true, false, ''), setval('s', 5)"
            ));
        }
        // The name can be written with escapes, inside the text or in the text as a whole.
        for text in [
            r#"$$select U&"\0073et_config"('transaction_read_only', null, true)$$"#,
            r#"'select U&"!0073et_config" uescape ''!'' (''transaction_read_only'', null, true)'"#,
            r"U&'select !0073et_config(''transaction_read_only'', null, true)' UESCAPE '!'",
        ] {
            blocked(&format!("SELECT query_to_xml({text}, true, false, '')"));
        }
        allowed("SELECT query_to_xml('SELECT count(*) FROM t', false, true, '')");
        allowed("SELECT proname FROM pg_proc WHERE prosrc LIKE '%set_config%'");
        allowed("SELECT proname FROM pg_proc WHERE prosrc ILIKE '%set_config(%'");
        allowed(r#"SELECT 'Q&A "menu&"' FROM t"#);
        allowed(r#"SELECT a & "b" FROM t"#);
    }

    #[test]
    fn allows_write_keywords_inside_string_literals() {
        allowed("SELECT 'DROP TABLE users' AS s");
        allowed("SELECT * FROM t WHERE name = 'x; DELETE FROM t; DROP TABLE t'");
        allowed("SELECT 'it''s still fine'");
    }

    #[test]
    fn allows_write_keywords_inside_comments() {
        allowed("-- DELETE FROM users\nSELECT 1");
        allowed("/* INSERT INTO users VALUES (1) */ SELECT 1");
        allowed("SELECT 1 /* ; DROP TABLE users */");
        allowed("/* nested /* DROP TABLE users */ still a comment */ SELECT 1");
        allowed("SELECT 1 -- ; DROP TABLE users\n");
    }

    #[test]
    fn allows_write_keywords_inside_quoted_identifiers() {
        allowed("SELECT \"delete\" FROM t");
        allowed("SELECT t.\"update\" FROM t");
        allowed("SELECT \"a;b\" FROM t");
    }

    #[test]
    fn allows_leading_parenthesized_select() {
        allowed("(SELECT 1)");
    }

    #[test]
    fn allows_comment_separated_statements() {
        allowed("/* first */ SELECT 1 /* second */; /* third */ SELECT 2");
    }

    #[test]
    fn blocks_plain_writes() {
        blocked("INSERT INTO t VALUES (1)");
        blocked("insert into t values (1)");
        blocked("UPDATE t SET a = 1");
        blocked("DELETE FROM t");
        blocked("MERGE INTO t USING s ON t.id = s.id");
        blocked("REPLACE INTO t VALUES (1)");
        blocked("UPSERT INTO t VALUES (1)");
    }

    #[test]
    fn blocks_ddl() {
        blocked("DROP TABLE t");
        blocked("ALTER TABLE t ADD COLUMN c int");
        blocked("CREATE TABLE t (id int)");
        blocked("CREATE INDEX i ON t (id)");
        blocked("TRUNCATE t");
        blocked("GRANT SELECT ON t TO u");
        blocked("REVOKE SELECT ON t FROM u");
        blocked("ATTACH DATABASE 'x.db' AS x");
        blocked("DETACH DATABASE x");
        blocked("PRAGMA table_info(t)");
        blocked("REINDEX");
        blocked("VACUUM t");
        blocked("LOCK TABLE t");
    }

    #[test]
    fn blocks_procedural_and_transaction_statements() {
        blocked("EXEC sp_who");
        blocked("EXECUTE stmt");
        blocked("CALL refresh_stats()");
        blocked("COPY t FROM 'data.csv'");
        blocked("BEGIN");
        blocked("BEGIN; SELECT 1");
        blocked("COMMIT");
        blocked("ROLLBACK");
        blocked("SAVEPOINT a");
        blocked("DO $$ BEGIN DELETE FROM t; END $$");
    }

    #[test]
    fn blocks_select_into() {
        blocked("SELECT * INTO copy FROM t");
        blocked("SELECT * INTO OUTFILE '/tmp/x' FROM t");
    }

    #[test]
    fn blocks_data_modifying_ctes() {
        blocked("WITH cte AS (DELETE FROM t RETURNING *) SELECT * FROM cte");
        blocked("WITH cte AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM cte");
        blocked("WITH cte AS (UPDATE t SET a = 1 RETURNING *) SELECT * FROM cte");
    }

    #[test]
    fn blocks_explain_analyse_and_for_share() {
        blocked("EXPLAIN ANALYZE SELECT 1");
        blocked("EXPLAIN (ANALYZE, BUFFERS) SELECT 1");
        blocked("explain (analyze) select 1");
        blocked("EXPLAIN ANALYSE SELECT 1");
        blocked("explain (analyse) select 1");
        blocked("SELECT * FROM t FOR SHARE");
        blocked("SELECT * FROM t FOR KEY SHARE");
        blocked("SELECT * FROM t FOR NO KEY UPDATE");
        allowed("SELECT share, key FROM t");
    }

    #[test]
    fn blocks_postgres_dollar_quoted_bypasses() {
        // `$$'$$` used to desynchronize quote tracking; the DELETE is still seen and rejected.
        blocked("SELECT $$'$$; DELETE FROM t; SELECT $$'$$");
        blocked("SELECT $tag$'$tag$; DELETE FROM t; SELECT $tag$'$tag$");
        blocked("SELECT $$unterminated");
        blocked("SELECT $tag$ unterminated");
    }

    #[test]
    fn allows_read_only_dollar_quoted_literals() {
        allowed("SELECT $$DELETE FROM t$$");
        allowed("SELECT $tag$; INSERT INTO t; $tag$");
        allowed("SELECT $tag$ ; DROP TABLE t; $tag$");
        allowed("SELECT * FROM t WHERE id = $1");
        allowed("SELECT $1 AS a, $2 AS b");
    }

    #[test]
    fn blocks_statements_hidden_behind_a_dollar_in_an_identifier() {
        // The server reads `a$$` as one identifier, so everything after the `;` is executed.
        blocked("SELECT 1 AS a$$; COMMIT; DELETE FROM t; --$$");
        blocked("SELECT 1 AS a$x$; DELETE FROM t; --$x$");
        blocked("SELECT 1 AS _$$; DELETE FROM t; --$$");
        for name in ["€", "é", "😀", "\u{a0}", "\u{2028}"] {
            blocked(&format!("SELECT 1 AS {name}$$; DELETE FROM t; --$$"));
        }
        // A tag may contain any non-ASCII character.
        blocked("SELECT $€$ $$ $€$; DELETE FROM t; --$$");
        blocked("SELECT $😀$'$😀$; DELETE FROM t; --'");
        allowed("SELECT $€$; DELETE FROM t; $€$");
        allowed("SELECT a$b, c$$ FROM t");
    }

    #[test]
    fn blocks_a_dollar_directly_after_a_number() {
        // PostgreSQL 16 reads `0x1$$` as a number and a dollar quote; older versions do not.
        blocked("SELECT 1$$'$$; DELETE FROM t; --'");
        blocked("SELECT 0x1$$'$$; DELETE FROM t; --'");
        blocked("SELECT 1e5$$'$$; DELETE FROM t; --'");
        blocked("SELECT $1$$'$$; DELETE FROM t; --'");
    }

    #[test]
    fn blocks_keywords_glued_to_a_number() {
        // PostgreSQL before 15 reads `1INTO` as `1 INTO`.
        blocked("SELECT 1INTO newtable FROM t");
        blocked("SELECT 1.5INTO newtable FROM t");
        blocked("SELECT 1.e5INTO newtable FROM t");
        blocked("SELECT $1INTO newtable FROM t");
        blocked("SELECT * FROM t LIMIT 1FOR SHARE");
        blocked("SELECT 1.e5$$'$$; DELETE FROM t; --'");
        for keyword in TSQL_FORBIDDEN_KEYWORDS {
            for number in [
                "1", "0x", "0xF", "1.5", "1.e5", "1e5", "1e", "1E", "$1", "$",
            ] {
                // `0xDROP` is the number `0xD` and the word `ROP`.
                let is_digit = keyword.starts_with(|first: char| first.is_ascii_hexdigit());
                if !(is_digit && number.starts_with("0x")) {
                    blocked_tsql(&format!("SELECT {number}{keyword} x"));
                }
            }
        }
        blocked_tsql("SELECT 1COMMIT SELECT 1TRUNCATE TABLE dbo.orders");
        blocked_tsql("SELECT 1SET IMPLICIT_TRANSACTIONS ON");
        blocked_tsql("SELECT 1eSET IMPLICIT_TRANSACTIONS ON");
        blocked_tsql("SELECT CASE WHEN 1 = 1 THEN 1END CONVERSATION @h");
    }

    #[test]
    fn allows_numbers_glued_to_harmless_words() {
        allowed("SELECT 1AS a, 0x1F, 1_000, 1e5, 1.5e-3, $1 FROM t WHERE a = 1AND b = 2");
        allowed("SELECT a1into, t1.e5into FROM t1");
        allowed_tsql("SELECT TOP 5* FROM t WHERE a=1AND b=0xBADADD ORDER BY 1DESC");
        allowed_tsql("SELECT CASE WHEN a=1THEN 1ELSE 0END, $1.50 FROM t");
        allowed_tsql("SELECT a1COMMIT, @1COMMIT FROM t1");
        allowed_tsql("SELECT 1SET NOCOUNT ON");
    }

    #[test]
    fn blocks_backslash_escaped_strings() {
        // `E'\''` is a single quote followed by an escaped quote in PostgreSQL; rejecting the
        // backslash prevents the trailing `--'` from hiding the DELETE.
        blocked("SELECT E'\\''; DELETE FROM t; --'");
        blocked("SELECT e'\\''; DELETE FROM t; --'");
        blocked("SELECT 'a\\'b'; DELETE FROM t; SELECT 'x'");
        blocked("SELECT 'C:\\temp'");
    }

    #[test]
    fn blocks_mysql_hash_comments() {
        blocked("SELECT 1 # '\n; DELETE FROM t; -- '");
        blocked("SELECT 1 # 2; DELETE FROM t");
        blocked("# comment\nDELETE FROM t");
    }

    #[test]
    fn blocks_backtick_identifiers() {
        blocked("SELECT `a'b`; DELETE FROM t; SELECT 'x'");
        blocked("SELECT `name` FROM t");
    }

    #[test]
    fn blocks_multi_statement_scripts() {
        blocked("SELECT 1; DROP TABLE x");
        blocked("SELECT 1;DELETE FROM t");
        blocked("SELECT 1; /* harmless */ DROP TABLE x");
        blocked("SET search_path = public; DROP TABLE x");
    }

    #[test]
    fn blocks_keywords_hidden_in_nested_constructs() {
        blocked("SELECT 1 /* comment */ ; /* another */ DELETE FROM t");
        blocked("SELECT 1;--x\nUPDATE t SET a = 1");
    }

    #[test]
    fn blocks_unknown_statement_prefixes() {
        blocked("NOT A QUERY");
        blocked("DO SOMETHING");
        blocked("TRUNCATE t");
    }

    #[test]
    fn blocks_unterminated_literals_and_comments() {
        blocked("SELECT 'unterminated");
        blocked("SELECT \"unterminated");
        blocked("SELECT 1 /* unterminated");
    }

    #[test]
    fn blocks_select_for_update() {
        blocked("SELECT * FROM t FOR UPDATE");
    }

    #[test]
    fn blocks_write_keywords_as_standalone_tokens() {
        blocked("SELECT update FROM t");
        blocked("SELECT * FROM t WHERE delete = 1");
        blocked("SELECT 1 AS into");
    }

    #[test]
    fn allows_identifiers_containing_keywords() {
        allowed("SELECT delete_flag, updated_at, created_by FROM t");
        allowed("SELECT * FROM update_log");
        allowed("SELECT upserted FROM t");
    }

    #[test]
    fn allows_comments_between_tokens() {
        allowed("SELECT/**/1");
        allowed("SELECT /* c */ * FROM t -- trailing");
    }

    #[test]
    fn blocks_keywords_split_by_comments() {
        blocked("DR/**/OP TABLE t");
        blocked("SEL/**/ECT 1; DEL/**/ETE FROM t");
    }

    #[test]
    fn enforce_returns_effective_read_only_flag() {
        let read = QueryRequest::new("SELECT * FROM users");

        assert!(!enforce(&read, false).unwrap());
        assert!(enforce(&read, true).unwrap());

        let write = QueryRequest::new("DELETE FROM users");
        assert!(!enforce(&write, false).unwrap());
        assert!(matches!(
            enforce(&write, true),
            Err(CoreError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn enforce_rejects_writes_for_read_only_requests() {
        let request = QueryRequest::new("UPDATE users SET name = 'x'").with_read_only(true);
        assert!(matches!(
            enforce(&request, false),
            Err(CoreError::ReadOnlyViolation(_))
        ));

        let allowed = QueryRequest::new("SELECT count(*) FROM users").with_read_only(true);
        assert!(enforce(&allowed, false).unwrap());
    }

    #[test]
    fn allows_tsql_reads() {
        allowed_tsql("SELECT 1");
        allowed_tsql("SELECT TOP (10) * FROM [dbo].[users]");
        allowed_tsql("SELECT * FROM users WITH (NOLOCK)");
        allowed_tsql("WITH x AS (SELECT 1 AS n) SELECT n FROM x");
        allowed_tsql("WITH a AS (SELECT 1 AS n), b AS (SELECT n FROM a) SELECT * FROM b");
        allowed_tsql("DECLARE @total int = 0; SELECT @total");
        allowed_tsql("DECLARE @name nvarchar(50) = N'x'; SELECT @name");
        allowed_tsql("PRINT 'hello'");
        allowed_tsql("(SELECT 1)");
        allowed_tsql("SELECT 'DROP TABLE t' AS s");
        allowed_tsql("-- DELETE FROM t\nSELECT 1");
        allowed_tsql("/* MERGE INTO t */ SELECT 1");
        allowed_tsql("SELECT delete_flag, updated_at FROM t");
    }

    #[test]
    fn allows_safe_tsql_session_options() {
        allowed_tsql("SET NOCOUNT ON");
        allowed_tsql("set nocount on");
        allowed_tsql("SET ANSI_NULLS ON");
        allowed_tsql("SET ANSI_WARNINGS OFF");
        allowed_tsql("SET ANSI_PADDING ON");
        allowed_tsql("SET LANGUAGE us_english");
        allowed_tsql("SET DATEFORMAT ymd");
        allowed_tsql("SET QUOTED_IDENTIFIER ON");
        allowed_tsql("SET ARITHABORT ON");
        allowed_tsql("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
        allowed_tsql("SET TRANSACTION ISOLATION LEVEL SNAPSHOT; SELECT 1");
        allowed_tsql("SET NOCOUNT ON; SET ANSI_NULLS ON; SELECT 1");
    }

    #[test]
    fn blocks_an_unsafe_option_in_a_list_of_tsql_options() {
        allowed_tsql("SET QUOTED_IDENTIFIER, ANSI_NULLS ON; SELECT 1");
        blocked_tsql("SET ANSI_NULLS, IMPLICIT_TRANSACTIONS ON");
        blocked_tsql("SELECT 1 SET NOCOUNT, NOEXEC ON");
        // Turns on implicit transactions as well.
        blocked_tsql("SET ANSI_DEFAULTS ON");
    }

    #[test]
    fn blocks_tsql_statements_without_a_keyword_of_their_own() {
        blocked_tsql(
            "SELECT * FROM sys.sensitivity_classifications\n\
             ADD SENSITIVITY CLASSIFICATION TO dbo.users.email WITH (LABEL = 'Confidential')",
        );
        blocked_tsql("SELECT 1 ADD SIGNATURE TO dbo.p BY CERTIFICATE c");
        blocked_tsql("SELECT 1 END CONVERSATION @h");
        blocked_tsql("SELECT * FROM t MOVE CONVERSATION @h TO @g");
        allowed_tsql("SELECT CASE WHEN a = 1 THEN 1 END AS conversation FROM conversation");
        allowed_tsql("SELECT DATEADD(day, 1, added) FROM t");
    }

    #[test]
    fn blocks_unsafe_tsql_session_options() {
        blocked_tsql("SET ROWCOUNT 0");
        blocked_tsql("SET IDENTITY_INSERT dbo.t ON");
        blocked_tsql("SET IMPLICIT_TRANSACTIONS ON");
        blocked_tsql("SET ROLE db_owner");
        blocked_tsql("SET NOCOUNT");
        blocked_tsql("SET TRANSACTION READ WRITE");
        blocked_tsql("SET TRANSACTION ISOLATION LEVEL READ COMMITTED; DELETE FROM t");
        blocked_tsql("SET ANSI_NULLS ON; INSERT INTO t VALUES (1)");
    }

    #[test]
    fn blocks_tsql_writes_and_ddl() {
        blocked_tsql("INSERT INTO t VALUES (1)");
        blocked_tsql("UPDATE t SET a = 1");
        blocked_tsql("DELETE FROM t");
        blocked_tsql("MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = 1;");
        blocked_tsql("TRUNCATE TABLE t");
        blocked_tsql("CREATE TABLE t (id int)");
        blocked_tsql("CREATE INDEX i ON t (id)");
        blocked_tsql("ALTER TABLE t ADD c int");
        blocked_tsql("DROP TABLE t");
        blocked_tsql("GRANT SELECT ON t TO u");
        blocked_tsql("REVOKE SELECT ON t FROM u");
        blocked_tsql("USE master");
        blocked_tsql("BACKUP DATABASE x TO DISK = 'x.bak'");
        blocked_tsql("RESTORE DATABASE x FROM DISK = 'x.bak'");
        blocked_tsql("DBCC CHECKDB");
        blocked_tsql("BULK INSERT t FROM 'x.csv'");
        blocked_tsql("BEGIN TRANSACTION; SELECT 1");
    }

    #[test]
    fn tsql_bracket_identifiers_hide_comments_and_quotes() {
        // `[a--b]` is a delimited identifier, not the start of a `--` comment; the statement
        // after it is still seen and rejected.
        blocked_tsql("SELECT [a--b], 1 DELETE FROM t");
        // `[it's]` is an identifier, not an unterminated string. `]]` escapes a closing bracket.
        allowed_tsql("SELECT [it's], [a]]b] FROM t");
        allowed_tsql("SELECT [dbo].[users]]archive].[delete] FROM t");
        blocked_tsql("SELECT [unterminated FROM t");
    }

    #[test]
    fn tsql_disables_postgres_dollar_quoting() {
        // With dollar-quoting disabled the whole script is tokenized and the DELETE is seen.
        blocked_tsql("SELECT $tag$; DELETE FROM t; $tag$");
        blocked_tsql("SELECT $$; DELETE FROM t; $$");
    }

    #[test]
    fn tsql_checks_every_set_occurrence_and_new_write_keywords() {
        // T-SQL does not require semicolons, so a `SET` or a write keyword can follow another
        // statement in the same token stream.
        allowed_tsql("SELECT 1 SET NOCOUNT ON");
        allowed_tsql("SELECT 1 SET ANSI_NULLS ON");
        blocked_tsql("SELECT 1 SET IMPLICIT_TRANSACTIONS ON");
        blocked_tsql("SELECT 1 DENY SELECT ON t TO u");
        blocked_tsql("SELECT 1 WRITETEXT t.col 'x'");
        blocked_tsql("SELECT 1 UPDATETEXT t.col 0 0 'x'");
        blocked_tsql("SELECT 1 SETUSER 'sa'");
        blocked_tsql("SELECT 1 CHECKPOINT");
        blocked_tsql("SELECT NEXT VALUE FOR seq");
    }

    #[test]
    fn blocks_tsql_procedures_and_remote_sources() {
        blocked_tsql("EXEC sp_who");
        blocked_tsql("EXECUTE dbo.some_proc");
        blocked_tsql("EXEC('SELECT 1')");
        blocked_tsql("sp_who");
        blocked_tsql("xp_cmdshell 'dir'");
        blocked_tsql("SELECT * FROM sp_who");
        blocked_tsql("SELECT * FROM OPENQUERY(linked, 'SELECT 1')");
        blocked_tsql("SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')");
        blocked_tsql("SELECT * FROM OPENDATASOURCE('SQLNCLI', 'x').db.dbo.t");
    }

    #[test]
    fn blocks_select_into_in_both_dialects() {
        blocked("SELECT * INTO copy FROM t");
        blocked("SELECT * INTO OUTFILE '/tmp/x' FROM t");
        blocked_tsql("SELECT * INTO copy FROM t");
        blocked_tsql("SELECT * INTO #tmp FROM t");
        blocked_tsql("SELECT id INTO dbo.backup FROM t");
    }

    #[test]
    fn enforce_dialect_applies_the_requested_dialect() {
        let tsql_set = QueryRequest::new("SET NOCOUNT ON").with_read_only(true);
        assert!(enforce_dialect(&tsql_set, false, Dialect::TSql).unwrap());
        assert!(matches!(
            enforce_dialect(&tsql_set, false, Dialect::Postgres),
            Err(CoreError::ReadOnlyViolation(_))
        ));

        let select = QueryRequest::new("SELECT 1");
        assert!(!enforce_dialect(&select, false, Dialect::TSql).unwrap());
        assert!(enforce_dialect(&select, true, Dialect::TSql).unwrap());

        let write = QueryRequest::new("DELETE FROM t").with_read_only(true);
        assert!(matches!(
            enforce_dialect(&write, false, Dialect::TSql),
            Err(CoreError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn enforce_dialect_splits_go_batches() {
        let script = QueryRequest::new("SELECT 1;\nGO\nSELECT 2").with_read_only(true);
        assert!(enforce_dialect(&script, false, Dialect::TSql).unwrap());

        let safe_go =
            QueryRequest::new("SELECT 'GO' AS marker;\nGO\nSELECT 2").with_read_only(true);
        assert!(enforce_dialect(&safe_go, false, Dialect::TSql).unwrap());

        let evil = QueryRequest::new("SELECT 1;\nGO\nDELETE FROM t").with_read_only(true);
        assert!(matches!(
            enforce_dialect(&evil, false, Dialect::TSql),
            Err(CoreError::ReadOnlyViolation(_))
        ));

        let comment_go = QueryRequest::new("-- GO\nDELETE FROM t").with_read_only(true);
        assert!(matches!(
            enforce_dialect(&comment_go, false, Dialect::TSql),
            Err(CoreError::ReadOnlyViolation(_))
        ));
    }

    /// Scripts with a `GO` that shares its line with the start or the end of quoted text.
    const GO_LINES_INSIDE_QUOTED_TEXT: [&str; 10] = [
        "SELECT 1\nGO /*\nDELETE FROM t;\n--*/",
        "SELECT 1\nGO '\nCOMMIT; DELETE FROM t --'",
        "SELECT 1\nGO \"\nDELETE FROM t --\"",
        "SELECT 1\nGO [\nDELETE FROM t --]",
        "SELECT 1\nGO 2 /*\nDELETE FROM t --*/",
        "SELECT 'a\nb' go\nWHERE 1 = 0",
        "SELECT 1 AS \"a\nb\" go\nWHERE 1 = 0",
        "SELECT 1 AS [a\nb] go\nWHERE 1 = 0",
        "SELECT 1 /* a\nb */ go\nWHERE 1 = 0",
        "/* a\n*/ GO /* b\nDELETE FROM t */",
    ];

    #[test]
    fn a_go_that_shares_its_line_with_open_quoted_text_never_separates() {
        for script in GO_LINES_INSIDE_QUOTED_TEXT {
            assert_eq!(split_batches(script), [script]);
            assert!(!has_go_separator_line(script), "{script:?}");
        }
        for script in [
            "SELECT 1 AS\n\"x\" GO",
            "SELECT 1 AS\n'x' GO",
            "SELECT 1\nGO ''",
            "SELECT 1\nGO \"5\"",
            "SELECT 1\nGO []",
        ] {
            assert_eq!(split_batches(script), [script], "quoted text is no comment");
            assert!(!has_go_separator_line(script), "{script:?}");
        }
        assert_eq!(
            split_batches("SELECT 'a\nb'\n/* x */ GO /* y /* z */ */ -- '\nSELECT 2"),
            ["SELECT 'a\nb'", "SELECT 2"],
            "comments that begin and end on the line do not matter"
        );
    }

    #[test]
    fn the_read_only_guard_checks_the_batches_that_are_sent() {
        // What the guard accepts as quoted text must reach the server as quoted text.
        for script in GO_LINES_INSIDE_QUOTED_TEXT {
            let accepted = is_read_only_dialect(script, Dialect::TSql);
            let sent = split_batches(script);
            assert!(
                sent.iter()
                    .all(|batch| is_read_only_dialect(batch, Dialect::TSql) == accepted),
                "{script:?}"
            );
        }
        // One batch on the server, where it calls a procedure named GO.
        blocked_tsql("/*\n*/ GO\nSELECT 1");
        blocked_tsql("SELECT 1\nGO /*\n*/\nDELETE FROM t");
        blocked_tsql("SELECT 1\nGO\nSELECT 'open");
        allowed_tsql("SELECT 'a\nGO\nb'\nGO 2 -- it's\nSELECT 2");
    }

    #[test]
    fn go_batches_report_position_and_count() {
        let batch = |range: Range<usize>, count: Option<&str>| GoBatch {
            range,
            count: count.map(str::to_string),
        };
        assert_eq!(
            go_batches("GO 4\n é \r\ngo 005 -- 9\r\nGO 3\nb\nGO /* 9 */ 2\nc"),
            [
                batch(6..8, Some("005")),
                batch(29..30, Some("2")),
                batch(44..45, None)
            ],
            "only the line that ends a batch counts"
        );
        assert_eq!(
            go_batches("a\nGO 99999999999999999999999999"),
            [batch(0..1, Some("99999999999999999999999999"))]
        );
        assert_eq!(go_batches("a\nGO"), [batch(0..1, None)]);
        assert!(go_batches("GO 2").is_empty());
    }

    #[test]
    fn split_batches_splits_on_go_lines() {
        assert_eq!(
            split_batches("SELECT 1\nGO\nSELECT 2\nGO\n"),
            vec!["SELECT 1", "SELECT 2"]
        );
        assert_eq!(split_batches("SELECT 1"), vec!["SELECT 1"]);
        assert_eq!(
            split_batches("SELECT 1\r\nGO\r\nSELECT 2"),
            vec!["SELECT 1", "SELECT 2"]
        );
        assert!(split_batches("").is_empty());
        assert!(split_batches("   \n\t\n").is_empty());
        assert!(split_batches("GO").is_empty());
        assert_eq!(split_batches("GO\nSELECT 1\nGO"), vec!["SELECT 1"]);
    }

    #[test]
    fn split_batches_accepts_go_count_and_case() {
        assert_eq!(
            split_batches("SELECT 1\nGo 5\nSELECT 2"),
            vec!["SELECT 1", "SELECT 2"]
        );
        assert_eq!(
            split_batches("SELECT 1\n  go  10  \nSELECT 2"),
            vec!["SELECT 1", "SELECT 2"]
        );
        assert_eq!(
            split_batches("SELECT 1\nGO 3 -- repeat\nSELECT 2"),
            vec!["SELECT 1", "SELECT 2"]
        );
        assert_eq!(split_batches("SELECT GO FROM t"), vec!["SELECT GO FROM t"]);
        assert_eq!(
            split_batches("SELECT 1\nGO 1 2\nSELECT 2"),
            vec!["SELECT 1\nGO 1 2\nSELECT 2"]
        );
        assert_eq!(
            split_batches("SELECT 1\nGO x\nSELECT 2"),
            vec!["SELECT 1\nGO x\nSELECT 2"]
        );
    }

    fn allowed_explain(sql: &str, mode: ExplainMode, read_only: bool, dialect: Dialect) {
        ensure_explainable(sql, mode, read_only, dialect)
            .unwrap_or_else(|err| panic!("expected `{sql}` to be explainable, got {err:?}"));
    }

    fn blocked_explain(sql: &str, mode: ExplainMode, read_only: bool, dialect: Dialect) {
        assert!(
            ensure_explainable(sql, mode, read_only, dialect).is_err(),
            "expected `{sql}` to be rejected for explain mode {mode:?}"
        );
    }

    #[test]
    fn explainable_rejects_empty_and_leading_explain() {
        blocked_explain("", ExplainMode::Estimated, false, Dialect::Postgres);
        blocked_explain("   \n\t", ExplainMode::Actual, true, Dialect::TSql);
        let err = ensure_explainable(
            "  /* lead */ explain analyze select 1",
            ExplainMode::Actual,
            false,
            Dialect::Postgres,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Remove the leading EXPLAIN keyword; Infradeck adds it automatically.")
        );
        blocked_explain(
            "EXPLAIN SELECT 1",
            ExplainMode::Estimated,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "SELECT 'EXPLAIN' AS label",
            ExplainMode::Estimated,
            false,
            Dialect::Postgres,
        );
    }

    #[test]
    fn explainable_tsql_rejects_go_and_showplan_tokens_in_both_modes() {
        for mode in [ExplainMode::Estimated, ExplainMode::Actual] {
            blocked_explain(
                "SET SHOWPLAN_XML OFF\nGO\nDROP TABLE x",
                mode,
                false,
                Dialect::TSql,
            );
            blocked_explain("SELECT 1\nGO\nSELECT 2", mode, false, Dialect::TSql);
            blocked_explain("SELECT 1 -- GO\nGO\nSELECT 2", mode, false, Dialect::TSql);
            blocked_explain("SET SHOWPLAN_XML OFF", mode, false, Dialect::TSql);
            blocked_explain("SET SHOWPLAN_ALL ON", mode, false, Dialect::TSql);
            blocked_explain("SET SHOWPLAN_TEXT ON", mode, false, Dialect::TSql);
            blocked_explain("SET STATISTICS IO ON", mode, false, Dialect::TSql);
            allowed_explain(
                "SELECT 'GO' AS marker, [SHOWPLAN_XML], [STATISTICS] FROM t",
                mode,
                false,
                Dialect::TSql,
            );
            allowed_explain("SELECT 'x\nGO\ny' AS marker", mode, false, Dialect::TSql);
        }
    }

    #[test]
    fn explainable_tsql_writable_actual_rejects_escape_hatches() {
        blocked_explain(
            "SELECT 1; DROP TABLE x",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        blocked_explain("dbo.my_proc", ExplainMode::Actual, false, Dialect::TSql);
        blocked_explain(
            "INSERT INTO t EXEC dbo.proc",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        blocked_explain("SELECT 1 COMMIT", ExplainMode::Actual, false, Dialect::TSql);
        for number in ["1", "0x1", "1.e5", "1e", "$1"] {
            let sql = format!("SELECT {number}ROLLBACK");
            blocked_explain(&sql, ExplainMode::Actual, false, Dialect::TSql);
        }
        blocked_explain(
            "SELECT 1; COMMIT",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        blocked_explain(
            "SET XACT_ABORT ON",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        blocked_explain(
            "SET IMPLICIT_TRANSACTIONS ON",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        blocked_explain(
            "SELECT * FROM OPENQUERY(srv, 'SELECT 1')",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        blocked_explain(
            "SAVE TRANSACTION sp1",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        blocked_explain(
            "SELECT 1; EXEC dbo.proc",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
    }

    #[test]
    fn tsql_quoted_bare_procedure_calls_are_rejected() {
        for sql in [
            "[dbo].[p]",
            "\"dbo\".\"p\"",
            "[sp_rename] 'a','b'",
            "[p] @select = 1",
            "/*x*/[p]",
        ] {
            blocked_tsql(sql);
            assert!(!is_read_only_dialect(sql, Dialect::TSql), "`{sql}`");
            assert!(
                ensure_explainable(sql, ExplainMode::Actual, true, Dialect::TSql).is_err(),
                "read-only actual plan must reject `{sql}`"
            );
            assert!(
                ensure_explainable(sql, ExplainMode::Actual, false, Dialect::TSql).is_err(),
                "writable actual plan must reject `{sql}`"
            );
        }

        allowed_tsql("SELECT [commit] FROM t");
        allowed_explain(
            "SELECT [commit] FROM t",
            ExplainMode::Actual,
            true,
            Dialect::TSql,
        );
        allowed_explain(
            "SELECT [commit] FROM t",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
    }

    #[test]
    fn explainable_tsql_writable_actual_allows_fetch_next_and_blocks_next_value_for() {
        allowed_explain(
            "SELECT * FROM t ORDER BY id OFFSET 0 ROWS FETCH NEXT 10 ROWS ONLY",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        let err = ensure_explainable(
            "SELECT NEXT VALUE FOR seq",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        )
        .unwrap_err();
        assert!(err.to_string().contains("NEXT VALUE FOR"), "{err}");
        let err = ensure_explainable("SELECT 1 COMMIT", ExplainMode::Actual, false, Dialect::TSql)
            .unwrap_err();
        assert!(err.to_string().contains("COMMIT"), "{err}");
    }

    #[test]
    fn blocks_lone_carriage_return_after_line_comment() {
        blocked("SELECT 1 -- comment\rDROP TABLE x");
        blocked_tsql("SELECT 1 -- comment\rDROP TABLE x");
        allowed("SELECT 1 -- comment\r\nSELECT 2");
        allowed_tsql("SELECT 1 -- comment\r\nSELECT 2");
        // A server that ends comments only at a line feed never sees this string open.
        blocked_tsql("SELECT 1 -- \r'\nDELETE FROM t --'");
    }

    #[test]
    fn explainable_tsql_writable_actual_allows_quoted_and_temp_constructs() {
        allowed_explain(
            "SELECT [commit] FROM t",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "SELECT * FROM #temp",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "SELECT * INTO #temp FROM t",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "SELECT 'C:\\x' AS path, 'COMMIT' AS word",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "INSERT INTO t (a) VALUES (1); UPDATE t SET a = 2; DELETE FROM t WHERE a = 3",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "DECLARE @x int = 1; SELECT @x",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "WITH cte AS (SELECT 1 AS n) SELECT n FROM cte",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
        allowed_explain(
            "SET NOCOUNT ON; SELECT 1",
            ExplainMode::Actual,
            false,
            Dialect::TSql,
        );
    }

    #[test]
    fn explainable_actual_read_only_applies_read_only_guard() {
        allowed_explain(
            "SELECT * FROM t WHERE id = 1",
            ExplainMode::Actual,
            true,
            Dialect::TSql,
        );
        blocked_explain(
            "INSERT INTO t VALUES (1)",
            ExplainMode::Actual,
            true,
            Dialect::TSql,
        );
        blocked_explain(
            "SELECT * FROM t FOR UPDATE",
            ExplainMode::Actual,
            true,
            Dialect::Postgres,
        );
        blocked_explain(
            "SELECT * FROM #temp",
            ExplainMode::Actual,
            true,
            Dialect::TSql,
        );
        // Existing read-only path remains strict about backslashes and temp tables.
        assert!(ensure_read_only_dialect("SELECT 'C:\\temp'", Dialect::TSql).is_err());
        assert!(ensure_read_only_dialect("SELECT * FROM #temp", Dialect::TSql).is_err());
    }

    #[test]
    fn explainable_postgres_allows_estimated_writes_and_checks_actual_read_only() {
        allowed_explain(
            "INSERT INTO t VALUES (1)",
            ExplainMode::Estimated,
            false,
            Dialect::Postgres,
        );
        blocked_explain(
            "INSERT INTO t VALUES (1)",
            ExplainMode::Actual,
            true,
            Dialect::Postgres,
        );
    }

    #[test]
    fn split_batches_ignores_go_in_strings_and_comments() {
        assert_eq!(
            split_batches("SELECT 'GO' AS marker\nFROM t"),
            vec!["SELECT 'GO' AS marker\nFROM t"]
        );
        assert_eq!(
            split_batches("SELECT 'a\nGO\nb'"),
            vec!["SELECT 'a\nGO\nb'"]
        );
        assert_eq!(
            split_batches("SELECT 'it''s GO'\nFROM t"),
            vec!["SELECT 'it''s GO'\nFROM t"]
        );
        assert_eq!(
            split_batches("SELECT \"GO\" FROM t"),
            vec!["SELECT \"GO\" FROM t"]
        );
        assert_eq!(
            split_batches("SELECT 1 -- GO\nGO\nSELECT 2"),
            vec!["SELECT 1 -- GO", "SELECT 2"]
        );
        assert_eq!(
            split_batches("/*\nGO\n*/\nSELECT 1"),
            vec!["/*\nGO\n*/\nSELECT 1"]
        );
        assert_eq!(
            split_batches("/* nested /* GO */ GO */ SELECT 1\nGO\nSELECT 2"),
            vec!["/* nested /* GO */ GO */ SELECT 1", "SELECT 2"]
        );
        assert_eq!(split_batches("-- GO\nSELECT 1"), vec!["-- GO\nSELECT 1"]);
        assert_eq!(
            split_batches("SELECT 1 AS [it's]\nGO\nSELECT 2"),
            vec!["SELECT 1 AS [it's]", "SELECT 2"]
        );
        assert_eq!(
            split_batches("SELECT 1 AS [a]]\nGO\nb]"),
            vec!["SELECT 1 AS [a]]\nGO\nb]"]
        );
        assert_eq!(
            split_batches("SELECT 1 FROM\n[t] go"),
            vec!["SELECT 1 FROM\n[t] go"]
        );
    }
}
