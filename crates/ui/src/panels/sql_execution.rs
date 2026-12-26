//! Caret-based SQL execution target resolution.
//!
//! This module is deliberately free of GPUI so the exact statement/subquery
//! selection rules can be unit tested without a window. The editor adapter
//! lives in [`super::sql_panel`].

use std::ops::Range;
use std::sync::Arc;

use infradeck_core::sql_guard::{Dialect, GoBatch, go_batches, is_read_only_dialect};
use infradeck_core::sql_lex::{
    line_comment_len, postgres_dollar_quote, postgres_escape_string_len, postgres_word, tsql_word,
};
use serde::{Deserialize, Serialize};

use super::sql_snippets::SqlDialect;

/// How `Ctrl+Enter` chooses the SQL to execute in a SQL console.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryExecutionMode {
    /// DataGrip default: runs the innermost parenthesized subquery containing the caret,
    /// or the statement containing the caret if not inside a subquery.
    #[default]
    SmallestSubqueryOrStatement,
    /// Runs the full top-level statement containing the caret.
    Statement,
    /// Runs the entire script in the editor.
    WholeScript,
}

impl QueryExecutionMode {
    /// Every mode in menu order.
    pub const ALL: [Self; 3] = [
        Self::SmallestSubqueryOrStatement,
        Self::Statement,
        Self::WholeScript,
    ];

    /// Full menu label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::SmallestSubqueryOrStatement => "Subquery / Statement",
            Self::Statement => "Statement",
            Self::WholeScript => "Whole script",
        }
    }

    /// Compact toolbar label.
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::SmallestSubqueryOrStatement => "At caret",
            Self::Statement => "Statement",
            Self::WholeScript => "Script",
        }
    }
}

/// SQL chosen for execution together with its exact byte range in the editor buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionTarget {
    pub sql: String,
    pub range: Range<usize>,
}

#[derive(Debug, Clone, Copy)]
struct Statement {
    /// Trimmed raw segment including its trailing `;` when present.
    raw_start: usize,
    raw_end: usize,
    /// SQL content with surrounding whitespace, leading comments and a single
    /// trailing `;` removed.
    sql_start: usize,
    sql_end: usize,
}

/// Keywords that begin a new top-level statement after a blank line when the
/// preceding statement was not terminated by `;`.
const STATEMENT_KEYWORDS: &[&str] = &[
    "SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE",
    "EXEC", "EXECUTE", "EXPLAIN", "SHOW", "VALUES", "TABLE", "DECLARE", "SET",
];

/// Leading keywords that make a parenthesized expression a query subquery.
const QUERY_KEYWORDS: &[&str] = &["SELECT", "WITH", "VALUES", "TABLE"];

/// Highest `GO <count>` Infradeck runs. A higher count is refused rather than cut.
pub const MAX_GO_COUNT: usize = 1_000;

/// Objects whose T-SQL definition is the rest of the batch, with or without `BEGIN ... END`.
const TSQL_MODULE_KEYWORDS: &[&str] = &["PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "VIEW"];

/// Words after `BEGIN` that make it a plain statement instead of the start of a block.
const TSQL_BEGIN_STATEMENTS: &[&str] = &[
    "TRAN",
    "TRANSACTION",
    "DISTRIBUTED",
    "DIALOG",
    "CONVERSATION",
];

/// Words before `CREATE` or `ALTER` that make it the name of a permission, as in
/// `GRANT CREATE PROCEDURE TO dev`.
const TSQL_PERMISSION_CONTEXT: &[&str] = &["GRANT", "DENY", "REVOKE", "FOR", ","];

/// Keywords that start the statement an `IF`, `WHILE` or `ELSE` controls.
const TSQL_BODY_KEYWORDS: &[&str] = &[
    "ALTER",
    "BACKUP",
    "BEGIN",
    "BREAK",
    "BULK",
    "CHECKPOINT",
    "CLOSE",
    "COMMIT",
    "CONTINUE",
    "CREATE",
    "DBCC",
    "DEALLOCATE",
    "DECLARE",
    "DELETE",
    "DENY",
    "DISABLE",
    "DROP",
    "ENABLE",
    "EXEC",
    "EXECUTE",
    "FETCH",
    "GOTO",
    "GRANT",
    "INSERT",
    "KILL",
    "MERGE",
    "OPEN",
    "PRINT",
    "RAISERROR",
    "RECONFIGURE",
    "RESTORE",
    "RETURN",
    "REVERT",
    "REVOKE",
    "ROLLBACK",
    "SAVE",
    "SELECT",
    "SET",
    "THROW",
    "TRUNCATE",
    "UPDATE",
    "USE",
    "WAITFOR",
    "WITH",
];

/// Resolves the SQL that `Ctrl+Enter` should execute for `selection` in `full_sql`.
///
/// A non-empty selection always wins. Otherwise `mode` chooses between the
/// whole script, the statement under the caret, or the innermost query
/// subquery containing the caret.
pub fn resolve_execution_target(
    full_sql: &str,
    selection: Range<usize>,
    mode: QueryExecutionMode,
    dialect: SqlDialect,
) -> Option<ExecutionTarget> {
    if selection.start < selection.end {
        let start = clamp_down(full_sql, selection.start);
        let end = clamp_up(full_sql, selection.end).max(start);
        let (trim_start, trim_end) = trim_ws_bounds(full_sql, start, end);
        if trim_start < trim_end {
            return Some(ExecutionTarget {
                sql: full_sql[trim_start..trim_end].to_string(),
                range: trim_start..trim_end,
            });
        }
    }

    if mode == QueryExecutionMode::WholeScript {
        let (start, end) = trim_ws_bounds(full_sql, 0, full_sql.len());
        if start >= end {
            return None;
        }
        return Some(ExecutionTarget {
            sql: full_sql[start..end].to_string(),
            range: start..end,
        });
    }

    let caret = clamp_down(full_sql, selection.start);
    let statements = split_statements(full_sql, dialect);
    let statement = pick_statement(&statements, caret)?;

    if mode == QueryExecutionMode::SmallestSubqueryOrStatement
        && let Some(target) = innermost_query_subquery(full_sql, statement, caret, dialect)
    {
        return Some(target);
    }

    Some(ExecutionTarget {
        sql: full_sql[statement.sql_start..statement.sql_end].to_string(),
        range: statement.sql_start..statement.sql_end,
    })
}

/// Splits `sql` into the parts that are sent to the server one by one.
///
/// PostgreSQL text is split at semicolons and blank lines, like caret-based execution: each
/// statement is trimmed and loses its trailing `;`. T-SQL text is split only at `GO` lines and
/// every batch stays whole, because variables and procedure bodies do not survive a cut at `;`.
pub fn split_execution_statements(sql: &str, dialect: SqlDialect) -> Vec<String> {
    match dialect {
        SqlDialect::Postgres => split_statements(sql, dialect)
            .into_iter()
            .map(|statement| sql[statement.sql_start..statement.sql_end].to_string())
            .collect(),
        SqlDialect::TSql => tsql_batches(sql)
            .into_iter()
            .map(|batch| sql[batch.range].to_string())
            .collect(),
    }
}

/// Lists the requests that running `sql` sends to the server, in order.
///
/// These are the parts from [`split_execution_statements`]; a T-SQL batch followed by
/// `GO <count>` is listed `count` times, sharing one text. Text without any statement is sent
/// unchanged.
///
/// # Errors
///
/// Returns a message for the user when a `GO` count is not between 1 and [`MAX_GO_COUNT`] or when
/// a cut would send something else than the text that was checked, so nothing of the script runs.
pub fn execution_requests(sql: &str, dialect: SqlDialect) -> Result<Vec<Arc<str>>, String> {
    let mut requests = Vec::new();
    match dialect {
        SqlDialect::Postgres => {
            let statements = split_execution_statements(sql, dialect);
            // A single statement is sent as written.
            if statements.len() > 1 {
                ensure_same_meaning(sql, &statements)?;
                requests.extend(statements.into_iter().map(Arc::from));
            }
        }
        SqlDialect::TSql => {
            for batch in tsql_batches(sql) {
                let runs = go_runs(&batch)?;
                requests.extend(std::iter::repeat_n(Arc::from(&sql[batch.range]), runs));
            }
        }
    }
    if requests.is_empty() {
        requests.push(Arc::from(sql));
    }
    Ok(requests)
}

/// Refuses parts that write when the whole `sql` does not.
///
/// The confirmation for production and the read-only mode judge the whole text. If this module ever
/// cuts it at another place than the guard, a write could otherwise come out of a comment or string.
fn ensure_same_meaning(sql: &str, parts: &[String]) -> Result<(), String> {
    let reads = |sql: &str| is_read_only_dialect(sql, Dialect::Postgres);
    if reads(sql) && !parts.iter().all(|part| reads(part)) {
        return Err(
            "This script cannot be split into statements safely. Nothing was run; run its \
             statements one by one."
                .to_string(),
        );
    }
    Ok(())
}

/// How often `batch` runs.
fn go_runs(batch: &GoBatch) -> Result<usize, String> {
    let Some(count) = &batch.count else {
        return Ok(1);
    };
    count
        .parse()
        .ok()
        .filter(|runs| (1..=MAX_GO_COUNT).contains(runs))
        .ok_or_else(|| {
            format!(
                "GO {count} is not supported: the count must be between 1 and {MAX_GO_COUNT}. \
                 Nothing was run."
            )
        })
}

/// Splits a T-SQL script at its `GO` lines, dropping batches that only hold comments.
///
/// [`go_batches`] alone decides what a `GO` line is, so this always agrees with the provider and
/// the read-only guard, which split with it too.
fn tsql_batches(sql: &str) -> Vec<GoBatch> {
    let mut batches = go_batches(sql);
    batches.retain(|GoBatch { range, .. }| {
        skip_ws_and_comments(sql.as_bytes(), range.start, range.end) < range.end
    });
    batches
}

fn clamp_down(text: &str, offset: usize) -> usize {
    let mut offset = offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

fn clamp_up(text: &str, offset: usize) -> usize {
    let mut offset = offset.min(text.len());
    while offset < text.len() && !text.is_char_boundary(offset) {
        offset += 1;
    }
    offset
}

fn trim_ws_bounds(text: &str, start: usize, end: usize) -> (usize, usize) {
    let slice = &text[start..end];
    let trimmed_start = slice.trim_start();
    let leading = slice.len() - trimmed_start.len();
    let trimmed = trimmed_start.trim_end();
    (start + leading, start + leading + trimmed.len())
}

fn trim_ws_end(text: &str, start: usize, end: usize) -> usize {
    let slice = &text[start..end];
    start + slice.trim_end().len()
}

fn starts_with_keyword(text: &str, position: usize, end: usize, keywords: &[&str]) -> bool {
    if position >= end || !text.is_char_boundary(position) || !text.is_char_boundary(end) {
        return false;
    }
    let slice = &text[position..end];
    let bytes = slice.as_bytes();
    keywords.iter().any(|keyword| {
        let keyword = keyword.as_bytes();
        if bytes.len() < keyword.len() || !bytes[..keyword.len()].eq_ignore_ascii_case(keyword) {
            return false;
        }
        match bytes.get(keyword.len()) {
            Some(next) => !(next.is_ascii_alphanumeric() || *next == b'_'),
            None => true,
        }
    })
}

fn skip_block_comment(bytes: &[u8], start: usize, end: usize) -> usize {
    let mut index = start + 2;
    let mut depth = 1usize;
    while index < end {
        if index + 1 < end && bytes[index] == b'/' && bytes[index + 1] == b'*' {
            depth += 1;
            index += 2;
        } else if index + 1 < end && bytes[index] == b'*' && bytes[index + 1] == b'/' {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return index;
            }
        } else {
            index += 1;
        }
    }
    end
}

fn skip_quoted(bytes: &[u8], start: usize, end: usize, quote: u8) -> usize {
    let mut index = start + 1;
    while index < end {
        if bytes[index] == quote {
            if index + 1 < end && bytes[index + 1] == quote {
                index += 2;
                continue;
            }
            return index + 1;
        }
        index += 1;
    }
    end
}

fn skip_bracket_identifier(bytes: &[u8], start: usize, end: usize) -> usize {
    let mut index = start + 1;
    while index < end {
        if bytes[index] == b']' {
            if index + 1 < end && bytes[index + 1] == b']' {
                index += 2;
                continue;
            }
            return index + 1;
        }
        index += 1;
    }
    end
}

/// Returns the index after a string literal, a comment or a whole PostgreSQL
/// word starting at `index`, or `None` for any other SQL code.
///
/// PostgreSQL words are skipped at once because they may contain `$`: `a$$` is
/// an identifier, not the start of a dollar-quoted string.
fn skip_non_code(bytes: &[u8], index: usize, end: usize, dialect: SqlDialect) -> Option<usize> {
    if index >= end {
        return None;
    }
    match bytes[index] {
        b'\'' => Some(skip_quoted(bytes, index, end, b'\'')),
        b'"' => Some(skip_quoted(bytes, index, end, b'"')),
        b'[' if dialect == SqlDialect::TSql => Some(skip_bracket_identifier(bytes, index, end)),
        b'-' if index + 1 < end && bytes[index + 1] == b'-' => {
            Some(index + line_comment_len(&bytes[index..end]))
        }
        b'/' if index + 1 < end && bytes[index + 1] == b'*' => {
            Some(skip_block_comment(bytes, index, end))
        }
        _ if dialect == SqlDialect::Postgres => {
            let rest = &bytes[index..end];
            postgres_escape_string_len(rest)
                .or_else(|| postgres_word(rest).map(|word| word.len))
                .or_else(|| postgres_dollar_quote(rest).map(|quote| quote.len))
                .map(|len| index + len)
        }
        _ => None,
    }
}

/// Skips whitespace and leading comments, returning the first code byte offset.
pub(super) fn skip_ws_and_comments(bytes: &[u8], start: usize, end: usize) -> usize {
    let mut index = start;
    while index < end {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if index + 1 < end && bytes[index] == b'-' && bytes[index + 1] == b'-' {
            index += line_comment_len(&bytes[index..end]);
            continue;
        }
        if index + 1 < end && bytes[index] == b'/' && bytes[index + 1] == b'*' {
            index = skip_block_comment(bytes, index, end);
            continue;
        }
        break;
    }
    index
}

fn push_statement(
    full_sql: &str,
    chunk_start: usize,
    chunk_end: usize,
    statements: &mut Vec<Statement>,
) {
    if chunk_start >= chunk_end {
        return;
    }
    let (raw_start, raw_end) = trim_ws_bounds(full_sql, chunk_start, chunk_end);
    if raw_start >= raw_end {
        return;
    }
    let bytes = full_sql.as_bytes();
    let mut sql_end = raw_end;
    if bytes[raw_end - 1] == b';' {
        sql_end = trim_ws_end(full_sql, raw_start, raw_end - 1);
    }
    if sql_end <= raw_start {
        return;
    }
    let sql_start = skip_ws_and_comments(bytes, raw_start, sql_end);
    if sql_start >= sql_end {
        // Comment-only segment.
        return;
    }
    statements.push(Statement {
        raw_start,
        raw_end,
        sql_start,
        sql_end,
    });
}

fn split_statements(full_sql: &str, dialect: SqlDialect) -> Vec<Statement> {
    match dialect {
        SqlDialect::Postgres => split_postgres_script(full_sql),
        SqlDialect::TSql => {
            let mut statements = Vec::new();
            for batch in tsql_batches(full_sql) {
                split_tsql_batch(full_sql, batch.range, &mut statements);
            }
            statements
        }
    }
}

fn split_postgres_script(full_sql: &str) -> Vec<Statement> {
    let bytes = full_sql.as_bytes();
    let len = bytes.len();
    let mut statements = Vec::new();
    let mut chunk_start = 0usize;
    let mut index = 0usize;
    let mut paren_depth = 0usize;

    while index < len {
        if let Some(next) = skip_non_code(bytes, index, len, SqlDialect::Postgres) {
            index = next;
            continue;
        }

        match bytes[index] {
            b'(' => {
                paren_depth += 1;
                index += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                index += 1;
            }
            b';' if paren_depth == 0 => {
                push_statement(full_sql, chunk_start, index + 1, &mut statements);
                chunk_start = index + 1;
                index += 1;
            }
            b'\n' if paren_depth == 0 => {
                if let Some(next) = statement_after_blank_line(full_sql, index, len) {
                    push_statement(full_sql, chunk_start, index, &mut statements);
                    chunk_start = next;
                    index = next;
                } else {
                    index += 1;
                }
            }
            _ => index += 1,
        }
    }

    if chunk_start < len {
        push_statement(full_sql, chunk_start, len, &mut statements);
    }
    statements
}

/// Start of the statement that follows a blank line, when `newline` is the line break before it.
fn statement_after_blank_line(full_sql: &str, newline: usize, end: usize) -> Option<usize> {
    let bytes = full_sql.as_bytes();
    let mut next = newline + 1;
    let mut newlines = 1usize;
    while next < end && matches!(bytes[next], b' ' | b'\t' | b'\r' | b'\n') {
        if bytes[next] == b'\n' {
            newlines += 1;
        }
        next += 1;
    }
    (newlines >= 2 && starts_with_keyword(full_sql, next, end, STATEMENT_KEYWORDS)).then_some(next)
}

/// Splits one T-SQL batch into the statements caret-based execution can pick.
///
/// A `;` or a blank line ends a statement only outside parentheses and `BEGIN`/`CASE ... END`, and
/// never between an `IF`, `WHILE` or `ELSE` and the statement it controls: running half of such a
/// construct could execute a write its condition was meant to prevent. The definition of a
/// procedure, function, trigger or view takes the rest of the batch, as it does on the server.
fn split_tsql_batch(full_sql: &str, batch: Range<usize>, statements: &mut Vec<Statement>) {
    let bytes = full_sql.as_bytes();
    let end = batch.end;
    let mut start = batch.start;
    let mut index = batch.start;
    let mut parens = 0usize;
    let mut blocks = 0usize;
    let mut awaits_body = false;
    let mut merge = false;
    let mut previous = "";

    while index < end {
        if let Some(next) = skip_non_code(bytes, index, end, SqlDialect::TSql) {
            index = next;
            continue;
        }

        let top_level = parens == 0 && blocks == 0;
        if let Some(word) = tsql_word(&full_sql[index..end]) {
            let after = index + word.len();
            if top_level {
                if is_any(word, &["CREATE", "ALTER"])
                    && !is_any(previous, TSQL_PERMISSION_CONTEXT)
                    && names_tsql_module(full_sql, after, end)
                {
                    // Kept whole: the server stores this text, header comments included.
                    let (start, end) = trim_ws_bounds(full_sql, start, end);
                    statements.push(Statement {
                        raw_start: start,
                        raw_end: end,
                        sql_start: start,
                        sql_end: end,
                    });
                    return;
                }
                if is_any(word, &["IF", "WHILE", "ELSE"]) {
                    awaits_body |= !is_if_exists_clause(full_sql, word, after, end);
                } else if is_any(word, TSQL_BODY_KEYWORDS) {
                    awaits_body = false;
                }
                merge |= is_any(word, &["MERGE"]);
            }
            blocks = blocks_after(word, tsql_word_after(full_sql, after, end).0, blocks);
            previous = word;
            index = after;
            continue;
        }

        let boundary = match bytes[index] {
            b';' if top_level && !continues_after_semicolon(full_sql, index + 1, end) => {
                Some((index + 1, index + 1))
            }
            b'\n' if top_level && !awaits_body => {
                statement_after_blank_line(full_sql, index, end).map(|next| (index, next))
            }
            _ => None,
        };
        if let Some((chunk_end, next)) = boundary {
            push_tsql_statement(full_sql, start, chunk_end, merge, statements);
            start = next;
            index = next;
            awaits_body = false;
            merge = false;
            previous = "";
            continue;
        }

        match bytes[index] {
            b'(' => parens += 1,
            b')' => parens = parens.saturating_sub(1),
            b',' => previous = ",",
            _ => {}
        }
        index += char_len(full_sql, index);
    }

    push_tsql_statement(full_sql, start, end, merge, statements);
}

/// Pushes a T-SQL chunk; a `MERGE` keeps its final `;` because SQL Server rejects it without one.
fn push_tsql_statement(
    full_sql: &str,
    chunk_start: usize,
    chunk_end: usize,
    merge: bool,
    statements: &mut Vec<Statement>,
) {
    push_statement(full_sql, chunk_start, chunk_end, statements);
    if merge && let Some(statement) = statements.last_mut() {
        statement.sql_end = statement.raw_end;
    }
}

/// Block depth after `word`, which is followed by the word `next`.
fn blocks_after(word: &str, next: &str, blocks: usize) -> usize {
    if is_any(word, &["CASE"]) || is_any(word, &["BEGIN"]) && !is_any(next, TSQL_BEGIN_STATEMENTS) {
        blocks + 1
    } else if is_any(word, &["END"]) && !is_any(next, &["CONVERSATION"]) {
        blocks.saturating_sub(1)
    } else {
        blocks
    }
}

/// Whether the text after `CREATE` or `ALTER` names an object defined by the rest of the batch.
fn names_tsql_module(full_sql: &str, start: usize, end: usize) -> bool {
    let (mut word, mut after) = tsql_word_after(full_sql, start, end);
    if is_any(word, &["OR"]) {
        (_, after) = tsql_word_after(full_sql, after, end);
        (word, _) = tsql_word_after(full_sql, after, end);
    }
    is_any(word, TSQL_MODULE_KEYWORDS)
}

/// Whether `word` is the `IF` of `DROP TABLE IF EXISTS t` instead of a condition.
fn is_if_exists_clause(full_sql: &str, word: &str, after: usize, end: usize) -> bool {
    let (next, next_end) = tsql_word_after(full_sql, after, end);
    let bytes = full_sql.as_bytes();
    is_any(word, &["IF"])
        && is_any(next, &["EXISTS"])
        && bytes[..end].get(skip_ws_and_comments(bytes, next_end, end)) != Some(&b'(')
}

/// Whether the statement goes on after a `;` at `start`: `IF ...; ELSE ...` is one statement, and
/// so are `BEGIN TRY` and its `BEGIN CATCH`.
fn continues_after_semicolon(full_sql: &str, start: usize, end: usize) -> bool {
    let (word, after) = tsql_word_after(full_sql, start, end);
    is_any(word, &["ELSE"])
        || is_any(word, &["BEGIN"]) && is_any(tsql_word_after(full_sql, after, end).0, &["CATCH"])
}

fn is_any(word: &str, keywords: &[&str]) -> bool {
    keywords
        .iter()
        .any(|keyword| word.eq_ignore_ascii_case(keyword))
}

/// The word after any whitespace and comments at `start` and the offset behind it, or `""`.
fn tsql_word_after(full_sql: &str, start: usize, end: usize) -> (&str, usize) {
    let start = skip_ws_and_comments(full_sql.as_bytes(), start, end);
    let word = tsql_word(&full_sql[start..end]).unwrap_or("");
    (word, start + word.len())
}

/// Length in bytes of the character at `index`.
fn char_len(text: &str, index: usize) -> usize {
    text[index..].chars().next().map_or(1, char::len_utf8)
}

fn pick_statement(statements: &[Statement], caret: usize) -> Option<Statement> {
    if let Some(statement) = statements
        .iter()
        .find(|statement| statement.raw_start <= caret && caret <= statement.raw_end)
    {
        return Some(*statement);
    }
    if let Some(statement) = statements
        .iter()
        .rev()
        .find(|statement| statement.raw_end <= caret)
    {
        return Some(*statement);
    }
    statements.first().copied()
}

fn innermost_query_subquery(
    full_sql: &str,
    statement: Statement,
    caret: usize,
    dialect: SqlDialect,
) -> Option<ExecutionTarget> {
    let bytes = full_sql.as_bytes();
    let end = statement.sql_end;
    let mut stack = Vec::new();
    let mut pairs = Vec::new();
    let mut index = statement.sql_start;

    while index < end {
        if let Some(next) = skip_non_code(bytes, index, end, dialect) {
            index = next;
            continue;
        }
        match bytes[index] {
            b'(' => {
                stack.push(index);
                index += 1;
            }
            b')' => {
                if let Some(open) = stack.pop() {
                    pairs.push((open, index));
                }
                index += 1;
            }
            _ => index += 1,
        }
    }

    pairs.sort_by_key(|(open, close)| close - open);

    for (open, close) in pairs {
        if open < caret && caret <= close {
            let (trim_start, trim_end) = trim_ws_bounds(full_sql, open + 1, close);
            if trim_start >= trim_end {
                continue;
            }
            let keyword_start = skip_ws_and_comments(bytes, trim_start, trim_end);
            if starts_with_keyword(full_sql, keyword_start, trim_end, QUERY_KEYWORDS) {
                return Some(ExecutionTarget {
                    sql: full_sql[trim_start..trim_end].to_string(),
                    range: trim_start..trim_end,
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use infradeck_core::split_batches;

    use super::*;

    fn resolve(
        sql: &str,
        caret: usize,
        mode: QueryExecutionMode,
        dialect: SqlDialect,
    ) -> Option<ExecutionTarget> {
        resolve_execution_target(sql, caret..caret, mode, dialect)
    }

    #[test]
    fn split_execution_statements_handles_semicolons_blank_lines_and_go_batches() {
        assert_eq!(
            split_execution_statements("SELECT * FROM a;\nSELECT * FROM b;", SqlDialect::Postgres),
            vec!["SELECT * FROM a", "SELECT * FROM b"]
        );
        assert_eq!(
            split_execution_statements("SELECT * FROM a\n\nSELECT * FROM b", SqlDialect::Postgres),
            vec!["SELECT * FROM a", "SELECT * FROM b"]
        );
        assert_eq!(
            split_execution_statements(
                "SELECT ';' AS semi;\n-- ;\nSELECT 2;",
                SqlDialect::Postgres
            ),
            vec!["SELECT ';' AS semi", "SELECT 2"]
        );
        assert_eq!(
            split_execution_statements(
                "SELECT 1\nGO\nSELECT 2\n  go  \nSELECT 3",
                SqlDialect::TSql
            ),
            vec!["SELECT 1", "SELECT 2", "SELECT 3"]
        );
        assert!(
            split_execution_statements("  -- only a comment\n", SqlDialect::Postgres).is_empty()
        );
    }

    #[test]
    fn execution_mode_labels_and_serde_names() {
        assert_eq!(
            QueryExecutionMode::SmallestSubqueryOrStatement.label(),
            "Subquery / Statement"
        );
        assert_eq!(QueryExecutionMode::Statement.label(), "Statement");
        assert_eq!(QueryExecutionMode::WholeScript.label(), "Whole script");
        assert_eq!(
            QueryExecutionMode::SmallestSubqueryOrStatement.short_label(),
            "At caret"
        );
        assert_eq!(QueryExecutionMode::Statement.short_label(), "Statement");
        assert_eq!(QueryExecutionMode::WholeScript.short_label(), "Script");
        assert_eq!(
            QueryExecutionMode::default(),
            QueryExecutionMode::SmallestSubqueryOrStatement
        );

        for (mode, name) in [
            (
                QueryExecutionMode::SmallestSubqueryOrStatement,
                "smallest_subquery_or_statement",
            ),
            (QueryExecutionMode::Statement, "statement"),
            (QueryExecutionMode::WholeScript, "whole_script"),
        ] {
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let back: QueryExecutionMode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, mode);
        }
    }

    #[test]
    fn semicolon_separated_statements_pick_the_segment_under_the_caret() {
        let sql = "SELECT *\nFROM \"Conversations\";\n\nSELECT *\nFROM \"DataSources\";\n\nSELECT *\nFROM \"DataSourceNotes\";";
        let expected = [
            "SELECT *\nFROM \"Conversations\"",
            "SELECT *\nFROM \"DataSources\"",
            "SELECT *\nFROM \"DataSourceNotes\"",
        ];

        let first = sql.find("Conversations").unwrap();
        assert_eq!(
            resolve(
                sql,
                first,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            expected[0]
        );

        let first_semicolon = sql.find(';').unwrap();
        let before = resolve(
            sql,
            first_semicolon,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(before.sql, expected[0]);
        let after = resolve(
            sql,
            first_semicolon + 1,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(
            after.sql, expected[0],
            "caret right after `;` stays on that statement"
        );

        let blank = first_semicolon + 2;
        assert_eq!(
            resolve(
                sql,
                blank,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            expected[0],
            "caret on the blank line picks the preceding statement"
        );

        let second_start = sql.find("SELECT *\nFROM \"DataSources\"").unwrap();
        assert_eq!(
            resolve(
                sql,
                second_start,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            expected[1]
        );
        let second_mid = sql.find("DataSources").unwrap();
        assert_eq!(
            resolve(
                sql,
                second_mid,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            expected[1]
        );
        let second_semicolon = sql[second_mid..].find(';').unwrap() + second_mid;
        assert_eq!(
            resolve(
                sql,
                second_semicolon + 1,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            expected[1]
        );

        let third = sql.find("DataSourceNotes").unwrap();
        let target = resolve(
            sql,
            third,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, expected[2]);
        assert_eq!(&sql[target.range], expected[2]);

        let end = sql.len();
        assert_eq!(
            resolve(
                sql,
                end,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            expected[2]
        );
    }

    #[test]
    fn caret_before_the_first_statement_picks_the_first_statement() {
        let sql = "\n\nSELECT 1;\nSELECT 2;";
        let target = resolve(
            sql,
            0,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT 1");
    }

    #[test]
    fn blank_line_separated_statements_without_semicolons() {
        let sql = "SELECT 1\n\nSELECT 2";
        assert_eq!(
            resolve(
                sql,
                2,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            "SELECT 1"
        );
        let second = sql.find("SELECT 2").unwrap() + 3;
        assert_eq!(
            resolve(
                sql,
                second,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            "SELECT 2"
        );
        assert_eq!(
            resolve(
                sql,
                sql.len(),
                QueryExecutionMode::Statement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            "SELECT 2"
        );
        let blank_line = sql.find("\n\n").unwrap() + 1;
        assert_eq!(
            resolve(
                sql,
                blank_line,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            "SELECT 1"
        );
    }

    #[test]
    fn single_newline_without_blank_line_or_keyword_does_not_split() {
        let sql = "SELECT 1\nUNION ALL\nSELECT 2";
        let target = resolve(
            sql,
            sql.find("SELECT 2").unwrap(),
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, sql);
    }

    #[test]
    fn innermost_query_subquery_inside_where_in_clause() {
        let sql = "SELECT * FROM a WHERE id IN (SELECT id FROM b WHERE x = 1)";
        let inner = sql.find("SELECT id FROM b").unwrap() + 4;
        let target = resolve(
            sql,
            inner,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT id FROM b WHERE x = 1");
        assert_eq!(&sql[target.range], target.sql);

        let statement = resolve(
            sql,
            inner,
            QueryExecutionMode::Statement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(statement.sql, sql);

        let outer = sql.find("FROM a").unwrap();
        assert_eq!(
            resolve(
                sql,
                outer,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            sql
        );
    }

    #[test]
    fn innermost_nested_subquery_wins() {
        let sql = "SELECT * FROM a WHERE x IN (SELECT id FROM (SELECT id FROM b) nested)";
        let inner = sql.find("SELECT id FROM b").unwrap();
        let target = resolve(
            sql,
            inner + 2,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT id FROM b");

        let middle = sql.find("SELECT id FROM (").unwrap();
        let target = resolve(
            sql,
            middle + 2,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT id FROM (SELECT id FROM b) nested");
    }

    #[test]
    fn cte_inner_query_and_outer_statement() {
        let sql = "WITH c AS (SELECT * FROM t) SELECT * FROM c";
        let inner = sql.find("SELECT * FROM t").unwrap() + 3;
        let target = resolve(
            sql,
            inner,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT * FROM t");
        assert_eq!(&sql[target.range], "SELECT * FROM t");

        let outer = sql.rfind("SELECT * FROM c").unwrap() + 3;
        let target = resolve(
            sql,
            outer,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, sql);

        let statement = resolve(
            sql,
            inner,
            QueryExecutionMode::Statement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(statement.sql, sql);
    }

    #[test]
    fn non_query_parentheses_are_not_subqueries() {
        let sql = "SELECT * FROM t WHERE id IN (1, 2, 3)";
        let two = sql.find('2').unwrap();
        let target = resolve(
            sql,
            two,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, sql);
    }

    #[test]
    fn non_empty_selection_overrides_every_mode() {
        let sql = "SELECT 1;\nSELECT 2;\nSELECT 3;";
        let start = sql.find("SELECT 2").unwrap();
        let end = start + "SELECT 2".len();
        // Select the statement plus surrounding whitespace; the result trims it.
        let selection_start = start - 1;
        let selection_end = end;
        for mode in QueryExecutionMode::ALL {
            let target = resolve_execution_target(
                sql,
                selection_start..selection_end,
                mode,
                SqlDialect::Postgres,
            )
            .unwrap();
            assert_eq!(target.sql, "SELECT 2");
            assert_eq!(target.range, start..end);

            // Any non-empty selection still wins even when mode is WholeScript.
            let full_selection =
                resolve_execution_target(sql, 0..sql.len(), mode, SqlDialect::Postgres).unwrap();
            assert_eq!(full_selection.sql, sql.trim());
        }
    }

    #[test]
    fn selection_clamps_safely_to_char_boundaries() {
        let sql = "SELECT 'é' AS value";
        let start = sql.find('é').unwrap();
        let target = resolve_execution_target(
            sql,
            start..start + 1,
            QueryExecutionMode::Statement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "é");
        let out_of_bounds = resolve_execution_target(
            sql,
            sql.len() + 10..sql.len() + 20,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(
            out_of_bounds.sql, sql,
            "an out-of-bounds selection clamps instead of panicking"
        );
    }

    #[test]
    fn whole_script_returns_the_entire_buffer() {
        let sql = "\nSELECT 1;\nSELECT 2;\n";
        let target = resolve(
            sql,
            2,
            QueryExecutionMode::WholeScript,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT 1;\nSELECT 2;");
        assert_eq!(target.range, 1..sql.trim_end().len());
        assert!(
            resolve(
                "   \n\t",
                0,
                QueryExecutionMode::WholeScript,
                SqlDialect::Postgres
            )
            .is_none()
        );
    }

    #[test]
    fn semicolons_inside_strings_and_comments_do_not_split() {
        let sql = "SELECT ';' AS semi;\nSELECT 2 -- ;\n;\nSELECT 3;";
        let first = sql.find("';'").unwrap();
        assert_eq!(
            resolve(
                sql,
                first,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            "SELECT ';' AS semi"
        );

        let second = sql.find("SELECT 2").unwrap() + 2;
        assert_eq!(
            resolve(
                sql,
                second,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            "SELECT 2 -- ;"
        );

        let third = sql.find("SELECT 3").unwrap();
        assert_eq!(
            resolve(
                sql,
                third,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres
            )
            .unwrap()
            .sql,
            "SELECT 3"
        );
    }

    #[test]
    fn nested_block_comments_do_not_split_statements() {
        let sql = "SELECT 1 /* outer /* ; */ still ; */ AS x;\nSELECT 2;";
        let first = sql.find("outer").unwrap();
        let target = resolve(
            sql,
            first,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT 1 /* outer /* ; */ still ; */ AS x");
        assert_eq!(
            resolve(
                sql,
                sql.find("SELECT 2").unwrap(),
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres,
            )
            .unwrap()
            .sql,
            "SELECT 2"
        );
    }

    #[test]
    fn comment_only_segments_are_ignored_and_leading_comments_trimmed() {
        let sql = "-- header\n\nSELECT 1;\n/* note */ SELECT 2;";
        let first = resolve(
            sql,
            sql.find("SELECT 1").unwrap(),
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(first.sql, "SELECT 1");
        let second = resolve(
            sql,
            sql.find("SELECT 2").unwrap(),
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(second.sql, "SELECT 2");
    }

    #[test]
    fn a_dollar_inside_a_postgres_identifier_does_not_hide_statements() {
        assert_eq!(
            split_execution_statements(
                "SELECT 1 AS a$$; DELETE FROM t; --$$",
                SqlDialect::Postgres
            ),
            ["SELECT 1 AS a$$", "DELETE FROM t"]
        );
    }

    #[test]
    fn postgres_dollar_quoted_strings_and_double_quotes_do_not_split() {
        let sql = "SELECT $$a;b$$ AS body, \"x\"\"y;\" FROM t;\nSELECT 2;";
        let first = sql.find("a;b").unwrap();
        let target = resolve(
            sql,
            first,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT $$a;b$$ AS body, \"x\"\"y;\" FROM t");

        let tagged = "SELECT $tag$ ; $$ ; $tag$ AS body;\nSELECT 2;";
        assert_eq!(
            resolve(
                tagged,
                tagged.find("$$").unwrap(),
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres,
            )
            .unwrap()
            .sql,
            "SELECT $tag$ ; $$ ; $tag$ AS body"
        );
        assert_eq!(
            resolve(
                tagged,
                tagged.find("SELECT 2").unwrap(),
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres,
            )
            .unwrap()
            .sql,
            "SELECT 2"
        );
    }

    #[test]
    fn tsql_bracket_identifiers_and_go_batches() {
        let sql = "SELECT [a;b]]c] FROM t;\nSELECT 2;";
        let target = resolve(
            sql,
            sql.find("a;b").unwrap(),
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::TSql,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT [a;b]]c] FROM t");

        // In Postgres brackets are not identifier quoting, so `;` splits there.
        let split = resolve(
            "SELECT [a;b] FROM t;\nSELECT 2;",
            5,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::Postgres,
        )
        .unwrap();
        assert_eq!(split.sql, "SELECT [a");

        let batches = "SELECT 1\nGO\nSELECT 2\n  go  \nSELECT 3";
        let target = resolve(
            batches,
            batches.find("SELECT 2").unwrap() + 2,
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::TSql,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT 2");
        let target = resolve(
            batches,
            batches.find("SELECT 3").unwrap(),
            QueryExecutionMode::SmallestSubqueryOrStatement,
            SqlDialect::TSql,
        )
        .unwrap();
        assert_eq!(target.sql, "SELECT 3");
        assert_eq!(
            resolve(
                batches,
                batches.find("SELECT 1").unwrap(),
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::TSql,
            )
            .unwrap()
            .sql,
            "SELECT 1"
        );
    }

    #[test]
    fn strings_and_comments_hide_parentheses_from_subquery_detection() {
        let sql = "SELECT '(SELECT 1)' AS literal WHERE x IN (1) -- (SELECT 2)";
        let inside_literal = sql.find("SELECT 1").unwrap() + 2;
        assert_eq!(
            resolve(
                sql,
                inside_literal,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres,
            )
            .unwrap()
            .sql,
            sql
        );

        let sql = "SELECT /* (SELECT 1) */ * FROM t WHERE x IN (SELECT id FROM t)";
        let in_subquery = sql.find("SELECT id FROM t").unwrap() + 3;
        assert_eq!(
            resolve(
                sql,
                in_subquery,
                QueryExecutionMode::SmallestSubqueryOrStatement,
                SqlDialect::Postgres,
            )
            .unwrap()
            .sql,
            "SELECT id FROM t"
        );
    }

    /// Statement picked in [`QueryExecutionMode::Statement`] with the caret on `needle`.
    fn tsql_statement_at(sql: &str, needle: &str) -> String {
        let caret = sql.find(needle).expect("needle") + 1;
        resolve(sql, caret, QueryExecutionMode::Statement, SqlDialect::TSql)
            .expect("statement")
            .sql
    }

    fn tsql_statements(sql: &str) -> Vec<&str> {
        split_statements(sql, SqlDialect::TSql)
            .into_iter()
            .map(|statement| &sql[statement.sql_start..statement.sql_end])
            .collect()
    }

    fn requests(sql: &str, dialect: SqlDialect) -> Vec<String> {
        let requests = execution_requests(sql, dialect).expect("valid GO counts");
        requests.iter().map(ToString::to_string).collect()
    }

    fn tsql_requests(sql: &str) -> Vec<String> {
        requests(sql, SqlDialect::TSql)
    }

    #[test]
    fn tsql_batches_are_sent_whole() {
        for batch in [
            "DECLARE @id int = 5; SELECT @id;",
            "SELECT 1\n\nSELECT 2",
            "CREATE PROCEDURE p AS\nSELECT 1;\n\nDELETE FROM t;",
            "MERGE t USING s ON t.id = s.id WHEN MATCHED THEN DELETE;",
            "IF @a = 1 SELECT 1; ELSE SELECT 2;",
            "BEGIN TRY SELECT 1; END TRY BEGIN CATCH THROW; END CATCH;",
            "-- header\nSELECT 1;",
        ] {
            assert_eq!(tsql_requests(batch), [batch]);
            assert_eq!(
                tsql_requests(&format!("{batch}\nGO\nSELECT 3;\n")),
                [batch, "SELECT 3;"]
            );
        }
    }

    #[test]
    fn go_lines_are_the_ones_the_provider_knows() {
        for script in [
            "SELECT 1\ngo\nSELECT 2",
            "SELECT 1\r\n\tGo  \r\nSELECT 2",
            "SELECT 1\nGO -- done\nSELECT 2",
            "SELECT 1\n/* x */ GO /* y */\nSELECT 2",
            "SELECT (1\nGO\nSELECT 2",
            "SELECT 'a\nGO\nb'",
            "SELECT 1 AS \"a\nGO\nb\"",
            "SELECT 1 AS [a\nGO\nb]",
            "SELECT 1 AS [it's]\nGO\nSELECT 'x\nGO\ny'",
            "/*\nGO\n/* GO */\nGO\n*/ SELECT 1",
            "SELECT 1 -- GO\nSELECT 2",
            "SELECT 1\nGO x\nSELECT 2",
            "GO\nGO\nSELECT 'é'\nGO\nGO",
            "SELECT 1\nGO /*\nDELETE FROM t;\n--*/",
            "SELECT 1\nGO '\nDELETE FROM t --'",
            "SELECT 'a\nb' go\nWHERE 1 = 0",
        ] {
            let expected = split_batches(script);
            assert_eq!(tsql_requests(script), expected, "{script:?}");
            for batch in expected {
                assert_eq!(split_batches(batch), [batch], "the provider splits again");
            }
        }
    }

    #[test]
    fn go_count_repeats_the_batch_before_it() {
        assert_eq!(
            tsql_requests("INSERT t DEFAULT VALUES;\nGO 5\nSELECT 1"),
            [&["INSERT t DEFAULT VALUES;"; 5][..], &["SELECT 1"]].concat()
        );
        assert_eq!(tsql_requests("SELECT 1\nGO 2 -- 9 times"), ["SELECT 1"; 2]);
        assert_eq!(tsql_requests("SELECT 1\nGO /* 9 */ 2"), ["SELECT 1"; 2]);
        // Only the line that ends the batch counts; the others end empty batches.
        assert_eq!(
            tsql_requests("GO 4\nSELECT 1\n\nGO 2\nGO 3\n"),
            ["SELECT 1"; 2]
        );
        assert_eq!(
            tsql_requests(&format!("SELECT 1\nGO {MAX_GO_COUNT}")).len(),
            MAX_GO_COUNT
        );
    }

    #[test]
    fn a_go_that_opens_a_comment_does_not_make_the_comment_run() {
        let script = "SELECT 1\nGO /*\nDELETE FROM t;\n--*/";
        assert_eq!(tsql_statements(script), [script]);
        assert_eq!(tsql_statement_at(script, "DELETE"), script);
    }

    #[test]
    fn go_counts_out_of_range_refuse_the_whole_script() {
        for count in ["0", "1001", "99999999999999999999999999"] {
            let script = format!("SELECT 1\nGO\nSELECT 2\nGO {count}");
            let message = execution_requests(&script, SqlDialect::TSql).expect_err("refused");
            assert!(message.contains(&format!("GO {count} ")), "{message}");
            assert!(message.contains("between 1 and 1000"), "{message}");
        }
    }

    #[test]
    fn text_without_statements_is_sent_unchanged() {
        for text in ["-- note", "GO", "-- note\nGO 5000"] {
            assert_eq!(tsql_requests(text), [text]);
        }
        assert_eq!(
            tsql_requests("SELECT 1\nGO\n-- done\nGO\n"),
            ["SELECT 1"],
            "comment-only batches are skipped"
        );
    }

    #[test]
    fn postgres_requests_are_still_statements() {
        assert_eq!(
            requests("SELECT 1;\n\nSELECT 2;", SqlDialect::Postgres),
            ["SELECT 1", "SELECT 2"]
        );
        assert_eq!(
            requests(" SELECT 1; ", SqlDialect::Postgres),
            [" SELECT 1; "],
            "a single statement is sent as written"
        );
        assert_eq!(
            requests("SELECT 1\nGO 5000", SqlDialect::Postgres),
            ["SELECT 1\nGO 5000"]
        );
        // T-SQL block words mean nothing in PostgreSQL.
        assert_eq!(
            split_execution_statements("BEGIN; SELECT 1;\n\nSELECT 2; END;", SqlDialect::Postgres),
            ["BEGIN", "SELECT 1", "SELECT 2", "END"]
        );
    }

    #[test]
    fn a_carriage_return_ends_a_line_comment_as_it_does_on_the_server() {
        // For the server this is one harmless `SELECT` with a string behind it.
        let sql = "SELECT 1 -- \r'\n; DELETE FROM t; --'";
        assert!(is_read_only_dialect(sql, Dialect::Postgres));
        assert_eq!(requests(sql, SqlDialect::Postgres), [sql]);
        // The `;` behind the comment is code.
        let sql = "SELECT 1 -- note\r; DELETE FROM t";
        assert_eq!(
            requests(sql, SqlDialect::Postgres),
            ["SELECT 1 -- note", "DELETE FROM t"]
        );
        assert_eq!(
            tsql_statement_at("SELECT 1 -- note\r; DELETE FROM t", "SELECT"),
            "SELECT 1 -- note"
        );
    }

    #[test]
    fn a_read_only_script_is_never_cut_into_writes() {
        let part = |sql: &str| sql.to_string();
        let sql = "SELECT 'a; DELETE FROM t'";
        let wrong_cut = [part("SELECT 'a"), part("DELETE FROM t'")];
        let message = ensure_same_meaning(sql, &wrong_cut).expect_err("a write came out");
        assert!(message.contains("Nothing was run"), "{message}");

        let reads = [part("SELECT 1"), part("SELECT 2")];
        assert_eq!(ensure_same_meaning("SELECT 1; SELECT 2", &reads), Ok(()));
        let writes = [part("SELECT 1"), part("DELETE FROM t")];
        assert_eq!(
            ensure_same_meaning("SELECT 1; DELETE FROM t", &writes),
            Ok(()),
            "the user confirmed a script that writes"
        );
    }

    #[test]
    fn postgres_escape_strings_do_not_split() {
        let update = r"UPDATE t SET note = E'it\'s; ok' WHERE id = 1";
        assert_eq!(requests(update, SqlDialect::Postgres), [update]);
        // Without the prefix a backslash is an ordinary character.
        assert_eq!(
            requests(r"SELECT 'a\'; SELECT 2", SqlDialect::Postgres),
            [r"SELECT 'a\'", "SELECT 2"]
        );
    }

    #[test]
    fn keywords_directly_behind_a_number_count() {
        let sql = "SELECT CASE WHEN a = 1 THEN 1 ELSE 0END FROM t; DELETE FROM t;";
        assert_eq!(
            tsql_statement_at(sql, "SELECT"),
            "SELECT CASE WHEN a = 1 THEN 1 ELSE 0END FROM t"
        );
    }

    #[test]
    fn tsql_modules_are_one_statement_up_to_go() {
        for header in [
            "CREATE PROCEDURE dbo.p AS",
            "create proc p as",
            "ALTER PROC p AS",
            "CREATE OR ALTER PROCEDURE p AS",
            "CREATE /* new */ OR -- or not\n ALTER FUNCTION f() RETURNS int AS",
            "ALTER TRIGGER trg ON t AFTER INSERT AS",
            "CREATE VIEW v AS",
        ] {
            let module = format!("{header}\nSELECT 1;\n\nDELETE FROM t;");
            let sql = format!("SELECT 0;\n{module}\nGO\nSELECT 9;");
            assert_eq!(tsql_statements(&sql), ["SELECT 0", &module, "SELECT 9"]);
            assert_eq!(tsql_statement_at(&sql, "DELETE"), module);
        }
    }

    #[test]
    fn a_module_keeps_its_header_comment() {
        let sql = "SELECT 0;\n\n-- Author: x\nCREATE PROC p AS SELECT 1;";
        assert_eq!(
            tsql_statement_at(sql, "PROC"),
            "-- Author: x\nCREATE PROC p AS SELECT 1;"
        );
    }

    #[test]
    fn a_module_after_an_unterminated_statement_is_not_cut() {
        // The server refuses this batch as a whole, so nothing of the body may run on its own.
        let sql = "SET ANSI_NULLS ON\nCREATE PROC p AS SELECT 1; DELETE FROM t;";
        assert_eq!(tsql_statements(sql), [sql]);
    }

    #[test]
    fn similar_create_and_alter_statements_still_split() {
        assert_eq!(
            tsql_statements("CREATE TABLE t (id int); INSERT t VALUES (1);"),
            ["CREATE TABLE t (id int)", "INSERT t VALUES (1)"]
        );
        assert_eq!(
            tsql_statements("CREATE PARTITION FUNCTION f (int) AS RANGE FOR VALUES (1); SELECT 1"),
            [
                "CREATE PARTITION FUNCTION f (int) AS RANGE FOR VALUES (1)",
                "SELECT 1"
            ]
        );
        assert_eq!(
            tsql_statements("GRANT CREATE TABLE, CREATE PROCEDURE TO dev; DROP TABLE t;"),
            [
                "GRANT CREATE TABLE, CREATE PROCEDURE TO dev",
                "DROP TABLE t"
            ]
        );
        assert_eq!(
            tsql_statements("ALTER TABLE t DISABLE TRIGGER trg; DELETE FROM t;"),
            ["ALTER TABLE t DISABLE TRIGGER trg", "DELETE FROM t"]
        );
    }

    #[test]
    fn tsql_blocks_are_not_cut_at_inner_semicolons() {
        for block in [
            "BEGIN SELECT 1; SELECT 2; END",
            "BEGIN\n  SELECT 1;\n\n  DELETE FROM t;\n  BEGIN SELECT 2; END;\nEND",
            "BEGIN TRY SELECT 1; END TRY\nBEGIN CATCH SELECT 2; THROW; END CATCH",
            "WHILE @i < 3 BEGIN SET @i += 1; PRINT @i; END",
            "BEGIN BEGIN TRAN; DELETE FROM t; COMMIT; END",
            "BEGIN BEGIN DISTRIBUTED TRAN; DELETE FROM t; COMMIT; END",
            "BEGIN SELECT CASE WHEN 1 = 1 THEN 1 END; SELECT @end, end_date, [end]; END",
            "BEGIN END CONVERSATION @h; DELETE FROM t; END",
            "BEGIN SELECT 'END'; -- END\n /* END */ DELETE FROM t; END",
        ] {
            let sql = format!("SELECT 0; {block};\nSELECT 9;");
            assert_eq!(tsql_statements(&sql), ["SELECT 0", block, "SELECT 9"]);
        }
        // An unfinished block takes the rest of its batch, which the server then refuses.
        let open = "BEGIN SELECT 1; DELETE FROM t;";
        assert_eq!(tsql_statements(&format!("{open}\nGO\nSELECT 9")).len(), 2);
    }

    #[test]
    fn tsql_transactions_and_case_do_not_open_a_lasting_block() {
        assert_eq!(
            tsql_statements(
                "BEGIN TRAN; begin transaction t1; BEGIN DISTRIBUTED TRANSACTION; COMMIT;"
            ),
            [
                "BEGIN TRAN",
                "begin transaction t1",
                "BEGIN DISTRIBUTED TRANSACTION",
                "COMMIT"
            ]
        );
        assert_eq!(
            tsql_statements("SELECT CASE WHEN a = 1 THEN 1 ELSE 2 END FROM t; DELETE FROM t;"),
            [
                "SELECT CASE WHEN a = 1 THEN 1 ELSE 2 END FROM t",
                "DELETE FROM t"
            ]
        );
    }

    #[test]
    fn tsql_merge_keeps_its_semicolon() {
        let merge = "MERGE t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = 1;";
        let sql = format!("SELECT 1; -- next\n{merge}\nSELECT 2;");
        assert_eq!(tsql_statements(&sql), ["SELECT 1", merge, "SELECT 2"]);
        let with_cte = "WITH s AS (SELECT 1 AS id) MERGE t USING s ON t.id = s.id \
                        WHEN MATCHED THEN DELETE;";
        assert_eq!(tsql_statement_at(with_cte, "MERGE"), with_cte);
    }

    #[test]
    fn tsql_if_keeps_its_body_and_its_else() {
        for statement in [
            "IF @a = 1 SELECT 1; ELSE DELETE FROM t",
            "IF @a = 1 SELECT 1;\n\n-- otherwise\nELSE\n\nDELETE FROM t",
            "IF @a = 1 BEGIN SELECT 1; END; ELSE BEGIN DELETE FROM t; END",
            "IF @a = 1 SELECT 1; ELSE IF @a = 2 SELECT 2; ELSE DELETE FROM t",
            "IF NOT EXISTS (SELECT 1 FROM t)\n\nDELETE FROM t",
            "WHILE EXISTS (SELECT 1 FROM t)\n\nDELETE TOP (10) FROM t",
        ] {
            let sql = format!("{statement};\n\nSELECT 9;");
            assert_eq!(tsql_statements(&sql), [statement, "SELECT 9"]);
            assert_eq!(tsql_statement_at(&sql, "DELETE"), statement);
        }
    }

    #[test]
    fn tsql_blank_lines_still_split_finished_statements() {
        for (first, second) in [
            ("SELECT 1", "SELECT 2"),
            ("IF @a = 1\n  PRINT 'x'", "DELETE FROM t"),
            ("DROP TABLE IF EXISTS t", "SELECT 2"),
            ("BEGIN SELECT 1 END", "DELETE FROM t"),
        ] {
            let sql = format!("{first}\n\n{second}");
            assert_eq!(tsql_statements(&sql), [first, second]);
        }
    }

    #[test]
    fn tsql_scanning_survives_any_character() {
        for sql in [
            "SELECT €\u{a0}'é';\u{a0}SELECT 'ü' AS ñ;",
            "BEGIN",
            "IF",
            "CREATE OR",
            "END; END; SELECT 1",
            "SELECT [open",
            "SELECT 'open",
            "/* open",
            "GO 5\u{a0}",
        ] {
            for caret in 0..=sql.len() {
                let _ = resolve(sql, caret, QueryExecutionMode::default(), SqlDialect::TSql);
            }
            let _ = execution_requests(sql, SqlDialect::TSql);
        }
    }
}
