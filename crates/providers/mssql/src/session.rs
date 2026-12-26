//! The shared connection, what the user left on it, and what is lost with it.
//!
//! Infradeck caps large results with `SET ROWCOUNT`, but that option belongs to the user as well:
//! `SET ROWCOUNT 1000` before a `DELETE` limits the rows it removes. SQL Server has no function
//! that returns the current value, so [`UserRowcount`] follows it through the batches the user runs.
//!
//! A closed connection also ends the user's transaction, and every write after it is saved at once.
//! [`SharedLoss`] remembers that, so the console says so before it goes on over a new connection.

use std::sync::{Arc, PoisonError};

use infradeck_core::sql_lex;
use infradeck_core::{CoreError, CoreResult, Dialect, TabularResult, sql_guard};

use crate::conn::MssqlClient;

/// Shown after the connection was closed while the user had a transaction open.
const LOST_TRANSACTION: &str = "the connection was closed while a transaction was open, so SQL \
                                Server rolled back everything that was not committed; temporary \
                                tables, SET options and the database chosen with USE are gone too. \
                                Nothing was run now; run ROLLBACK, then start the transaction again";

/// Shown when the user commits a transaction that was lost with its connection.
const LOST_COMMIT: &str = "nothing was committed now: the connection was closed while the \
                           transaction was open, so SQL Server rolled back everything that was not \
                           committed";

/// Shown once after the connection was closed while the user had changed its settings.
const LOST_SETTINGS: &str = "the connection was closed, so SQL Server reset the session: temporary \
                             tables, SET options and the database chosen with USE are gone. Nothing \
                             was run now; restore what you need, then run the statement again";

/// One physical connection and what is known about the state the user left on it.
pub(crate) struct Session {
    pub(crate) client: MssqlClient,
    pub(crate) rowcount: UserRowcount,
    pub(crate) stakes: Stakes,
    /// Whether the server has to be asked if a transaction is open.
    pub(crate) transaction_unclear: bool,
}

/// What the user loses with a connection. Dropping it for any reason records that in `loss`.
pub(crate) struct Stakes {
    /// Whether a transaction is open, or may be.
    pub(crate) transaction: bool,
    /// Whether the user has temporary tables or changed settings that matter to later statements.
    settings: bool,
    loss: SharedLoss,
}

impl Drop for Stakes {
    fn drop(&mut self) {
        self.loss.raise(match self {
            Self {
                transaction: true, ..
            } => Loss::Transaction,
            Self { settings: true, .. } => Loss::Settings,
            _ => Loss::Nothing,
        });
    }
}

impl Session {
    /// Wraps a new connection, which starts without a row limit, and records in `loss` what the
    /// user loses with it.
    pub(crate) fn new(client: MssqlClient, loss: SharedLoss) -> Self {
        Self {
            client,
            rowcount: UserRowcount::Known(0),
            stakes: Stakes {
                transaction: false,
                settings: false,
                loss,
            },
            transaction_unclear: false,
        }
    }

    /// Remembers what `batch` may leave on the session. Has to be called before it is sent.
    pub(crate) fn note_batch(&mut self, batch: &str) {
        let words = code_words(batch);
        self.stakes.transaction |= opens_transaction(&words);
        self.stakes.settings |= changes_settings(&words);
        self.transaction_unclear |= may_change_transaction(&words);
    }
}

/// What the user lost with a connection and does not know yet. Greater values matter more.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Loss {
    #[default]
    Nothing,
    /// Temporary tables or settings. The next statement reports it.
    Settings,
    /// A transaction. It was reported. Reads work again, the rest waits for `ROLLBACK` or `COMMIT`.
    ReportedTransaction,
    /// A transaction. The next statement reports it.
    Transaction,
}

/// The [`Loss`] of a provider, shared with its session.
#[derive(Debug, Clone, Default)]
pub(crate) struct SharedLoss(Arc<std::sync::Mutex<Loss>>);

impl SharedLoss {
    fn raise(&self, loss: Loss) {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *current = loss.max(*current);
    }

    /// Answers the user's `batches` in place of what was lost, or returns `None` when they can run.
    pub(crate) fn answer(&self, batches: &[String]) -> Option<CoreResult<TabularResult>> {
        let mut loss = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let refuse = |message: &str| Some(Err(CoreError::Query(message.to_string())));
        match *loss {
            Loss::Nothing => return None,
            Loss::Settings => {
                *loss = Loss::Nothing;
                return refuse(LOST_SETTINGS);
            }
            Loss::ReportedTransaction | Loss::Transaction => {}
        }
        match transaction_end(batches) {
            Some(TransactionEnd::Rollback) => {
                *loss = Loss::Nothing;
                Some(Ok(TabularResult::empty()))
            }
            Some(TransactionEnd::Commit) => {
                *loss = Loss::Nothing;
                refuse(LOST_COMMIT)
            }
            None if *loss == Loss::ReportedTransaction
                && batches
                    .iter()
                    .all(|batch| sql_guard::is_read_only_dialect(batch, Dialect::TSql)) =>
            {
                None
            }
            None => {
                *loss = Loss::ReportedTransaction;
                refuse(LOST_TRANSACTION)
            }
        }
    }
}

/// How a request that does nothing else ends the user's transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionEnd {
    Commit,
    Rollback,
}

/// Recognizes a request that is only `COMMIT` or `ROLLBACK`, without the name of a savepoint.
fn transaction_end(batches: &[String]) -> Option<TransactionEnd> {
    let [batch] = batches else {
        return None;
    };
    let mut words = code_words(batch);
    words.retain(|word| word != ";");
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let end = match words.first() {
        Some(&"COMMIT") => TransactionEnd::Commit,
        Some(&"ROLLBACK") => TransactionEnd::Rollback,
        _ => return None,
    };
    matches!(words[1..], [] | ["TRAN" | "TRANSACTION" | "WORK"]).then_some(end)
}

/// The `SET ROWCOUNT` value the user left on a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UserRowcount {
    /// The value, where `0` means no limit.
    Known(u64),
    /// The option was set in a way Infradeck cannot follow, so it must not be touched.
    Unknown,
}

/// A temporary `SET ROWCOUNT` around one batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RowcountCap {
    /// Limit while the batch runs.
    pub(crate) limit: u64,
    /// Value to put back afterwards.
    pub(crate) restore: u64,
}

/// Objects whose definition is the whole batch and is stored instead of run.
const MODULE_WORDS: &[&str] = &["PROC", "PROCEDURE", "FUNCTION", "TRIGGER", "VIEW"];

/// Words that start a statement which returns rows or can change something.
const STATEMENT_WORDS: &[&str] = &[
    "ALTER", "BACKUP", "BULK", "COMMIT", "CREATE", "DBCC", "DELETE", "DENY", "DROP", "EXEC",
    "EXECUTE", "GRANT", "INSERT", "KILL", "MERGE", "RESTORE", "REVOKE", "SELECT", "TRUNCATE",
    "UPDATE",
];

/// Other words that often start a batch. A first word in neither list counts as the name of a
/// procedure, because `EXEC` is optional there.
const OTHER_FIRST_WORDS: &[&str] = &[
    "BEGIN",
    "DECLARE",
    "IF",
    "PRINT",
    "RAISERROR",
    "ROLLBACK",
    "SAVE",
    "SET",
    "THROW",
    "USE",
    "WAITFOR",
    "WHILE",
    "WITH",
];

/// Words that make it uncertain whether a `SET ROWCOUNT` in the same batch takes effect.
const UNCERTAIN_WORDS: &[&str] = &["GOTO", "RETURN", "TRY", "CREATE", "ALTER", "THROW"];

/// `SET` options that change what later statements do. All `ANSI_` options belong to them as well.
const LASTING_OPTIONS: &[&str] = &[
    "CONCAT_NULL_YIELDS_NULL",
    "CONTEXT_INFO",
    "DATEFIRST",
    "DATEFORMAT",
    "IDENTITY_INSERT",
    "IMPLICIT_TRANSACTIONS",
    "LANGUAGE",
    "LOCK_TIMEOUT",
    "NOEXEC",
    "PARSEONLY",
    "QUOTED_IDENTIFIER",
    "ROWCOUNT",
    "TRANSACTION",
    "XACT_ABORT",
];

impl UserRowcount {
    /// The value after the user's `batch` ran, `succeeded` telling whether it had no error.
    pub(crate) fn after_batch(self, batch: &str, succeeded: bool) -> Self {
        let words = code_words(batch);
        if defines_module(&words) {
            // A `SET ROWCOUNT` in the body runs with the module, whose end undoes it.
            return self;
        }
        let Some(position) = words
            .windows(2)
            .rposition(|pair| pair[0] == "SET" && pair[1] == "ROWCOUNT")
        else {
            return self;
        };
        // As the last statement of the batch it cannot be in a block. An `IF` before it can only
        // include it when nothing ends the statement in between, and `END` also closes a `CASE`.
        let is_last = words.iter().skip(position + 3).all(|word| word == ";");
        let is_own_statement = match position.checked_sub(1).map(|before| words[before].as_str()) {
            Some("END") => !words.iter().any(|word| word == "CASE"),
            before => before == Some(";"),
        };
        let certain = succeeded
            && !words.iter().any(|word| match word.as_str() {
                "IF" | "WHILE" => !(is_last && is_own_statement),
                word => UNCERTAIN_WORDS.contains(&word),
            });
        words
            .get(position + 2)
            .and_then(|value| value.parse().ok())
            .filter(|_| certain)
            .map_or(Self::Unknown, Self::Known)
    }

    /// The change that caps a batch at `limit` rows, or `None` when the session must stay as it is
    /// because the user's own limit is lower already or not known.
    pub(crate) fn cap(self, limit: u64) -> Option<RowcountCap> {
        match self {
            Self::Known(user) if user == 0 || user > limit => Some(RowcountCap {
                limit,
                restore: user,
            }),
            _ => None,
        }
    }
}

/// Whether another statement besides the one with an error can have run in `batch`.
///
/// T-SQL needs no `;` between statements, so this counts the words that start one. It may find too
/// many, as in `INSERT ... SELECT`, which is the safe side for a warning. A procedure or a loop runs
/// several statements by itself.
pub(crate) fn may_run_several_statements(batch: &str) -> bool {
    let words = code_words(batch);
    let starts = words
        .iter()
        .filter(|word| STATEMENT_WORDS.contains(&word.as_str()));
    !defines_module(&words)
        && (starts.count() > 1 || contains(&words, &["WHILE", "GOTO"]) || calls_procedure(&words))
}

/// Whether a limited number of rows would change values instead of only cutting the result.
///
/// `SELECT @total += amount FROM orders` reads every row and returns none, `@@ROWCOUNT` tells how
/// many there were, and `FOR JSON` and `FOR XML` build one text from all of them.
pub(crate) fn depends_on_every_row(batch: &str) -> bool {
    let words = code_words(batch);
    let assigns_variable = |start: usize| {
        words[start + 1..]
            .iter()
            .find(|word| {
                !matches!(
                    word.as_str(),
                    "ALL" | "DISTINCT" | "PERCENT" | "TIES" | "TOP" | "WITH"
                ) && !word.starts_with(|first: char| first.is_ascii_digit())
            })
            .is_some_and(|word| word.starts_with('@'))
    };
    contains(&words, &["@@ROWCOUNT", "ROWCOUNT_BIG"])
        || words
            .windows(2)
            .any(|pair| pair[0] == "FOR" && matches!(pair[1].as_str(), "JSON" | "XML"))
        || (0..words.len()).any(|index| words[index] == "SELECT" && assigns_variable(index))
}

fn contains(words: &[String], wanted: &[&str]) -> bool {
    words.iter().any(|word| wanted.contains(&word.as_str()))
}

/// Whether a batch creates or alters a module. The server only allows that at its very start.
fn defines_module(words: &[String]) -> bool {
    let mut words = words.iter().map(String::as_str);
    let object = match (words.next(), words.next()) {
        (Some("CREATE"), Some("OR")) => words.nth(1),
        (Some("CREATE" | "ALTER"), object) => object,
        _ => None,
    };
    object.is_some_and(|object| MODULE_WORDS.contains(&object))
}

/// Whether a batch runs a procedure or a text, with or without the word `EXEC`.
fn calls_procedure(words: &[String]) -> bool {
    let is_name = |first: &String| {
        !STATEMENT_WORDS.contains(&first.as_str()) && !OTHER_FIRST_WORDS.contains(&first.as_str())
    };
    contains(words, &["EXEC", "EXECUTE"]) || words.first().is_some_and(is_name)
}

/// Whether a batch opens a transaction by itself or lets every later statement open one.
fn opens_transaction(words: &[String]) -> bool {
    let begins = words.windows(2).any(|pair| {
        pair[0] == "BEGIN" && matches!(pair[1].as_str(), "DISTRIBUTED" | "TRAN" | "TRANSACTION")
    });
    !defines_module(words)
        && (begins || contains(words, &["ANSI_DEFAULTS", "IMPLICIT_TRANSACTIONS"]))
}

/// Whether a transaction can be open after a successful batch and was not before, or the reverse.
fn may_change_transaction(words: &[String]) -> bool {
    !defines_module(words)
        && (opens_transaction(words)
            || contains(words, &["COMMIT", "ROLLBACK"])
            || calls_procedure(words))
}

/// Whether a batch leaves something on the session that a new connection does not have.
fn changes_settings(words: &[String]) -> bool {
    let changes = |pair: &[String]| {
        let next = pair[1].as_str();
        match pair[0].as_str() {
            "SET" => next.starts_with("ANSI_") || LASTING_OPTIONS.contains(&next),
            // `OPTION (USE HINT (...))` and `USE PLAN` belong to a query.
            "USE" => !matches!(next, "HINT" | "PLAN"),
            "EXEC" | "EXECUTE" => next == "AS",
            _ => false,
        }
    };
    !defines_module(words)
        && (words.windows(2).any(changes) || words.iter().any(|word| word.starts_with('#')))
}

/// Upper-case words of a T-SQL batch without its string literals and comments.
///
/// A quoted name becomes `[]`, and a `;` stays when there is a word before it.
fn code_words(batch: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut rest = batch;
    while let Some(current) = rest.chars().next() {
        let bytes = rest.as_bytes();
        let len = if let Some(word) = sql_lex::tsql_word(rest) {
            words.push(word.to_ascii_uppercase());
            word.len()
        } else if rest.starts_with("--") {
            sql_lex::line_comment_len(bytes)
        } else if rest.starts_with("/*") {
            block_comment_len(bytes)
        } else {
            match current {
                '\'' => quoted_len(bytes, b'\''),
                '"' | '[' => {
                    words.push("[]".to_string());
                    quoted_len(bytes, if current == '[' { b']' } else { b'"' })
                }
                _ => {
                    if current == ';' && !words.is_empty() {
                        words.push(";".to_string());
                    }
                    current.len_utf8()
                }
            }
        };
        rest = &rest[len..];
    }
    words
}

/// Length of the quoted text at the start of `rest`, in which a doubled `quote` stands for itself.
fn quoted_len(rest: &[u8], quote: u8) -> usize {
    let mut at = 1;
    while at < rest.len() {
        if rest[at] != quote {
            at += 1;
        } else if rest.get(at + 1) == Some(&quote) {
            at += 2;
        } else {
            return at + 1;
        }
    }
    rest.len()
}

/// Length of the block comment at the start of `rest`, which may contain others.
fn block_comment_len(rest: &[u8]) -> usize {
    let mut depth = 0usize;
    let mut at = 0;
    while at < rest.len() {
        match rest.get(at..at + 2) {
            Some(b"/*") => depth += 1,
            Some(b"*/") => depth -= 1,
            _ => {
                at += 1;
                continue;
            }
        }
        at += 2;
        if depth == 0 {
            return at;
        }
    }
    rest.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(batch: &str) -> UserRowcount {
        UserRowcount::Known(7).after_batch(batch, true)
    }

    #[test]
    fn batches_without_set_rowcount_keep_the_value() {
        for batch in [
            "SELECT @@ROWCOUNT",
            "SELECT rowcount FROM stats",
            "SET NOCOUNT ON; DELETE FROM t",
            "SELECT 'SET ROWCOUNT 5'",
            "EXEC('it''s SET ROWCOUNT 5')",
            "SELECT 1 -- SET ROWCOUNT 5",
            "/* /* */ SET ROWCOUNT 5 */ SELECT 1",
            "SELECT 1 AS [SET ROWCOUNT 5]",
            "CREATE PROC p AS SET ROWCOUNT 5",
            "/* v2 */ alter procedure p as set rowcount 100; delete from t; set rowcount 0;",
            "CREATE OR ALTER TRIGGER r ON t AFTER INSERT AS SET ROWCOUNT 5",
        ] {
            assert_eq!(after(batch), UserRowcount::Known(7), "{batch}");
            assert_eq!(
                UserRowcount::Unknown.after_batch(batch, false),
                UserRowcount::Unknown
            );
        }
    }

    #[test]
    fn the_last_set_rowcount_wins() {
        assert_eq!(after("set rowcount 10"), UserRowcount::Known(10));
        assert_eq!(
            after("SET ROWCOUNT 10;\nDELETE FROM t;\nSET /* off */ ROWCOUNT 0;"),
            UserRowcount::Known(0)
        );
        assert_eq!(after("SELECT 1SET ROWCOUNT 5"), UserRowcount::Known(5));
    }

    #[test]
    fn an_unconditional_reset_at_the_end_is_certain() {
        for batch in [
            "SET ROWCOUNT 1000\nWHILE 1 = 1\nBEGIN\n  DELETE FROM log WHERE day < '2020'\n  \
             IF @@ROWCOUNT = 0 BREAK\nEND\nSET ROWCOUNT 0",
            "IF @a = 1 SET ROWCOUNT 5; SET ROWCOUNT 0;",
        ] {
            assert_eq!(after(batch), UserRowcount::Known(0), "{batch}");
        }
    }

    #[test]
    fn values_that_cannot_be_followed_are_unknown() {
        for batch in [
            "DECLARE @n int = 5; SET ROWCOUNT @n",
            "IF @a = 1 SET ROWCOUNT 5",
            "IF @a = 1 SELECT 1 ELSE SET ROWCOUNT 5",
            "IF @a = CASE WHEN 1 = 1 THEN 1 END SET ROWCOUNT 5",
            "IF @a = 1 BEGIN SELECT 1; SET ROWCOUNT 5; END",
            "IF @a = 1 RETURN; SET ROWCOUNT 5",
            "BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH; SET ROWCOUNT 5",
            "CREATE TABLE t (a int); SET ROWCOUNT 5",
            "SET ROWCOUNT 5; GRANT CREATE PROCEDURE TO dev",
        ] {
            assert_eq!(after(batch), UserRowcount::Unknown, "{batch}");
        }
        assert_eq!(
            UserRowcount::Known(0).after_batch("SET ROWCOUNT 5; SELECT 1 / 0", false),
            UserRowcount::Unknown,
            "a failed batch may have stopped before or after the SET"
        );
    }

    #[test]
    fn batches_with_several_statements_are_noticed() {
        for batch in [
            "DELETE FROM queue; SELECT * FROM custmers",
            "DELETE FROM queue SELECT * FROM custmers",
            "BEGIN TRAN UPDATE t SET a = 1 COMMIT",
            "exec a\nexec b",
            // A procedure or a loop runs several statements by itself.
            "EXEC p",
            "dbo.p 1",
            "[dbo].[p]",
            "WHILE @n > 0 UPDATE TOP (100) t SET a = 1",
        ] {
            assert!(may_run_several_statements(batch), "{batch}");
        }
        for batch in [
            "UPDATE t\nSET a = 1 -- not a DELETE\nWHERE b = 'DROP';",
            "DECLARE @id int = 5; DELETE FROM t WHERE id = @id",
            "CREATE PROCEDURE p AS DELETE FROM t; SELECT 1",
            "",
        ] {
            assert!(!may_run_several_statements(batch), "{batch}");
        }
    }

    #[test]
    fn batches_that_need_every_row_are_noticed() {
        for batch in [
            "DECLARE @total money = 0; SELECT @total += amount FROM orders; SELECT @total",
            "SELECT TOP (5) WITH TIES @a = a FROM t ORDER BY a",
            "SELECT DISTINCT @a = a FROM t",
            "SELECT * FROM t; SELECT @@ROWCOUNT",
            "SELECT * FROM t; SELECT rowcount_big()",
            "SELECT * FROM t FOR JSON AUTO",
        ] {
            assert!(depends_on_every_row(batch), "{batch}");
        }
        for batch in [
            "DECLARE @id int = 5; SELECT TOP 10 * FROM t WHERE id > @id",
            "SELECT a, '@@ROWCOUNT' FROM t",
            "SELECT [@a] FROM t",
        ] {
            assert!(!depends_on_every_row(batch), "{batch}");
        }
    }

    #[test]
    fn batches_that_can_change_the_transaction_are_noticed() {
        for (batch, opens) in [
            ("BEGIN TRAN; UPDATE t SET a = 1", true),
            ("SELECT 1BEGIN DISTRIBUTED TRANSACTION", true),
            ("SET IMPLICIT_TRANSACTIONS ON", true),
            ("COMMIT", false),
            ("IF @@TRANCOUNT > 0 ROLLBACK", false),
            ("EXEC begin_work", false),
            ("begin_work", false),
            ("[dbo].begin_work 1", false),
        ] {
            let words = code_words(batch);
            assert!(may_change_transaction(&words), "{batch}");
            assert_eq!(opens_transaction(&words), opens, "{batch}");
        }
        // Asking the server after these would replace the `@@ROWCOUNT` the user may want next.
        for batch in [
            "UPDATE t SET a = 1",
            "WITH c AS (SELECT 1 AS a) DELETE FROM t WHERE a IN (SELECT a FROM c)",
            "SET NOCOUNT ON; DELETE FROM t",
            "SELECT 'BEGIN TRAN', [COMMIT] FROM t -- ROLLBACK",
            "CREATE PROCEDURE p AS BEGIN TRAN; EXEC q",
            "",
        ] {
            assert!(!may_change_transaction(&code_words(batch)), "{batch}");
        }
    }

    #[test]
    fn settings_that_a_new_connection_does_not_have_are_noticed() {
        for batch in [
            "USE warehouse",
            "SET IDENTITY_INSERT t ON",
            "SET ANSI_NULLS OFF",
            "SELECT * INTO #work FROM t",
            "EXECUTE AS USER = 'reader'",
        ] {
            assert!(changes_settings(&code_words(batch)), "{batch}");
        }
        for batch in [
            "UPDATE t SET a = 1",
            "SET NOCOUNT ON; SELECT 1",
            "SELECT * FROM t OPTION (USE HINT ('RECOMPILE'))",
            "CREATE PROCEDURE p AS SELECT * INTO #work FROM t",
        ] {
            assert!(!changes_settings(&code_words(batch)), "{batch}");
        }
    }

    fn answer(loss: &SharedLoss, sql: &str) -> Option<CoreResult<TabularResult>> {
        loss.answer(&[sql.to_string()])
    }

    fn refusal(loss: &SharedLoss, sql: &str) -> String {
        match answer(loss, sql) {
            Some(Err(CoreError::Query(message))) => message,
            other => panic!("`{sql}` must be refused, got {other:?}"),
        }
    }

    #[test]
    fn a_lost_transaction_holds_writes_until_the_user_ends_it() {
        let loss = SharedLoss::default();
        assert!(answer(&loss, "DELETE FROM t").is_none());
        loss.raise(Loss::Transaction);
        assert_eq!(refusal(&loss, "SELECT 1"), LOST_TRANSACTION);
        assert!(
            answer(&loss, "SELECT 1").is_none(),
            "reads work once the user knows"
        );
        for sql in [
            "DELETE FROM t",
            "BEGIN TRAN",
            "ROLLBACK TRAN before_delete",
            "ROLLBACK; DELETE FROM t",
            "IF @@TRANCOUNT > 0 ROLLBACK",
        ] {
            assert_eq!(refusal(&loss, sql), LOST_TRANSACTION, "{sql}");
        }
        for sql in ["ROLLBACK", "rollback tran; -- all of it", "ROLLBACK WORK"] {
            loss.raise(Loss::Transaction);
            assert!(matches!(answer(&loss, sql), Some(Ok(_))), "{sql}");
            assert!(answer(&loss, "DELETE FROM t").is_none(), "{sql}");
        }
        loss.raise(Loss::Transaction);
        assert_eq!(refusal(&loss, "COMMIT TRANSACTION"), LOST_COMMIT);
        assert!(answer(&loss, "DELETE FROM t").is_none());
    }

    #[test]
    fn lost_settings_are_reported_once() {
        let loss = SharedLoss::default();
        loss.raise(Loss::Settings);
        loss.raise(Loss::Nothing);
        assert_eq!(refusal(&loss, "DELETE FROM t"), LOST_SETTINGS);
        assert!(answer(&loss, "DELETE FROM t").is_none());
        loss.raise(Loss::Transaction);
        loss.raise(Loss::Settings);
        assert_eq!(refusal(&loss, "DELETE FROM t"), LOST_TRANSACTION);
    }

    #[test]
    fn a_cap_puts_the_users_value_back() {
        assert_eq!(
            UserRowcount::Known(0).cap(501),
            Some(RowcountCap {
                limit: 501,
                restore: 0
            })
        );
        assert_eq!(
            UserRowcount::Known(1_000).cap(501),
            Some(RowcountCap {
                limit: 501,
                restore: 1_000
            })
        );
        assert_eq!(
            UserRowcount::Known(10).cap(501),
            None,
            "the user's limit is lower, so the session already stops earlier"
        );
        assert_eq!(UserRowcount::Known(501).cap(501), None);
        assert_eq!(UserRowcount::Unknown.cap(501), None);
    }
}
