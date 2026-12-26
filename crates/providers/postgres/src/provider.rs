//! `tokio-postgres` backed [`SqlProvider`] implementation.
//!
//! The provider keeps two connections. `meta` is opened eagerly and serves `test_connection` and
//! catalog queries with a short timeout. `exec` is opened lazily on the first query and is
//! serialized behind a mutex; when it dies it is transparently reconnected. Read-only mode is
//! enforced twice: the string guard runs before any I/O and, when active, the query itself runs in
//! a `READ ONLY` transaction.
//!
//! The console session belongs to the user, who may have a transaction open in it. Infradeck follows
//! the transaction status the server reports and never sends its own `COMMIT` or `ROLLBACK` into a
//! transaction it did not start. Reads run behind a savepoint there, so a failed preview in another
//! tab does not cost the user their work.

use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt as _;
use infradeck_core::sql_lex::split_postgres_statements;
use infradeck_core::{
    AdminObject, AdminObjectKind, AdminObjectList, AuthMethod, CellValue, ColumnMeta,
    ConnectionProfile, ConnectionProvider, CoreError, CoreResult, DiagramSchema, DiagramScope,
    Dialect, EditBatch, EditColumn, EditOutcome, EditTarget, Editability, ExecutionPlan,
    ExplainMode, ExplainRequest, ObjectDetails, PasswordSql, PlanFormat, ProviderFactory,
    QueryRequest, RoleChange, RoleDetails, RoleFieldError, RoutineRef, SecretStore, SequenceRef,
    ServiceKind, SqlAdminProvider, SqlProvider, TableId, TableRef, TabularResult,
    TlsMode as ProfileTlsMode, ValueClass, build_update, ensure_explainable, ensure_writable,
    parse_object_name, parse_postgres_plan, quote_ident, raw_only_plan, role_change_sql,
    single_table_select, sql_guard, validate_batch, validate_role_change,
};
use postgres_types::private::BytesMut;
use postgres_types::{Format, IsNull, ToSql, Type};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_postgres::config::Config;
use tokio_postgres::error::{Severity, SqlState};
use tokio_postgres::{Client, Row, SimpleQueryMessage, Statement};
use tokio_postgres_rustls::MakeRustlsConnect;
use uuid::Uuid;

use crate::config::{DEFAULT_DATABASE, build_config};
use crate::decode::{RawValue, decode};
use crate::diagram;
use crate::metadata;
use crate::object_info;
use crate::sql_admin;
use crate::statement::{
    Shape, TransactionEnd, can_use_portal_limit, has_cursor_support, is_deallocate_all,
    is_discard_all,
};
use crate::tls;
use crate::wire::{self, Canceller, SessionStatus, TransactionState};

/// Row limit applied when a request does not specify one.
pub const DEFAULT_MAX_ROWS: usize = 5_000;

/// Hard upper bound for requested row limits.
pub const MAX_ROWS_LIMIT: usize = 100_000;

/// Deadline for catalog and connectivity queries.
const META_TIMEOUT: Duration = Duration::from_secs(15);

/// Overall deadline for resolving inline-edit metadata after a successful query.
const EDIT_META_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a cancel request may take, and how long a cancelled query may take to drain after it
/// before the connection is discarded.
const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long after Stop a statement that ended by itself waits for a cancel request that is still on
/// its way. Shorter than [`CANCEL_DRAIN_TIMEOUT`], so that the statement can still give its result.
const CANCEL_ARRIVAL_TIMEOUT: Duration = Duration::from_secs(4);

/// How long a statement waits that the server has stopped, which means that the request has
/// arrived. Only the end of its connection is missing, and some proxies never pass that on.
const CANCEL_CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(1);

/// How much later than Infradeck the server gives up on a read. Infradeck's own deadline comes first
/// and is reported as a timeout. The server's is for a cancel request that never arrives.
const SERVER_TIMEOUT_MARGIN: Duration = Duration::from_secs(1);

/// Cursor used to read a limited number of rows inside the user's open transaction.
const RESULT_CURSOR: &str = "infradeck_result_cursor";

/// Savepoint that isolates a read inside the user's open transaction.
const READ_SAVEPOINT: &str = "infradeck_read";

/// Refuses a read in a failed transaction, with the words PostgreSQL uses for it.
const FAILED_TRANSACTION: &str = "current transaction is aborted, commands ignored until end of \
                                  transaction block; run ROLLBACK to end it (SQLSTATE 25P02)";

/// Shown when a failed transaction is committed. PostgreSQL itself reports that as a success.
const COMMIT_ROLLED_BACK: &str = "nothing was committed: a statement in this transaction had \
                                  failed, so PostgreSQL rolled the transaction back";

/// Follows [`COMMIT_ROLLED_BACK`] after `COMMIT AND CHAIN`, which starts a transaction all the same.
const CHAINED_TRANSACTION: &str =
    "; a new transaction is open, so run COMMIT or ROLLBACK to end it";

/// Shown after the connection was lost while the user had a transaction open.
const LOST_TRANSACTION: &str = "the connection was lost while a transaction was open, so \
                                PostgreSQL rolled its changes back; run ROLLBACK, then start the \
                                transaction again";

/// Shown when the user commits a transaction that was lost with its connection.
const LOST_COMMIT: &str = "nothing was committed: the connection was lost while the transaction \
                           was open, so PostgreSQL rolled its changes back";

/// Shown instead of [`LOST_TRANSACTION`] when the server may have committed before it was gone.
const LOST_DURING_COMMIT: &str = "the connection was lost during a commit, so its changes may or \
                                  may not be saved; check the data, then run ROLLBACK to go on";

/// Shown once after a new connection took the place of one with settings of the user. Without
/// them a statement can reach another schema or run with other rights.
const LOST_SETTINGS: &str = "the connection was lost and a new one was opened, so what was set up \
                             on the old one is gone: settings made with SET, temporary tables and \
                             advisory locks; set up again what you need, then repeat the statement";

/// Lists the statements that the user prepared with SQL.
const PREPARED_BY_USER: &str =
    "SELECT s.name FROM pg_catalog.pg_prepared_statements s WHERE s.from_sql";

/// Shown when the user stops a commit. The transaction is gone, so "cancelled" would not be enough.
const STOPPED_COMMIT: &str = "nothing was committed: the commit was stopped, so PostgreSQL rolled \
                              the transaction back";

/// Refuses statements that move data over the connection. Sending one leaves the session waiting
/// for data that never comes, and ending that costs the open transaction.
const COPY_UNSUPPORTED: &str = "COPY FROM STDIN and COPY TO STDOUT do not work in this console; run \
                                the query and export its result, copy to or from a file on the \
                                server, or use psql";

/// Shown instead of the inline editor while a transaction is open. Edits are applied over their own
/// connection, so they would not be part of that transaction and could wait for its locks.
const EDIT_IN_TRANSACTION: &str =
    "a transaction is open in this console; commit or roll it back to edit rows";

/// Overall deadline for applying an inline edit batch and committing it.
const EDIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default overall deadline for an execution-plan request without an explicit timeout.
const EXPLAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Provenance of one result column, captured from a prepared statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ColumnProvenance {
    table_oid: Option<u32>,
    column_id: Option<i16>,
}

/// Result of a statement together with its column provenance when available.
struct StatementOutcome {
    result: TabularResult,
    provenance: Option<Vec<ColumnProvenance>>,
}

/// TLS setup for the provider.
#[derive(Clone)]
enum TlsSetup {
    /// Plaintext connection.
    None,
    /// rustls with the ring crypto backend.
    Rustls(MakeRustlsConnect),
}

impl TlsSetup {
    fn for_mode(mode: ProfileTlsMode) -> CoreResult<Self> {
        match mode {
            ProfileTlsMode::Disable => Ok(Self::None),
            ProfileTlsMode::Prefer => match tls::make_connector(mode) {
                Ok(Some(connector)) => Ok(Self::Rustls(connector)),
                Ok(None) => Ok(Self::None),
                Err(err) => {
                    tracing::warn!(
                        "falling back to a plaintext PostgreSQL connection because TLS setup \
                         failed: {err}"
                    );
                    Ok(Self::None)
                }
            },
            ProfileTlsMode::Require | ProfileTlsMode::VerifyFull => {
                let connector = tls::make_connector(mode)?.ok_or_else(|| {
                    CoreError::Internal(format!("{mode:?} must build a TLS connector"))
                })?;
                Ok(Self::Rustls(connector))
            }
        }
    }

    fn connector(&self) -> Option<&MakeRustlsConnect> {
        match self {
            Self::None => None,
            Self::Rustls(connector) => Some(connector),
        }
    }
}

/// A client together with its connection driver task, transaction status and cancellation.
struct PgConn {
    client: Client,
    status: SessionStatus,
    canceller: Canceller,
    driver: JoinHandle<()>,
    /// Whether the user has changed settings or created temporary tables.
    has_settings: bool,
}

impl PgConn {
    async fn connect(config: &Config, tls: &TlsSetup) -> CoreResult<Self> {
        let session = wire::connect(config, tls.connector()).await?;
        let connection = session.connection;
        let driver = tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::debug!("PostgreSQL connection driver stopped: {err}");
            }
        });
        Ok(Self {
            client: session.client,
            status: session.status,
            canceller: session.canceller,
            driver,
            has_settings: false,
        })
    }

    fn has_transaction(&self) -> bool {
        self.status.get() != TransactionState::Idle
    }
}

impl Drop for PgConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// The console session and what Infradeck has to remember about it.
#[derive(Default)]
struct ExecSession {
    connection: Option<PgConn>,
    lost_transaction: LostTransaction,
    /// Whether settings of the user went with a connection, and nothing has said so yet.
    lost_settings: bool,
}

/// Whether the user's open transaction disappeared together with its connection.
///
/// Outside the transaction every write is saved at once and `ROLLBACK` no longer undoes it. So
/// Infradeck does not quietly go on over a new connection until the user has ended the transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum LostTransaction {
    #[default]
    No,
    /// The next statement reports it, whatever it is.
    Unreported(LostChanges),
    /// It was reported. Reads work again, everything else waits for `ROLLBACK` or `COMMIT`.
    Reported(LostChanges),
}

/// What became of the changes in a lost transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LostChanges {
    RolledBack,
    /// The connection was lost during a commit.
    Unknown,
}

impl LostChanges {
    /// Refuses a statement until the user has ended the transaction.
    fn refusal(self) -> CoreError {
        CoreError::Query(
            match self {
                Self::RolledBack => LOST_TRANSACTION,
                Self::Unknown => LOST_DURING_COMMIT,
            }
            .to_string(),
        )
    }

    /// Answers a `COMMIT` of the lost transaction.
    fn commit_answer(self) -> CoreError {
        match self {
            Self::RolledBack => CoreError::Query(LOST_COMMIT.to_string()),
            Self::Unknown => CoreError::CommitUnknown(
                "the connection was lost during an earlier commit, so check the data".to_string(),
            ),
        }
    }
}

impl ExecSession {
    /// Notices a connection that was closed since the last statement.
    fn drop_closed_connection(&mut self) {
        if let Some(connection) = self
            .connection
            .take_if(|connection| connection.client.is_closed())
        {
            self.lost_settings |= connection.has_settings;
            if connection.has_transaction() {
                self.lost_transaction = LostTransaction::Unreported(LostChanges::RolledBack);
            }
        }
    }

    /// Answers `statement` in place of a transaction that no longer exists.
    ///
    /// `None` means the statement can run.
    fn answer_for_lost_transaction(
        &mut self,
        statement: &Shape<'_>,
    ) -> Option<CoreResult<TabularResult>> {
        let (changes, is_reported) = match self.lost_transaction {
            LostTransaction::No => return None,
            LostTransaction::Unreported(changes) => (changes, false),
            LostTransaction::Reported(changes) => (changes, true),
        };
        match statement.ends {
            Some(TransactionEnd::Rollback) => {
                self.lost_transaction = LostTransaction::No;
                Some(Ok(affected_rows(0)))
            }
            Some(TransactionEnd::Commit) => {
                self.lost_transaction = LostTransaction::No;
                Some(Err(changes.commit_answer()))
            }
            // A setting made now would go with the read-only transaction that reads run in.
            _ if statement.reads && !statement.changes_settings && is_reported => None,
            _ => {
                self.lost_transaction = LostTransaction::Reported(changes);
                Some(Err(changes.refusal()))
            }
        }
    }
}

/// PostgreSQL connection provider.
pub struct PostgresProvider {
    id: Uuid,
    read_only: bool,
    closed: AtomicBool,
    config: Config,
    tls: TlsSetup,
    meta: Mutex<Option<PgConn>>,
    exec: Mutex<ExecSession>,
}

impl PostgresProvider {
    async fn open(config: Config, id: Uuid, read_only: bool, tls: TlsSetup) -> CoreResult<Self> {
        let meta = PgConn::connect(&config, &tls).await?;
        Ok(Self {
            id,
            read_only,
            closed: AtomicBool::new(false),
            config,
            tls,
            meta: Mutex::new(Some(meta)),
            exec: Mutex::default(),
        })
    }

    /// Opens a provider from an already built `tokio-postgres` configuration.
    ///
    /// This constructor exists for integration tests and tooling that resolves credentials
    /// itself; [`PostgresProviderFactory`] is the production entry point.
    pub async fn connect_with_config(config: Config, read_only: bool) -> CoreResult<Self> {
        Self::connect_with_config_mode(config, read_only, ProfileTlsMode::Prefer).await
    }

    /// Opens a provider using an explicit profile TLS mode.
    ///
    /// [`Self::connect_with_config`] defaults to [`ProfileTlsMode::Prefer`]; this variant lets
    /// integration tests and tooling exercise `Disable`, `Require` and `VerifyFull`.
    pub async fn connect_with_config_mode(
        config: Config,
        read_only: bool,
        mode: ProfileTlsMode,
    ) -> CoreResult<Self> {
        Self::open(config, Uuid::new_v4(), read_only, TlsSetup::for_mode(mode)?).await
    }

    fn ensure_open(&self) -> CoreResult<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Connection("disconnected".to_string()));
        }
        Ok(())
    }

    async fn connect_session(&self) -> CoreResult<PgConn> {
        PgConn::connect(&self.config, &self.tls).await
    }

    async fn ensure_meta<'a>(&self, slot: &'a mut Option<PgConn>) -> CoreResult<&'a PgConn> {
        let alive = slot
            .as_ref()
            .is_some_and(|connection| !connection.client.is_closed());
        if !alive {
            *slot = None;
            *slot = Some(self.connect_session().await?);
        }
        slot.as_ref()
            .ok_or_else(|| CoreError::Internal("missing meta connection".to_string()))
    }

    async fn meta_query(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> CoreResult<Vec<Row>> {
        self.ensure_open()?;
        let mut guard = self.meta.lock().await;
        let connection = self.ensure_meta(&mut guard).await?;
        tokio::time::timeout(META_TIMEOUT, connection.client.query(sql, params))
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(map_pg_error)
    }

    async fn disconnect_inner(&self) {
        self.closed.store(true, Ordering::SeqCst);
        *self.exec.lock().await = ExecSession::default();
        *self.meta.lock().await = None;
    }

    async fn load_diagram_tables(
        &self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> CoreResult<DiagramSchema> {
        let rows = self.meta_query(sql, params).await?;
        let table_rows = rows
            .iter()
            .map(diagram::map_table_row)
            .collect::<CoreResult<Vec<_>>>()?;
        self.build_diagram(table_rows).await
    }

    async fn build_diagram(
        &self,
        mut table_rows: Vec<diagram::TableRow>,
    ) -> CoreResult<DiagramSchema> {
        let truncated = diagram::apply_table_limit(&mut table_rows);
        if table_rows.is_empty() {
            return Ok(DiagramSchema {
                tables: Vec::new(),
                relations: Vec::new(),
                truncated,
            });
        }

        let oids: Vec<u32> = table_rows.iter().map(|row| row.oid).collect();
        let params: [&(dyn ToSql + Sync); 1] = [&oids];
        let column_rows = self
            .meta_query(metadata::DIAGRAM_COLUMNS, &params)
            .await?
            .iter()
            .map(diagram::map_column_row)
            .collect::<CoreResult<Vec<_>>>()?;
        let relation_parts = self
            .meta_query(metadata::DIAGRAM_FOREIGN_KEYS, &params)
            .await?
            .iter()
            .map(diagram::map_relation_part)
            .collect::<CoreResult<Vec<_>>>()?;

        let mut schema = diagram::assemble_diagram(table_rows, column_rows, relation_parts);
        schema.truncated = truncated;
        Ok(schema)
    }

    async fn load_diagram_for_table(&self, table_id: TableId) -> CoreResult<DiagramSchema> {
        let quoted = if table_id.schema.is_empty() {
            quote_ident(&table_id.name)
        } else {
            format!(
                "{}.{}",
                quote_ident(&table_id.schema),
                quote_ident(&table_id.name)
            )
        };
        let resolved = self
            .meta_query(metadata::RESOLVE_OBJECT, &[&quoted])
            .await?;
        let oid: Option<u32> = match resolved.first() {
            Some(row) => row.try_get::<_, Option<u32>>("oid").map_err(map_pg_error)?,
            None => None,
        };
        let Some(oid) = oid else {
            return Err(CoreError::Query(format!("Object not found: {table_id}")));
        };

        let rows = self
            .meta_query(metadata::DIAGRAM_TABLES_FOCUS, &[&oid])
            .await?;
        let table_rows = rows
            .iter()
            .map(diagram::map_table_row)
            .collect::<CoreResult<Vec<_>>>()?;
        if table_rows.is_empty() {
            return Err(CoreError::Query(format!("Object not found: {table_id}")));
        }
        self.build_diagram(table_rows).await
    }
}

#[async_trait]
impl ConnectionProvider for PostgresProvider {
    fn id(&self) -> Uuid {
        self.id
    }

    fn kind(&self) -> ServiceKind {
        ServiceKind::Postgres
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    async fn test_connection(&self) -> CoreResult<()> {
        self.ensure_open()?;
        let mut guard = self.meta.lock().await;
        let connection = self.ensure_meta(&mut guard).await?;
        tokio::time::timeout(META_TIMEOUT, connection.client.simple_query("SELECT 1"))
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(map_pg_error)?;
        Ok(())
    }

    async fn disconnect(&self) -> CoreResult<()> {
        self.disconnect_inner().await;
        Ok(())
    }

    fn as_sql(self: Arc<Self>) -> Option<Arc<dyn SqlProvider>> {
        Some(self)
    }

    fn as_sql_admin(self: Arc<Self>) -> Option<Arc<dyn SqlAdminProvider>> {
        Some(self)
    }
}

#[async_trait]
impl SqlProvider for PostgresProvider {
    async fn list_databases(&self) -> CoreResult<Vec<String>> {
        let rows = self.meta_query(metadata::LIST_DATABASES, &[]).await?;
        rows.into_iter()
            .map(|row| row.try_get::<_, String>(0).map_err(map_pg_error))
            .collect()
    }

    async fn list_tables(&self, schema: Option<&str>) -> CoreResult<Vec<TableRef>> {
        let schema = schema.map(str::to_string);
        let params: [&(dyn ToSql + Sync); 1] = [&schema];
        let rows = self.meta_query(metadata::LIST_TABLES, &params).await?;

        rows.into_iter()
            .map(|row| {
                let schema_name: String = row.try_get("schema_name").map_err(map_pg_error)?;
                let relation_name: String = row.try_get("relation_name").map_err(map_pg_error)?;
                let relkind: String = row.try_get("relkind").map_err(map_pg_error)?;
                let estimate: Option<f64> = row.try_get("row_estimate").map_err(map_pg_error)?;
                Ok(TableRef {
                    schema: Some(schema_name),
                    name: relation_name,
                    kind: metadata::relkind_label(&relkind).to_string(),
                    row_estimate: estimate.and_then(object_info::row_estimate_from_reltuples),
                })
            })
            .collect()
    }

    async fn describe_table(&self, table: &TableRef) -> CoreResult<Vec<ColumnMeta>> {
        let schema = table.schema.clone();
        let params: [&(dyn ToSql + Sync); 2] = [&schema, &table.name];
        let rows = self.meta_query(metadata::DESCRIBE_TABLE, &params).await?;

        rows.into_iter()
            .map(|row| {
                let name: String = row.try_get("column_name").map_err(map_pg_error)?;
                let type_name: String = row.try_get("type_name").map_err(map_pg_error)?;
                let nullable: bool = row.try_get("nullable").map_err(map_pg_error)?;
                Ok(ColumnMeta {
                    name,
                    type_name: Some(type_name),
                    nullable: Some(nullable),
                })
            })
            .collect()
    }

    async fn describe_object(&self, name: &str) -> CoreResult<ObjectDetails> {
        let quoted = quote_object_name(name)?;
        let resolved = self
            .meta_query(metadata::RESOLVE_OBJECT, &[&quoted])
            .await?;
        let oid: Option<u32> = match resolved.first() {
            Some(row) => row.try_get::<_, Option<u32>>("oid").map_err(map_pg_error)?,
            None => None,
        };
        let Some(oid) = oid else {
            return Err(CoreError::Query(format!("Object not found: {name}")));
        };

        let header_rows = self.meta_query(metadata::OBJECT_HEADER, &[&oid]).await?;
        let Some(header_row) = header_rows.first() else {
            return Err(CoreError::Query(format!("Object not found: {name}")));
        };
        let header = object_info::map_header_row(header_row)?;

        let columns = self
            .meta_query(metadata::OBJECT_COLUMNS, &[&oid])
            .await?
            .iter()
            .map(object_info::map_column_row)
            .collect::<CoreResult<Vec<_>>>()?;

        let index_parts = self
            .meta_query(metadata::OBJECT_INDEXES, &[&oid])
            .await?
            .iter()
            .map(object_info::map_index_part)
            .collect::<CoreResult<Vec<_>>>()?;
        let indexes = object_info::group_index_parts(&index_parts);

        let fk_parts = self
            .meta_query(metadata::OBJECT_FOREIGN_KEYS, &[&oid])
            .await?
            .iter()
            .map(object_info::map_foreign_key_part)
            .collect::<CoreResult<Vec<_>>>()?;
        let (foreign_keys, referenced_by) = object_info::group_foreign_keys(&fk_parts);

        let triggers_result = match self.meta_query(metadata::OBJECT_TRIGGERS, &[&oid]).await {
            Ok(rows) => rows
                .iter()
                .map(object_info::map_trigger_row)
                .collect::<CoreResult<Vec<_>>>(),
            Err(err) => Err(err),
        };
        let triggers = match triggers_result {
            Ok(triggers) => triggers,
            Err(CoreError::Query(err)) => {
                tracing::debug!("failed to load triggers for {name}: {err}");
                Vec::new()
            }
            Err(err) => return Err(err),
        };

        Ok(ObjectDetails {
            schema: header.schema,
            name: header.name,
            kind: header.kind,
            columns,
            indexes,
            foreign_keys,
            referenced_by,
            row_estimate: header.row_estimate,
            triggers,
        })
    }

    async fn list_routines(&self, schema: Option<&str>) -> CoreResult<Vec<RoutineRef>> {
        let schema = schema.map(str::to_string);
        let params: [&(dyn ToSql + Sync); 1] = [&schema];
        let rows = self.meta_query(metadata::LIST_ROUTINES, &params).await?;
        rows.iter().map(object_info::map_routine_row).collect()
    }

    async fn list_sequences(&self, schema: Option<&str>) -> CoreResult<Vec<SequenceRef>> {
        let schema = schema.map(str::to_string);
        let params: [&(dyn ToSql + Sync); 1] = [&schema];
        let rows = self.meta_query(metadata::LIST_SEQUENCES, &params).await?;
        rows.iter().map(object_info::map_sequence_row).collect()
    }

    async fn get_routine_definition(&self, routine: &RoutineRef) -> CoreResult<String> {
        let schema = routine
            .schema
            .clone()
            .unwrap_or_else(|| "public".to_string());
        let arguments = routine.arguments.clone().unwrap_or_default();
        let params: [&(dyn ToSql + Sync); 3] = [&schema, &routine.name, &arguments];
        let rows = self
            .meta_query(metadata::ROUTINE_DEFINITION, &params)
            .await?;
        let display = match routine.schema.as_deref() {
            Some(schema) if !schema.is_empty() => format!("{schema}.{}", routine.name),
            _ => routine.name.clone(),
        };
        let Some(row) = rows.first() else {
            return Err(CoreError::Query(format!(
                "Routine not found: {display} (refresh the explorer)"
            )));
        };
        let definition: Option<String> = row.try_get("definition").map_err(map_pg_error)?;
        let Some(definition) = definition else {
            return Err(CoreError::Query(format!(
                "Routine definition is not available: {display}"
            )));
        };
        let mut sql = definition.trim_end().to_string();
        if !sql.ends_with(';') {
            sql.push(';');
        }
        Ok(sql)
    }

    async fn load_diagram(&self, scope: DiagramScope) -> CoreResult<DiagramSchema> {
        match scope {
            DiagramScope::Database => {
                self.load_diagram_tables(metadata::DIAGRAM_TABLES_DATABASE, &[])
                    .await
            }
            DiagramScope::Schema(schema) => {
                self.load_diagram_tables(metadata::DIAGRAM_TABLES_SCHEMA, &[&schema])
                    .await
            }
            DiagramScope::Table(table_id) => self.load_diagram_for_table(table_id).await,
            DiagramScope::Tables(mut ids) => {
                ids.sort();
                ids.dedup();
                if ids.is_empty() {
                    return Err(CoreError::Query(
                        "None of the selected tables were found".into(),
                    ));
                }
                let schemas: Vec<&str> = ids.iter().map(|id| id.schema.as_str()).collect();
                let names: Vec<&str> = ids.iter().map(|id| id.name.as_str()).collect();
                let params: [&(dyn ToSql + Sync); 2] = [&schemas, &names];
                let rows = self
                    .meta_query(metadata::DIAGRAM_TABLES_SELECTED, &params)
                    .await?;
                let table_rows = rows
                    .iter()
                    .map(diagram::map_table_row)
                    .collect::<CoreResult<Vec<_>>>()?;
                if table_rows.is_empty() {
                    return Err(CoreError::Query(
                        "None of the selected tables were found".into(),
                    ));
                }
                self.build_diagram(table_rows).await
            }
        }
    }

    async fn execute(&self, request: QueryRequest) -> CoreResult<TabularResult> {
        self.ensure_open()?;
        // A token cancelled before the query started means the caller already gave up; running
        // the statement anyway would waste a round trip on work nobody will read.
        if request
            .cancel
            .as_ref()
            .is_some_and(|cancel| cancel.is_cancelled())
        {
            return Err(CoreError::Cancelled);
        }
        // Layer 1: reject write SQL before opening a connection or touching the network.
        let read_only = sql_guard::enforce(&request, self.read_only)?;
        let max_rows = request
            .max_rows
            .unwrap_or(DEFAULT_MAX_ROWS)
            .min(MAX_ROWS_LIMIT);
        let shape = Shape::of(&request.sql, read_only);
        if shape.copies_over_connection {
            return Err(CoreError::Unsupported(COPY_UNSUPPORTED));
        }

        let cancelled = || async {
            match &request.cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        // Another statement may hold the connection for a long time. A statement that is stopped
        // while it waits must never run, so cancellation wins when both are ready.
        let mut session = tokio::select! {
            biased;
            _ = cancelled() => return Err(CoreError::Cancelled),
            session = self.exec.lock() => session,
        };
        // `disconnect()` may have run while we waited for the lock; re-check before a lazy
        // reconnect could leave a live connection on an already closed provider.
        self.ensure_open()?;
        session.drop_closed_connection();
        if let Some(answer) = session.answer_for_lost_transaction(&shape) {
            return answer;
        }
        // Reads do not report it: they come from other tabs as well, where nobody expects it.
        if session.lost_settings && !shape.reads {
            session.lost_settings = false;
            return Err(CoreError::Query(LOST_SETTINGS.to_string()));
        }
        // The functions of a read may write, and that would be saved at once now.
        let lost_changes = match session.lost_transaction {
            LostTransaction::Reported(changes) => Some(changes),
            _ => None,
        };
        let read_only = read_only || lost_changes.is_some();

        let mut deadline = pin!(async {
            match request.timeout {
                Some(duration) => tokio::time::sleep(duration).await,
                None => std::future::pending::<()>().await,
            }
        });
        // Take the connection out of the slot so the query future can borrow the client mutably
        // (transactions need `&mut Client`).
        let mut connection = match session.connection.take() {
            Some(connection) => connection,
            None => tokio::select! {
                biased;
                _ = cancelled() => return Err(CoreError::Cancelled),
                _ = &mut deadline => return Err(CoreError::Timeout),
                connection = self.connect_session() => connection?,
            },
        };
        let canceller = connection.canceller.clone();
        let before = connection.status.get();
        // Both hold if this future is dropped halfway, which closes the connection.
        let lost_transaction = session.lost_transaction;
        if before != TransactionState::Idle {
            let may_commit = shape.commits() || shape.commits_in_steps(true, true);
            session.lost_transaction = LostTransaction::Unreported(if may_commit {
                LostChanges::Unknown
            } else {
                LostChanges::RolledBack
            });
        }
        let lost_settings = session.lost_settings;
        session.lost_settings |= connection.has_settings;

        let progress = Progress::default();
        let mut work = Box::pin(run_statement(
            &mut connection.client,
            before,
            &request,
            &shape,
            read_only,
            max_rows,
            &progress,
        ));

        let finished = tokio::select! {
            biased;
            _ = cancelled() => Err(CoreError::Cancelled),
            result = &mut work => Ok(result),
            _ = &mut deadline => Err(CoreError::Timeout),
        };
        let mut drained = true;
        let mut outcome = match finished {
            Ok(result) => result,
            Err(reason) => {
                tracing::debug!("stopping PostgreSQL query: {reason}");
                let phase = progress.stop();
                let stopped = tokio::select! {
                    biased;
                    never = progress.cancel(&canceller) => match never {},
                    result = drain(&mut work) => result,
                };
                match stopped {
                    // The statement finished before the server saw the cancel request. Its effects
                    // are real, so report them instead of claiming that it was stopped.
                    Some(Ok(outcome)) => Ok(outcome),
                    Some(Err(err @ CoreError::CommitUnknown(_))) => Err(err),
                    Some(Err(_)) if phase == Phase::Steps => Err(CoreError::CommitUnknown(
                        "the statement was stopped, but part of its work may be committed"
                            .to_string(),
                    )),
                    Some(Err(_)) => Err(reason),
                    None => {
                        drained = false;
                        if progress.phase().commits() {
                            Err(CoreError::CommitUnknown(
                                "PostgreSQL did not confirm that the statement was stopped"
                                    .to_string(),
                            ))
                        } else {
                            Err(reason)
                        }
                    }
                }
            }
        };
        drop(work);

        let own_transaction = progress.owns_transaction.load(Ordering::SeqCst);
        let mut keep_connection =
            drained && (outcome.is_ok() || settle(&connection, own_transaction).await);
        if shape.commits() && before != TransactionState::Idle {
            match &outcome {
                // Once the commit itself is sent, a lost connection makes the outcome unknown.
                Ok(_) | Err(CoreError::CommitUnknown(_)) => {}
                Err(CoreError::Cancelled | CoreError::Timeout) if !connection.has_transaction() => {
                    outcome = Err(CoreError::Query(STOPPED_COMMIT.to_string()));
                }
                // The connection is gone, and the commit was not sent before that.
                Err(_) if !keep_connection => {
                    outcome = Err(CoreError::Query(LOST_COMMIT.to_string()));
                }
                Err(_) => {}
            }
        }
        if let Some(changes) = lost_changes
            && matches!(outcome, Err(CoreError::ReadOnlyViolation(_)))
        {
            outcome = Err(changes.refusal());
        }
        if let Ok(statement_outcome) = &mut outcome
            && request.resolve_edit_target
            && !self.read_only
        {
            let (editability, healthy) = if connection.has_transaction() {
                (
                    Editability::Unavailable(EDIT_IN_TRANSACTION.to_string()),
                    true,
                )
            } else {
                match tokio::time::timeout(
                    EDIT_META_TIMEOUT,
                    resolve_editability(
                        &connection.client,
                        &request.sql,
                        statement_outcome.provenance.as_deref(),
                    ),
                )
                .await
                {
                    Ok(outcome) => outcome,
                    Err(_) => (
                        Editability::Unavailable("edit metadata lookup timed out".to_string()),
                        false,
                    ),
                }
            };
            statement_outcome.result.editability = editability;
            if !healthy {
                keep_connection = false;
            }
        }

        session.lost_transaction = lost_transaction;
        session.lost_settings = lost_settings;
        connection.has_settings |= outcome.is_ok() && shape.changes_settings;
        if outcome.is_ok() && is_discard_all(shape.sql) {
            // The client library still counts on its own prepared statements, which are gone now.
            // A new session is in the state the user asked for.
            keep_connection = false;
            connection.has_settings = false;
        }
        if keep_connection && !connection.client.is_closed() {
            session.connection = Some(connection);
        } else {
            session.lost_settings |= connection.has_settings;
            let had_transaction = match before {
                TransactionState::Idle => !own_transaction && connection.has_transaction(),
                _ => match shape.ends {
                    // The answer says what became of the transaction.
                    Some(TransactionEnd::Commit) => false,
                    // After "cancelled" the user would believe that it is still open.
                    Some(TransactionEnd::Rollback) => outcome.is_err(),
                    _ => true,
                },
            };
            if had_transaction {
                let changes = match &outcome {
                    Err(CoreError::CommitUnknown(_)) => LostChanges::Unknown,
                    _ => LostChanges::RolledBack,
                };
                session.lost_transaction = LostTransaction::Unreported(changes);
            }
        }

        outcome.map(|outcome| outcome.result)
    }

    async fn explain(&self, req: ExplainRequest) -> CoreResult<ExecutionPlan> {
        self.ensure_open()?;
        if req
            .cancel
            .as_ref()
            .is_some_and(|cancel| cancel.is_cancelled())
        {
            return Err(CoreError::Cancelled);
        }
        let effective_read_only = req.effective_read_only(self.read_only);
        // Reject non-explainable SQL before opening a connection or touching the network.
        ensure_explainable(&req.sql, req.mode, effective_read_only, Dialect::Postgres)?;

        let deadline = Instant::now() + req.timeout.unwrap_or(EXPLAIN_TIMEOUT);

        // The explain session is dedicated to this request: reusing the console connection would
        // roll back any transaction the user has open.
        let connect = self.connect_session();
        let cancel_wait = async {
            match &req.cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        let mut connection = tokio::select! {
            result = connect => result?,
            _ = cancel_wait => return Err(CoreError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => return Err(CoreError::Timeout),
        };

        let canceller = connection.canceller.clone();
        let explain_result = {
            let work = explain_with_connection(&mut connection.client, &req, effective_read_only);
            tokio::pin!(work);
            let cancel_wait = async {
                match &req.cancel {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                result = &mut work => result,
                _ = cancel_wait => {
                    tracing::debug!("cancelling PostgreSQL execution plan");
                    if let Err(err) = send_cancel(&canceller).await {
                        tracing::debug!("PostgreSQL cancel request failed: {err}");
                    }
                    Err(CoreError::Cancelled)
                }
                _ = tokio::time::sleep_until(deadline) => {
                    tracing::debug!("PostgreSQL execution plan exceeded its deadline");
                    if let Err(err) = send_cancel(&canceller).await {
                        tracing::debug!("PostgreSQL cancel request failed: {err}");
                    }
                    Err(CoreError::Timeout)
                }
            }
        };
        drop(connection);
        explain_result
    }

    async fn apply_edits(&self, batch: EditBatch) -> CoreResult<EditOutcome> {
        ensure_writable(self.read_only || batch.read_only)?;
        validate_batch(&batch)?;
        self.ensure_open()?;

        let deadline = Instant::now() + EDIT_TIMEOUT;
        let mut connection = tokio::time::timeout_at(deadline, self.connect_session())
            .await
            .map_err(|_| CoreError::Timeout)??;

        let tx = tokio::time::timeout_at(deadline, connection.client.transaction())
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(map_pg_error)?;

        tokio::time::timeout_at(
            deadline,
            tx.batch_execute(
                "SET LOCAL lock_timeout = '5000ms'; SET LOCAL statement_timeout = '25000ms'",
            ),
        )
        .await
        .map_err(|_| CoreError::Timeout)?
        .map_err(map_pg_error)?;

        let mut outcome_rows = Vec::with_capacity(batch.rows.len());
        for (row_index, row) in batch.rows.iter().enumerate() {
            let statement = build_update(&batch.target, row)?;
            let (mut sql, params) = statement.parameterized();
            let mut returning = Vec::with_capacity(row.cells.len());
            for cell in &row.cells {
                let column = batch
                    .target
                    .columns
                    .get(cell.col)
                    .and_then(Option::as_ref)
                    .ok_or_else(|| {
                        CoreError::Internal("validated edit column is missing".to_string())
                    })?;
                returning.push(quote_ident(&column.name));
            }
            sql.push_str(" RETURNING ");
            sql.push_str(&returning.join(", "));

            let wrapped: Vec<Param<'_>> = params.iter().map(Param).collect();
            let refs: Vec<&(dyn ToSql + Sync)> = wrapped
                .iter()
                .map(|param| param as &(dyn ToSql + Sync))
                .collect();
            let rows = tokio::time::timeout_at(deadline, tx.query(sql.as_str(), &refs))
                .await
                .map_err(|_| CoreError::Timeout)?
                .map_err(map_pg_error)?;
            if rows.len() != 1 {
                let matched = rows.len() as u64;
                let _ = tx.rollback().await;
                return Err(CoreError::EditConflict {
                    row: row_index,
                    matched,
                });
            }
            outcome_rows.extend(rows_to_cells(rows));
        }

        match tokio::time::timeout_at(deadline, tx.commit()).await {
            Err(_) => Err(CoreError::CommitUnknown(
                "timed out while committing the edit transaction; outcome is unknown".to_string(),
            )),
            Ok(Ok(())) => Ok(EditOutcome { rows: outcome_rows }),
            Ok(Err(err)) => {
                if err.as_db_error().is_some() && !ends_connection(&err) {
                    Err(map_pg_error(err))
                } else {
                    Err(CoreError::CommitUnknown(lost_commit_reason(&err)))
                }
            }
        }
    }
}

#[async_trait]
impl SqlAdminProvider for PostgresProvider {
    fn admin_object_kinds(&self) -> &'static [AdminObjectKind] {
        &[AdminObjectKind::Roles, AdminObjectKind::Tablespaces]
    }

    async fn list_admin_objects(&self, kind: AdminObjectKind) -> CoreResult<AdminObjectList> {
        match kind {
            AdminObjectKind::Roles => {
                let filter: Option<String> = None;
                let params: [&(dyn ToSql + Sync); 1] = [&filter];
                let rows = self.meta_query(metadata::LIST_ROLES, &params).await?;
                let objects = rows
                    .iter()
                    .map(|row| {
                        let (role, _) = sql_admin::map_role_row(row)?;
                        Ok(AdminObject::Role(role))
                    })
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(AdminObjectList {
                    objects,
                    partial: false,
                })
            }
            AdminObjectKind::Tablespaces => {
                let rows = self.meta_query(metadata::LIST_TABLESPACES, &[]).await?;
                let objects = rows
                    .iter()
                    .map(|row| Ok(AdminObject::Tablespace(sql_admin::map_tablespace_row(row)?)))
                    .collect::<CoreResult<Vec<_>>>()?;
                Ok(AdminObjectList {
                    objects,
                    partial: false,
                })
            }
            _ => Err(CoreError::Unsupported(
                "admin object kind is not supported by PostgreSQL",
            )),
        }
    }

    async fn role_details(&self, role: &str) -> CoreResult<RoleDetails> {
        let role_name = role.to_string();
        let params: [&(dyn ToSql + Sync); 1] = [&role_name];
        let rows = self.meta_query(metadata::LIST_ROLES, &params).await?;
        let Some(row) = rows.first() else {
            return Err(CoreError::Query(format!("Role not found: {role}")));
        };
        let (role_info, is_current_user) = sql_admin::map_role_row(row)?;

        let version_rows = self.meta_query(metadata::SERVER_VERSION_NUM, &[]).await?;
        let server_version = version_rows
            .first()
            .and_then(|row| row.try_get::<_, i32>("server_version").ok())
            .and_then(|version| u32::try_from(version).ok())
            .ok_or_else(|| CoreError::Query("could not read server_version_num".to_string()))?;

        let membership_rows = self.meta_query(metadata::ROLE_MEMBERSHIPS, &params).await?;
        let member_of = membership_rows
            .iter()
            .map(sql_admin::map_membership_row)
            .collect::<CoreResult<Vec<_>>>()?;

        let grant_rows = self.meta_query(metadata::ROLE_GRANTS, &params).await?;
        let grants = sql_admin::collect_grants(grant_rows.iter())?;

        Ok(RoleDetails {
            role: role_info,
            member_of,
            grants,
            server_version,
            is_current_user,
        })
    }

    async fn apply_role_change(&self, change: RoleChange) -> CoreResult<()> {
        ensure_writable(self.read_only)?;
        validate_role_change(&change).map_err(validation_error)?;
        self.ensure_open()?;

        let deadline = Instant::now() + EDIT_TIMEOUT;
        let mut connection = tokio::time::timeout_at(deadline, self.connect_session())
            .await
            .map_err(|_| CoreError::Timeout)??;

        let tx = tokio::time::timeout_at(deadline, connection.client.transaction())
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(map_pg_error)?;

        tokio::time::timeout_at(
            deadline,
            tx.batch_execute(
                "SET LOCAL lock_timeout = '5000ms'; SET LOCAL statement_timeout = '25000ms'",
            ),
        )
        .await
        .map_err(|_| CoreError::Timeout)?
        .map_err(map_pg_error)?;

        let encoded_password = if let Some(password) = &change.password {
            if password.is_empty() {
                None
            } else {
                let rows =
                    tokio::time::timeout_at(deadline, tx.query("SHOW password_encryption", &[]))
                        .await
                        .map_err(|_| CoreError::Timeout)?
                        .map_err(map_pg_error)?;
                let mode: String = rows
                    .first()
                    .and_then(|row| row.try_get::<_, String>(0).ok())
                    .unwrap_or_default();
                let encoded = if mode.eq_ignore_ascii_case("md5") || mode.eq_ignore_ascii_case("on")
                {
                    postgres_protocol::password::md5(
                        password.expose().as_bytes(),
                        &change.desired.name,
                    )
                } else {
                    postgres_protocol::password::scram_sha_256(password.expose().as_bytes())
                };
                Some(encoded)
            }
        } else {
            None
        };

        let password_sql = match &encoded_password {
            Some(encoded) => PasswordSql::Encoded(encoded.as_str()),
            None => PasswordSql::Redacted,
        };
        let statements = role_change_sql(&change, password_sql)?;
        for statement in &statements {
            let outcome = tokio::time::timeout_at(deadline, tx.batch_execute(statement)).await;
            let failure = match outcome {
                Err(_) => Some(CoreError::Timeout),
                Ok(Err(err)) => Some(sql_admin::redact_error(
                    map_pg_error(err),
                    encoded_password.as_deref(),
                )),
                Ok(Ok(())) => None,
            };
            if let Some(failure) = failure {
                let _ = tokio::time::timeout(Duration::from_secs(3), tx.rollback()).await;
                return Err(failure);
            }
        }

        let name = change.desired.name.clone();
        let verify = async {
            let params: [&(dyn ToSql + Sync); 1] = [&name];
            let role_rows = tx
                .query(metadata::LIST_ROLES, &params)
                .await
                .map_err(map_pg_error)?;
            let Some(row) = role_rows.first() else {
                return Ok::<Vec<String>, CoreError>(vec![
                    "role not found after apply".to_string(),
                ]);
            };
            let (final_role, _) = sql_admin::map_role_row(row)?;
            let grant_rows = tx
                .query(metadata::ROLE_GRANTS, &params)
                .await
                .map_err(map_pg_error)?;
            let final_grants = sql_admin::collect_grants(grant_rows.iter())?;
            Ok::<Vec<String>, CoreError>(sql_admin::verification_failures(
                &change,
                &final_role,
                &final_grants,
            ))
        };
        let failures = match tokio::time::timeout_at(deadline, verify).await {
            Ok(Ok(failures)) => failures,
            Ok(Err(err)) => {
                let _ = tokio::time::timeout(Duration::from_secs(3), tx.rollback()).await;
                return Err(sql_admin::redact_error(err, encoded_password.as_deref()));
            }
            Err(_) => {
                let _ = tokio::time::timeout(Duration::from_secs(3), tx.rollback()).await;
                return Err(CoreError::Timeout);
            }
        };
        if !failures.is_empty() {
            let _ = tokio::time::timeout(Duration::from_secs(3), tx.rollback()).await;
            return Err(CoreError::Query(format!(
                "server did not apply: {}",
                failures.join("; ")
            )));
        }

        match tokio::time::timeout_at(deadline, tx.commit()).await {
            Err(_) => Err(CoreError::CommitUnknown(
                "timed out while committing the role change transaction; outcome is unknown"
                    .to_string(),
            )),
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                if err.as_db_error().is_some() && !ends_connection(&err) {
                    Err(sql_admin::redact_error(
                        map_pg_error(err),
                        encoded_password.as_deref(),
                    ))
                } else {
                    let message = lost_commit_reason(&err);
                    Err(CoreError::CommitUnknown(sql_admin::redact_text(
                        &message,
                        encoded_password.as_deref(),
                    )))
                }
            }
        }
    }
}

fn validation_error(errors: Vec<RoleFieldError>) -> CoreError {
    let message = errors
        .iter()
        .map(|error| format!("{}: {}", error.field, error.message))
        .collect::<Vec<_>>()
        .join("; ");
    CoreError::Query(format!("invalid role change: {message}"))
}

/// Parses and re-quotes a possibly qualified object name for PostgreSQL.
fn quote_object_name(name: &str) -> CoreResult<String> {
    if name.trim().is_empty() {
        return Err(CoreError::Query(
            "Object name must not be empty".to_string(),
        ));
    }
    let parts = parse_object_name(name, Dialect::Postgres)
        .ok_or_else(|| CoreError::Query(format!("Invalid object name: {name}")))?;
    Ok(parts
        .iter()
        .map(|part| quote_ident(part))
        .collect::<Vec<_>>()
        .join("."))
}

/// Builds the `EXPLAIN` statement sent to PostgreSQL for `sql`.
fn build_explain_sql(sql: &str, mode: ExplainMode) -> String {
    match mode {
        ExplainMode::Estimated => format!("EXPLAIN (FORMAT JSON, VERBOSE)\n{sql}"),
        ExplainMode::Actual => format!("EXPLAIN (ANALYZE, BUFFERS, VERBOSE, FORMAT JSON)\n{sql}"),
    }
}

/// Runs `EXPLAIN` inside a dedicated connection's transaction and always rolls it back.
async fn explain_with_connection(
    client: &mut Client,
    request: &ExplainRequest,
    effective_read_only: bool,
) -> CoreResult<ExecutionPlan> {
    let transaction_read_only = request.mode == ExplainMode::Estimated || effective_read_only;
    let tx = client
        .build_transaction()
        .read_only(transaction_read_only)
        .start()
        .await
        .map_err(map_pg_error)?;

    let outcome = explain_in_transaction(&tx, request).await;
    // Even a writable actual plan must never commit the explained statement's effects.
    if let Err(err) = tx.rollback().await {
        tracing::debug!("failed to roll back the EXPLAIN transaction: {err}");
    }
    outcome
}

async fn explain_in_transaction(
    tx: &tokio_postgres::Transaction<'_>,
    request: &ExplainRequest,
) -> CoreResult<ExecutionPlan> {
    if let Some(timeout) = request.timeout {
        let milliseconds = statement_timeout_millis(timeout);
        tx.batch_execute(&format!("SET LOCAL statement_timeout = '{milliseconds}ms'"))
            .await
            .map_err(map_pg_error)?;
    }

    let explain_sql = build_explain_sql(&request.sql, request.mode);
    // The extended protocol rejects multi-statement strings such as `SELECT 1; DROP TABLE x`
    // during parse, so there is deliberately no simple-query fallback here.
    let statement = tx.prepare(&explain_sql).await.map_err(map_pg_error)?;
    let expected_params = statement.params().len();
    if expected_params != 0 {
        return Err(CoreError::Query(
            "EXPLAIN does not support unbound $n parameters".to_string(),
        ));
    }

    let rows = tx.query(&statement, &[]).await.map_err(map_pg_error)?;
    let mut raw_json = String::new();
    for row in rows {
        let raw = row.try_get::<_, RawValue<'_>>(0).map_err(map_pg_error)?;
        let Some(bytes) = raw.bytes else {
            continue;
        };
        match decode(row.columns()[0].type_(), bytes) {
            CellValue::Text(value) | CellValue::Other(value) => raw_json.push_str(&value),
            CellValue::Null => {}
            other => raw_json.push_str(&other.to_string()),
        }
    }
    if raw_json.is_empty() {
        return Err(CoreError::Query(
            "No execution plan was returned for this statement".to_string(),
        ));
    }

    match parse_postgres_plan(&raw_json) {
        Ok(mut plan) => {
            plan.mode = request.mode;
            Ok(plan)
        }
        Err(parse_err) => Ok(raw_only_plan(
            raw_json,
            PlanFormat::Json,
            Dialect::Postgres,
            request.mode,
            parse_err.to_string(),
        )),
    }
}

/// Sends a cancel request and waits until the server has passed it on.
async fn send_cancel(canceller: &Canceller) -> CoreResult<()> {
    tokio::time::timeout(CANCEL_DRAIN_TIMEOUT, canceller.cancel())
        .await
        .map_err(|_| CoreError::Timeout)?
}

/// Waits for a stopped query to finish and returns its result.
///
/// `None` means it did not finish within the grace period, so the connection must be dropped.
async fn drain<F, T>(work: &mut F) -> Option<CoreResult<T>>
where
    F: Future<Output = CoreResult<T>> + Unpin,
{
    let result = tokio::time::timeout(CANCEL_DRAIN_TIMEOUT, work).await.ok();
    if result.is_none() {
        tracing::warn!(
            "stopped PostgreSQL query did not drain within the grace period; dropping the \
             connection so the next query reconnects"
        );
    }
    result
}

/// Brings the session back to a known state after a statement failed.
///
/// An error arrives before the status that follows it, so wait for that. A transaction Infradeck
/// started itself must not stay open. Returns whether the connection can be used again.
async fn settle(connection: &PgConn, own_transaction: bool) -> bool {
    let settling = async {
        connection.client.check_connection().await?;
        if own_transaction && connection.has_transaction() {
            connection.client.batch_execute("ROLLBACK").await?;
        }
        Ok::<_, tokio_postgres::Error>(())
    };
    let settled = tokio::time::timeout(CANCEL_DRAIN_TIMEOUT, settling).await;
    matches!(settled, Ok(Ok(()))) && !(own_transaction && connection.has_transaction())
}

/// What a session is busy with, seen from the side that may have to stop it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Infradeck's own messages, or none at all.
    Own,
    /// The user's statement, inside a transaction that has yet to be committed.
    Undoable,
    /// The user's statement, which commits by itself when it succeeds.
    Atomic,
    /// The user's statement, which may commit part of its work before it ends.
    Steps,
    /// Infradeck's own `COMMIT`.
    Commit,
}

impl Phase {
    const ALL: [Self; 5] = [
        Self::Own,
        Self::Undoable,
        Self::Atomic,
        Self::Steps,
        Self::Commit,
    ];

    /// The phase of a statement of the user that is sent as it is.
    ///
    /// `as_script` says that the server may find several statements in it.
    fn of(shape: &Shape<'_>, before: TransactionState, as_script: bool) -> Self {
        let in_transaction = before != TransactionState::Idle;
        let can_be_undone = if in_transaction {
            !shape.commits()
        } else {
            // The server commits a script by itself, also what the functions of its reads wrote.
            shape.reads && !as_script
        };
        if shape.commits_in_steps(in_transaction, as_script) {
            Self::Steps
        } else if can_be_undone {
            Self::Undoable
        } else {
            Self::Atomic
        }
    }

    fn runs_user_statement(self) -> bool {
        matches!(self, Self::Undoable | Self::Atomic | Self::Steps)
    }

    /// Whether the server may save something in this phase, even if the client no longer listens.
    fn commits(self) -> bool {
        matches!(self, Self::Atomic | Self::Steps | Self::Commit)
    }

    /// The error for a message that failed in this phase.
    fn error(self, err: tokio_postgres::Error) -> CoreError {
        if self.commits() && ends_connection(&err) {
            return CoreError::CommitUnknown(
                "the connection was lost before PostgreSQL confirmed the statement".to_string(),
            );
        }
        map_pg_error(err)
    }
}

/// Whether the server gave no answer to a statement because the connection ended.
///
/// A server that shuts down finishes a commit it has begun and only then sends its last message, a
/// `FATAL` error. PgBouncer sends one when it loses the server. So that error does not say that the
/// statement failed.
fn ends_connection(err: &tokio_postgres::Error) -> bool {
    err.is_closed()
        || err
            .as_db_error()
            .is_some_and(|err| match err.parsed_severity() {
                Some(severity) => matches!(severity, Severity::Fatal | Severity::Panic),
                // PgBouncer only sends the text, which a server could translate.
                None => matches!(err.severity(), "FATAL" | "PANIC"),
            })
}

/// Why the outcome of a commit is unknown, with the server's last words if there were any.
fn lost_commit_reason(err: &tokio_postgres::Error) -> String {
    let reason = err
        .as_db_error()
        .map_or_else(|| err.to_string(), |err| err.message().to_string());
    format!("connection lost during COMMIT: {reason}")
}

/// Connects a running statement with the code that may stop it.
///
/// A cancel request only stops the message the server is working on. One statement takes several
/// messages (prepare, bind, execute), so a stopped statement must also send nothing more itself.
/// Infradeck's own messages must not be hit by a request that arrives late, so they wait for it.
#[derive(Debug, Default)]
struct Progress {
    stopped: AtomicBool,
    phase: AtomicU8,
    /// Whether the statement runs in a transaction Infradeck started for it.
    owns_transaction: AtomicBool,
    /// Set while a cancel request may be on its way: until when to wait for it.
    ///
    /// If it is still missing then, the session is kept anyway. The request may stop a later
    /// statement, which the user sees. A new session would silently lose settings such as the
    /// `search_path`, and the next write could go to another schema.
    cancelling: watch::Sender<Option<Instant>>,
}

impl Progress {
    /// Tells the statement to send nothing more, and returns what is running right now.
    ///
    /// Call [`Self::cancel`] next.
    fn stop(&self) -> Phase {
        self.stopped.store(true, Ordering::SeqCst);
        let phase = self.phase();
        // Infradeck's own messages are quick, and cancelling one could leave its transaction open or
        // break the user's.
        let wait_until = Instant::now() + CANCEL_ARRIVAL_TIMEOUT;
        self.cancelling
            .send_replace(phase.runs_user_statement().then_some(wait_until));
        phase
    }

    /// Stops the user's statement on the server. Runs next to the statement and never ends.
    async fn cancel(&self, canceller: &Canceller) -> Infallible {
        let is_wanted = self.cancelling.borrow().is_some();
        if is_wanted {
            let sent = send_cancel(canceller).await;
            if let Err(err) = &sent {
                tracing::debug!("PostgreSQL cancel request failed: {err}");
            }
            // Without an answer the request may still arrive.
            if !matches!(sent, Err(CoreError::Timeout)) {
                self.cancelling.send_replace(None);
            }
        }
        std::future::pending().await
    }

    fn phase(&self) -> Phase {
        Phase::ALL[usize::from(self.phase.load(Ordering::SeqCst))]
    }

    /// Runs one message of the user's statement, or fails if the statement was stopped before.
    async fn during<T>(
        &self,
        phase: Phase,
        message: impl Future<Output = Result<T, tokio_postgres::Error>>,
    ) -> CoreResult<Result<T, tokio_postgres::Error>> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(CoreError::Cancelled);
        }
        self.enter(phase);
        let output = message.await;
        let cancelling = *self.cancelling.borrow();
        if let Some(mut wait_until) = cancelling {
            let was_stopped = output
                .as_ref()
                .is_err_and(|err| err.code() == Some(&SqlState::QUERY_CANCELED));
            if was_stopped {
                wait_until = wait_until.min(Instant::now() + CANCEL_CONFIRMATION_TIMEOUT);
            }
            let mut cancelling = self.cancelling.subscribe();
            let arrived = cancelling.wait_for(Option::is_none);
            if tokio::time::timeout_at(wait_until, arrived).await.is_err() {
                tracing::debug!("PostgreSQL did not confirm the cancel request");
            }
        }
        self.enter(Phase::Own);
        Ok(output)
    }

    fn enter(&self, phase: Phase) {
        self.phase.store(phase as u8, Ordering::SeqCst);
    }
}

async fn run_statement(
    client: &mut Client,
    before: TransactionState,
    request: &QueryRequest,
    shape: &Shape<'_>,
    read_only: bool,
    max_rows: usize,
    progress: &Progress,
) -> CoreResult<StatementOutcome> {
    if shape.is_script && !request.params.is_empty() {
        return Err(CoreError::Unsupported(
            "parameters are not supported in multi-statement scripts",
        ));
    }

    if shape.reads {
        match before {
            TransactionState::Failed => {
                return Err(CoreError::Query(FAILED_TRANSACTION.to_string()));
            }
            TransactionState::Open => {
                return with_savepoint(client, read_only, request.timeout, async {
                    if !shape.is_script {
                        let statement = progress
                            .during(Phase::Undoable, client.prepare(shape.sql))
                            .await?
                            .map_err(map_pg_error)?;
                        ensure_param_count(&statement, request)?;
                        let params: Vec<Param<'_>> = request.params.iter().map(Param).collect();
                        let read = LimitedRead {
                            sql: shape.sql,
                            statement: &statement,
                            params: &params,
                            max_rows,
                        };
                        let rows = read.in_open_transaction(client, progress).await?;
                        Ok(StatementOutcome {
                            result: rows_to_result(&statement_columns(&statement), rows, max_rows),
                            provenance: Some(column_provenance(&statement)),
                        })
                    } else if read_only {
                        let result = read_script(client, None, shape.sql, max_rows, progress);
                        Ok(StatementOutcome {
                            result: result.await?,
                            provenance: None,
                        })
                    } else {
                        run_script(client, shape, before, max_rows, progress).await
                    }
                })
                .await;
            }
            TransactionState::Idle => {}
        }
    }

    if shape.is_script {
        return if read_only {
            read_script_in_own_transaction(client, request, max_rows, progress).await
        } else {
            run_script(client, shape, before, max_rows, progress).await
        };
    }

    // Preparing a script fails, and that failure would abort the user's transaction.
    let needs_savepoint = before == TransactionState::Open && !shape.is_certain;
    if needs_savepoint {
        client
            .batch_execute(&format!("SAVEPOINT {READ_SAVEPOINT}"))
            .await
            .map_err(map_pg_error)?;
    }
    if is_deallocate_all(shape.sql) {
        return deallocate_all(client, progress).await;
    }
    let prepared = progress
        .during(Phase::Undoable, client.prepare(shape.sql))
        .await;
    if needs_savepoint {
        undo_to_savepoint(client).await?;
    }
    match prepared? {
        Ok(statement) => {
            execute_prepared(
                client, before, &statement, request, shape, read_only, max_rows, progress,
            )
            .await
        }
        Err(err)
            if !read_only
                && request.params.is_empty()
                // In a transaction the failure has aborted, the second try would only say that.
                && (before == TransactionState::Idle || needs_savepoint)
                && (is_multi_statement_error(&err) || is_extended_protocol_unsupported(&err)) =>
        {
            run_script(client, shape, before, max_rows, progress).await
        }
        Err(err) if is_multi_statement_error(&err) && !request.params.is_empty() => Err(
            CoreError::Unsupported("parameters are not supported in multi-statement scripts"),
        ),
        Err(err) => Err(map_pg_error(err)),
    }
}

/// Runs `DEALLOCATE ALL`, but only for the statements that the user prepared.
///
/// The original also removes the statements which the client library has prepared to look up types,
/// and the library goes on using them.
async fn deallocate_all(client: &Client, progress: &Progress) -> CoreResult<StatementOutcome> {
    let prepared = progress
        .during(Phase::Undoable, client.simple_query(PREPARED_BY_USER))
        .await?
        .map_err(map_pg_error)?;
    let sql: String = prepared
        .iter()
        .filter_map(|message| match message {
            SimpleQueryMessage::Row(row) => row.get(0),
            _ => None,
        })
        .map(|name| format!("DEALLOCATE {};", quote_ident(name)))
        .collect();
    progress
        .during(Phase::Undoable, client.batch_execute(&sql))
        .await?
        .map_err(map_pg_error)?;
    Ok(StatementOutcome {
        result: affected_rows(0),
        provenance: None,
    })
}

/// Runs a prepared statement outside a savepoint.
#[allow(clippy::too_many_arguments)]
async fn execute_prepared(
    client: &mut Client,
    before: TransactionState,
    statement: &Statement,
    request: &QueryRequest,
    shape: &Shape<'_>,
    read_only: bool,
    max_rows: usize,
    progress: &Progress,
) -> CoreResult<StatementOutcome> {
    ensure_param_count(statement, request)?;
    let params: Vec<Param<'_>> = request.params.iter().map(Param).collect();
    let provenance = Some(column_provenance(statement));

    // PostgreSQL finishes the writing parts of a `WITH` before it returns the first row, so the
    // row limit is safe for every query here.
    let is_query = has_cursor_support(shape.sql) && !statement.columns().is_empty();
    if shape.reads || (is_query && before == TransactionState::Idle) {
        let read = LimitedRead {
            sql: shape.sql,
            statement,
            params: &params,
            max_rows,
        };
        let rows = read
            .in_own_transaction(client, read_only, request.timeout, progress)
            .await?;
        return Ok(StatementOutcome {
            result: rows_to_result(&statement_columns(statement), rows, max_rows),
            provenance,
        });
    }

    // Everything else runs straight on the connection. Wrapping a user statement in an implicit
    // `BEGIN`/`COMMIT` would change its meaning, and some statements refuse to run in one.
    let phase = Phase::of(shape, before, false);
    let result = if statement.columns().is_empty() {
        let affected = progress
            .during(phase, client.execute_raw(statement, params.iter()))
            .await?
            .map_err(|err| phase.error(err))?;
        affected_rows(affected)
    } else {
        // DML with a result set, for example `UPDATE ... RETURNING`.
        let rows = progress
            .during(phase, stream_rows(client, statement, &params, max_rows))
            .await?
            .map_err(|err| phase.error(err))?;
        rows_to_result(&statement_columns(statement), rows, max_rows)
    };

    if before == TransactionState::Failed && shape.commits() {
        let mut message = COMMIT_ROLLED_BACK.to_string();
        if shape.ends == Some(TransactionEnd::CommitAndChain) {
            message.push_str(CHAINED_TRANSACTION);
        }
        return Err(CoreError::Query(message));
    }
    Ok(StatementOutcome { result, provenance })
}

fn ensure_param_count(statement: &Statement, request: &QueryRequest) -> CoreResult<()> {
    let expected = statement.params().len();
    if expected != request.params.len() {
        return Err(CoreError::Query(format!(
            "query expects {expected} parameters, but {} were supplied",
            request.params.len()
        )));
    }
    Ok(())
}

fn column_provenance(statement: &Statement) -> Vec<ColumnProvenance> {
    statement
        .columns()
        .iter()
        .map(|column| ColumnProvenance {
            table_oid: column.table_oid(),
            column_id: column.column_id(),
        })
        .collect()
}

/// The result of a statement that returns no rows.
fn affected_rows(count: u64) -> TabularResult {
    TabularResult {
        rows_affected: Some(count),
        ..TabularResult::empty()
    }
}

/// Runs a statement to its end and keeps up to `max_rows + 1` of its rows.
///
/// Reading on after the limit matters for writes: only the end of the answer tells whether they
/// were committed.
async fn stream_rows(
    client: &Client,
    statement: &Statement,
    params: &[Param<'_>],
    max_rows: usize,
) -> Result<Vec<Row>, tokio_postgres::Error> {
    let mut stream = pin!(client.query_raw(statement, params.iter()).await?);
    let mut rows = Vec::new();
    while let Some(row) = stream.next().await {
        let row = row?;
        if rows.len() <= max_rows {
            rows.push(row);
        }
    }
    Ok(rows)
}

/// One read-only statement whose row limit is enforced by the server.
///
/// Both variants ask for `max_rows + 1` rows, so the caller can tell whether there were more.
struct LimitedRead<'a> {
    sql: &'a str,
    statement: &'a Statement,
    params: &'a [Param<'a>],
    max_rows: usize,
}

impl LimitedRead<'_> {
    fn fetch_rows(&self) -> i32 {
        self.max_rows.saturating_add(1).min(i32::MAX as usize) as i32
    }

    /// Runs the statement in a transaction of its own. The session must not have one open: ending
    /// this transaction would end the user's.
    ///
    /// Layer 2 of read-only mode: a read-only transaction refuses writes even if the string guard
    /// was bypassed. On a writable connection the transaction still gives us a portal whose
    /// server-side `Execute(max_rows)` stops early, then commits so side effects of a read query
    /// behave as before.
    async fn in_own_transaction(
        &self,
        client: &mut Client,
        read_only: bool,
        timeout: Option<Duration>,
        progress: &Progress,
    ) -> CoreResult<Vec<Row>> {
        progress.owns_transaction.store(true, Ordering::SeqCst);
        // Without the option the session's own default applies, which may be read-only as well.
        let mut builder = client.build_transaction();
        if read_only {
            builder = builder.read_only(true);
        }
        let transaction = builder.start().await.map_err(map_pg_error)?;
        let rows = async {
            if read_only && let Some(timeout) = timeout {
                transaction
                    .batch_execute(&local_statement_timeout(timeout))
                    .await
                    .map_err(map_pg_error)?;
            }
            self.in_portal(&transaction, progress).await
        }
        .await;

        if rows.is_ok() && !read_only {
            // The read is done, so a stop that comes now no longer changes anything.
            progress.enter(Phase::Commit);
            let committed = transaction.commit().await;
            progress.enter(Phase::Own);
            committed.map_err(|err| Phase::Commit.error(err))?;
        } else {
            let rollback = transaction.rollback().await;
            // The first error is the useful one.
            if rows.is_ok() {
                rollback.map_err(map_pg_error)?;
            }
        }
        rows
    }

    /// Runs the statement through a portal of `transaction`.
    async fn in_portal(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        progress: &Progress,
    ) -> CoreResult<Vec<Row>> {
        let portal = progress
            .during(
                Phase::Undoable,
                transaction.bind_raw(self.statement, self.params.iter()),
            )
            .await?
            .map_err(map_pg_error)?;
        progress
            .during(
                Phase::Undoable,
                transaction.query_portal(&portal, self.fetch_rows()),
            )
            .await?
            .map_err(map_pg_error)
    }

    /// Runs the statement inside the transaction the user already has open, without ending it.
    ///
    /// `tokio-postgres` only offers portals for transactions it started itself, so the row limit
    /// comes from an SQL cursor. Call this inside [`with_savepoint`], which cleans up after errors.
    /// A statement that must not stop early is read to its end instead.
    async fn in_open_transaction(
        &self,
        client: &Client,
        progress: &Progress,
    ) -> CoreResult<Vec<Row>> {
        // `SHOW` and `EXPLAIN` answer with a few rows and do not work with a cursor.
        if !has_cursor_support(self.sql) || !can_use_portal_limit(self.sql, self.max_rows.max(1)) {
            return progress
                .during(
                    Phase::Undoable,
                    stream_rows(client, self.statement, self.params, self.max_rows),
                )
                .await?
                .map_err(map_pg_error);
        }

        // Every message is sent on its own, so that nothing follows a message that was stopped.
        // The extended protocol accepts exactly one statement, so nothing in `sql` can follow it.
        let sql = format!("DECLARE {RESULT_CURSOR} NO SCROLL CURSOR FOR\n{}", self.sql);
        let declare = progress
            .during(
                Phase::Undoable,
                client.prepare_typed(&sql, self.statement.params()),
            )
            .await?
            .map_err(map_pg_error)?;
        progress
            .during(
                Phase::Undoable,
                client.execute_raw(&declare, self.params.iter()),
            )
            .await?
            .map_err(map_pg_error)?;

        let sql = format!("FETCH FORWARD {} FROM {RESULT_CURSOR}", self.fetch_rows());
        let fetch = progress
            .during(Phase::Undoable, client.prepare(&sql))
            .await?
            .map_err(map_pg_error)?;
        let rows = progress
            .during(Phase::Undoable, client.query(&fetch, &[]))
            .await?
            .map_err(map_pg_error)?;
        client
            .batch_execute(&format!("CLOSE {RESULT_CURSOR}"))
            .await
            .map_err(map_pg_error)?;
        Ok(rows)
    }
}

/// Runs a read inside the user's open transaction without putting that transaction at risk.
///
/// In PostgreSQL any error aborts the whole transaction. Behind a savepoint only the read is lost,
/// also when it is stopped. With `read_only` the server refuses writes until the savepoint is
/// undone, which restores the read-write mode and the timeout.
async fn with_savepoint<T>(
    client: &Client,
    read_only: bool,
    timeout: Option<Duration>,
    work: impl Future<Output = CoreResult<T>>,
) -> CoreResult<T> {
    let mut setup = format!("SAVEPOINT {READ_SAVEPOINT}");
    if read_only {
        setup.push_str("; SET LOCAL transaction_read_only = on");
        if let Some(timeout) = timeout {
            setup.push_str("; ");
            setup.push_str(&local_statement_timeout(timeout));
        }
    }
    client.batch_execute(&setup).await.map_err(map_pg_error)?;

    let outcome = work.await;
    let cleanup = if outcome.is_ok() && !read_only {
        // Keep what the functions of a read may have changed, as without a savepoint.
        client
            .batch_execute(&format!("RELEASE SAVEPOINT {READ_SAVEPOINT}"))
            .await
            .map_err(map_pg_error)
    } else {
        undo_to_savepoint(client).await
    };
    // The first error is the useful one.
    let value = outcome?;
    cleanup?;
    Ok(value)
}

async fn undo_to_savepoint(client: &Client) -> CoreResult<()> {
    client
        .batch_execute(&format!(
            "ROLLBACK TO SAVEPOINT {READ_SAVEPOINT}; RELEASE SAVEPOINT {READ_SAVEPOINT}"
        ))
        .await
        .map_err(map_pg_error)
}

fn local_statement_timeout(timeout: Duration) -> String {
    format!(
        "SET LOCAL statement_timeout = {}",
        statement_timeout_millis(timeout.saturating_add(SERVER_TIMEOUT_MARGIN))
    )
}

/// Sends text with several statements as it is and returns the last result.
async fn run_script(
    client: &Client,
    shape: &Shape<'_>,
    before: TransactionState,
    max_rows: usize,
    progress: &Progress,
) -> CoreResult<StatementOutcome> {
    let phase = Phase::of(shape, before, true);
    let messages = progress
        .during(phase, client.simple_query(shape.sql))
        .await?
        .map_err(|err| phase.error(err))?;
    Ok(StatementOutcome {
        result: simple_messages_to_result(messages, max_rows),
        provenance: None,
    })
}

async fn read_script_in_own_transaction(
    client: &mut Client,
    request: &QueryRequest,
    max_rows: usize,
    progress: &Progress,
) -> CoreResult<StatementOutcome> {
    progress.owns_transaction.store(true, Ordering::SeqCst);
    let transaction = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(map_pg_error)?;
    let result = async {
        if let Some(timeout) = request.timeout {
            transaction
                .batch_execute(&local_statement_timeout(timeout))
                .await
                .map_err(map_pg_error)?;
        }
        let client = transaction.client();
        read_script(client, Some(&transaction), &request.sql, max_rows, progress).await
    }
    .await;
    let rollback = transaction.rollback().await;
    let result = result?;
    rollback.map_err(map_pg_error)?;
    Ok(StatementOutcome {
        result,
        provenance: None,
    })
}

/// Runs the statements of a read-only script one by one and returns the last result.
///
/// The script is never sent as one text. The extended protocol accepts a single statement, so if
/// the server reads the text differently from the guard, it refuses it instead of running a hidden
/// `COMMIT` that would end the read-only transaction.
async fn read_script(
    client: &Client,
    transaction: Option<&tokio_postgres::Transaction<'_>>,
    script: &str,
    max_rows: usize,
    progress: &Progress,
) -> CoreResult<TabularResult> {
    let mut result = TabularResult::empty();
    for range in split_postgres_statements(script)? {
        let sql = &script[range];
        sql_guard::ensure_read_only(sql)?;
        let statement = progress
            .during(Phase::Undoable, client.prepare(sql))
            .await?
            .map_err(map_pg_error)?;
        let read = LimitedRead {
            sql,
            statement: &statement,
            params: &[],
            max_rows,
        };
        let rows = match transaction {
            Some(transaction) => read.in_portal(transaction, progress).await?,
            None => read.in_open_transaction(client, progress).await?,
        };
        result = rows_to_result(&statement_columns(&statement), rows, max_rows);
    }
    Ok(result)
}

fn is_extended_protocol_unsupported(err: &tokio_postgres::Error) -> bool {
    err.as_db_error()
        .is_some_and(|db_error| db_error.code().code() == "0A000")
}

fn statement_columns(statement: &Statement) -> Vec<ColumnMeta> {
    statement
        .columns()
        .iter()
        .map(|column| ColumnMeta {
            name: column.name().to_string(),
            type_name: Some(column.type_().name().to_string()),
            nullable: None,
        })
        .collect()
}

fn rows_to_result(columns: &[ColumnMeta], mut rows: Vec<Row>, max_rows: usize) -> TabularResult {
    let truncated = rows.len() > max_rows;
    rows.truncate(max_rows);

    TabularResult {
        columns: columns.to_vec(),
        rows: rows_to_cells(rows),
        rows_affected: None,
        truncated,
        editability: Editability::Unknown,
        more_results: Vec::new(),
        dropped_results: 0,
    }
}

fn rows_to_cells(rows: Vec<Row>) -> Vec<Vec<CellValue>> {
    rows.into_iter()
        .map(|row| {
            let mut cells = Vec::with_capacity(row.len());
            for index in 0..row.len() {
                let raw = row.try_get::<_, RawValue<'_>>(index);
                let cell = match raw {
                    Ok(raw) => match raw.bytes {
                        Some(bytes) => decode(row.columns()[index].type_(), bytes),
                        None => CellValue::Null,
                    },
                    Err(err) => CellValue::Other(Arc::from(format!("<decode error: {err}>"))),
                };
                cells.push(cell);
            }
            cells
        })
        .collect()
}

fn simple_messages_to_result(messages: Vec<SimpleQueryMessage>, max_rows: usize) -> TabularResult {
    let mut columns = Vec::new();
    let mut rows: Vec<Vec<CellValue>> = Vec::new();
    let mut rows_affected = None;
    let mut truncated = false;

    for message in messages {
        match message {
            SimpleQueryMessage::RowDescription(description) => {
                columns = description
                    .iter()
                    .map(|column| ColumnMeta::new(column.name()))
                    .collect();
                rows.clear();
                rows_affected = None;
                truncated = false;
            }
            SimpleQueryMessage::Row(row) => {
                if rows.len() >= max_rows {
                    truncated = true;
                    continue;
                }

                let mut cells = Vec::with_capacity(row.len());
                let mut failed = false;
                for index in 0..row.len() {
                    match row.try_get(index) {
                        Ok(Some(value)) => cells.push(CellValue::Text(Arc::from(value))),
                        Ok(None) => cells.push(CellValue::Null),
                        Err(err) => {
                            tracing::debug!("simple query row decode failed: {err}");
                            failed = true;
                            break;
                        }
                    }
                }
                if !failed {
                    rows.push(cells);
                }
            }
            SimpleQueryMessage::CommandComplete(count) if columns.is_empty() => {
                rows_affected = Some(count);
            }
            _ => {}
        }
    }

    TabularResult {
        columns,
        rows,
        rows_affected,
        truncated,
        editability: Editability::Unknown,
        more_results: Vec::new(),
        dropped_results: 0,
    }
}

fn statement_timeout_millis(timeout: Duration) -> u64 {
    let millis = timeout.as_millis().max(1);
    u64::try_from(millis)
        .unwrap_or(u64::MAX)
        .min(i32::MAX as u64)
}

fn is_multi_statement_error(err: &tokio_postgres::Error) -> bool {
    err.as_db_error().is_some_and(|db_error| {
        db_error.code().code() == "42601" && db_error.message().contains("multiple commands")
    })
}

/// Maps a SQLSTATE to an Infradeck error without server context.
///
/// Used for classification and by tests; [`map_pg_error`] adds the server message. For `57014` the
/// message matters: it also stands for the server's own `statement_timeout`.
pub fn map_sqlstate(code: &str) -> CoreError {
    match code {
        "28P01" | "28000" => CoreError::Auth(format!("authentication failed (SQLSTATE {code})")),
        "57014" => CoreError::Cancelled,
        "25006" => CoreError::ReadOnlyViolation(
            "server rejected the statement because the transaction is read-only".into(),
        ),
        other => CoreError::Query(format!("database error (SQLSTATE {other})")),
    }
}

/// Maps a `tokio-postgres` error to a [`CoreError`].
///
/// A statement that Infradeck stopped itself is reported as cancelled where it was stopped. Here
/// `57014` means that the server or somebody else stopped it, and its message says why.
pub fn map_pg_error(err: tokio_postgres::Error) -> CoreError {
    let Some(db_error) = err.as_db_error() else {
        return CoreError::Connection(err.to_string());
    };

    match db_error.code().code() {
        "28P01" | "28000" => {
            CoreError::Auth(format!("authentication failed: {}", db_error.message()))
        }
        "25006" => CoreError::ReadOnlyViolation(
            "server rejected the statement because the transaction is read-only".into(),
        ),
        code => CoreError::Query(format!("{} (SQLSTATE {code})", db_error.message())),
    }
}

/// A query parameter encoded in PostgreSQL's text format.
///
/// Text format keeps parameter handling independent of the type inferred by the server: integers,
/// floats, booleans and bytea all use their textual input representation, which PostgreSQL parses
/// exactly like a literal. That avoids `ToSql` type mismatches such as an `i64` sent to an `int4`
/// parameter.
struct Param<'a>(&'a CellValue);

impl std::fmt::Debug for Param<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print parameter values: they may contain secrets.
        let kind = match self.0 {
            CellValue::Null => "null",
            CellValue::Bool(_) => "bool",
            CellValue::Int(_) => "int",
            CellValue::Float(_) => "float",
            CellValue::Text(_) => "text",
            CellValue::Bytes(_) => "bytes",
            CellValue::Other(_) => "other",
        };
        formatter.write_str(kind)
    }
}

impl ToSql for Param<'_> {
    fn to_sql(
        &self,
        _ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
        match self.0 {
            CellValue::Null => Ok(IsNull::Yes),
            CellValue::Bytes(bytes) => {
                out.extend_from_slice(infradeck_core::hex_bytes(bytes).as_bytes());
                Ok(IsNull::No)
            }
            CellValue::Float(value) => {
                let text = match *value {
                    value if value.is_nan() => "NaN".to_string(),
                    value if value == f64::INFINITY => "Infinity".to_string(),
                    value if value == f64::NEG_INFINITY => "-Infinity".to_string(),
                    value => value.to_string(),
                };
                out.extend_from_slice(text.as_bytes());
                Ok(IsNull::No)
            }
            value => {
                out.extend_from_slice(value.to_string().as_bytes());
                Ok(IsNull::No)
            }
        }
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    fn encode_format(&self, _ty: &Type) -> Format {
        Format::Text
    }

    postgres_types::to_sql_checked!();
}

/// Creates [`PostgresProvider`] instances for PostgreSQL profiles.
pub struct PostgresProviderFactory;

#[async_trait]
impl ProviderFactory for PostgresProviderFactory {
    fn kind(&self) -> ServiceKind {
        ServiceKind::Postgres
    }

    fn supports(&self, profile: &ConnectionProfile) -> bool {
        profile.kind == ServiceKind::Postgres
            && matches!(&profile.auth, AuthMethod::Credentials { .. })
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secrets: Arc<dyn SecretStore>,
    ) -> CoreResult<Arc<dyn ConnectionProvider>> {
        let password = match profile.auth.secret_key() {
            Some(key) => secrets.get(key)?,
            None => None,
        };
        let has_explicit_database = profile
            .database
            .as_deref()
            .map(str::trim)
            .is_some_and(|database| !database.is_empty());
        let config = build_config(profile, password)?;
        let tls = TlsSetup::for_mode(profile.tls)?;

        match PostgresProvider::open(config.clone(), profile.id, profile.read_only, tls.clone())
            .await
        {
            Ok(provider) => Ok(Arc::new(provider)),
            Err(err) if !has_explicit_database && is_default_db_permission_error(&err) => {
                // Mirror libpq/psql: when the default "postgres" maintenance database is
                // restricted (e.g. REVOKE CONNECT FROM PUBLIC), try a database matching the
                // username before failing with an actionable hint.
                if let Some(username) = config
                    .get_user()
                    .map(str::trim)
                    .filter(|user| !user.is_empty() && *user != DEFAULT_DATABASE)
                    .map(str::to_string)
                {
                    let mut fallback = config;
                    fallback.dbname(&username);
                    if let Ok(provider) =
                        PostgresProvider::open(fallback, profile.id, profile.read_only, tls).await
                    {
                        return Ok(Arc::new(provider));
                    }
                }
                Err(default_db_permission_hint(err))
            }
            Err(err) => Err(err),
        }
    }
}

fn is_default_db_permission_error(err: &CoreError) -> bool {
    match err {
        CoreError::Query(message) | CoreError::Auth(message) => message.contains("SQLSTATE 42501"),
        _ => false,
    }
}

fn default_db_permission_hint(err: CoreError) -> CoreError {
    CoreError::Auth(format!(
        "{err}. Specify a database name your account has access to in the Database field."
    ))
}

#[derive(Debug, Clone)]
struct PgColumnCatalog {
    attnum: i16,
    name: String,
    sql_type: String,
    nullable: bool,
    typtype: String,
    typname: String,
    is_primary_key: bool,
    class: ValueClass,
    editable: Result<(), String>,
    comparable: bool,
}

fn classify_pg_type(typtype: &str, typname: &str, is_array: bool) -> ValueClass {
    if is_array {
        return ValueClass::Other;
    }
    if typtype == "e" {
        return ValueClass::Text;
    }
    match typname {
        "int2" | "int4" | "int8" | "oid" => ValueClass::Integer,
        "numeric" => ValueClass::Decimal,
        "float4" | "float8" => ValueClass::Float,
        "bool" => ValueClass::Bool,
        "uuid" => ValueClass::Uuid,
        "date" | "time" | "timetz" | "timestamp" | "timestamptz" => ValueClass::Temporal,
        "text" | "varchar" | "bpchar" | "char" | "name" | "citext" => ValueClass::Text,
        "json" | "jsonb" => ValueClass::Json,
        _ => ValueClass::Other,
    }
}

/// Types whose PostgreSQL binary representation `decode` renders faithfully and which can be
/// round-tripped through the text parameter encoder without lossy conversions.
fn pg_type_editable(typtype: &str, typname: &str) -> bool {
    if typtype == "e" {
        return true;
    }
    if typtype != "b" {
        return false;
    }
    matches!(
        typname,
        "bool"
            | "int2"
            | "int4"
            | "int8"
            | "oid"
            | "float4"
            | "float8"
            | "numeric"
            | "text"
            | "varchar"
            | "bpchar"
            | "name"
            | "xml"
            | "citext"
            | "json"
            | "jsonb"
            | "uuid"
            | "date"
            | "time"
            | "timestamp"
            | "timestamptz"
            | "interval"
            | "inet"
            | "cidr"
    )
}

fn pg_pk_type_allowed(column: &PgColumnCatalog) -> bool {
    pg_type_editable(&column.typtype, &column.typname)
        && (column.typtype == "e"
            || matches!(
                column.class,
                ValueClass::Integer
                    | ValueClass::Decimal
                    | ValueClass::Bool
                    | ValueClass::Uuid
                    | ValueClass::Text
                    | ValueClass::Temporal
            ))
}

fn pg_optional_string(row: &Row, name: &str) -> Result<Option<String>, String> {
    row.try_get::<_, Option<String>>(name)
        .map_err(|err| err.to_string())
}

async fn resolve_editability(
    client: &Client,
    sql: &str,
    provenance: Option<&[ColumnProvenance]>,
) -> (Editability, bool) {
    if let Err(reason) = single_table_select(sql, Dialect::Postgres) {
        return (Editability::Unavailable(reason), true);
    }
    let Some(provenance) = provenance else {
        return (
            Editability::Unavailable("column provenance is unavailable for this query".to_string()),
            true,
        );
    };

    let mut table_oid: Option<u32> = None;
    for column in provenance {
        if let Some(oid) = column.table_oid {
            match table_oid {
                None => table_oid = Some(oid),
                Some(existing) if existing != oid => {
                    return (
                        Editability::Unavailable(
                            "query selects columns from more than one table".to_string(),
                        ),
                        true,
                    );
                }
                _ => {}
            }
        }
    }
    let Some(table_oid) = table_oid else {
        return (
            Editability::Unavailable("query does not select columns from a table".to_string()),
            true,
        );
    };

    let rows = match tokio::time::timeout(
        EDIT_META_TIMEOUT,
        client.query(metadata::EDIT_TABLE, &[&table_oid]),
    )
    .await
    {
        Err(_) => {
            return (
                Editability::Unavailable("edit metadata lookup timed out".to_string()),
                false,
            );
        }
        Ok(Err(err)) => {
            let healthy = err.as_db_error().is_some() && !client.is_closed();
            return (
                Editability::Unavailable(map_pg_error(err).to_string()),
                healthy,
            );
        }
        Ok(Ok(rows)) => rows,
    };

    match build_pg_target(table_oid, provenance, rows) {
        Ok(target) => (Editability::Editable(Arc::new(target)), true),
        Err(reason) => (Editability::Unavailable(reason), true),
    }
}

fn build_pg_target(
    table_oid: u32,
    provenance: &[ColumnProvenance],
    rows: Vec<Row>,
) -> Result<EditTarget, String> {
    if rows.is_empty() {
        return Err("table was not found in the catalog".to_string());
    }

    let first = &rows[0];
    let relkind = pg_optional_string(first, "relkind")?.unwrap_or_default();
    if !matches!(relkind.as_str(), "r" | "p") {
        return Err("only ordinary and partitioned tables are editable".to_string());
    }
    let schema_name = pg_optional_string(first, "schema_name")?
        .ok_or_else(|| "table schema metadata is unavailable".to_string())?;
    let table_name = pg_optional_string(first, "table_name")?
        .ok_or_else(|| "table name metadata is unavailable".to_string())?;

    let mut catalog_columns = Vec::new();
    for row in &rows {
        let Some(attnum) = row
            .try_get::<_, Option<i16>>("attnum")
            .map_err(|err| err.to_string())?
        else {
            continue;
        };
        let attname = pg_optional_string(row, "attname")?.unwrap_or_default();
        let sql_type = pg_optional_string(row, "type_name")?.unwrap_or_default();
        let not_null = row
            .try_get::<_, Option<bool>>("not_null")
            .map_err(|err| err.to_string())?
            .unwrap_or(true);
        let nullable = !not_null;
        let typtype = pg_optional_string(row, "typtype")?.unwrap_or_default();
        let typname = pg_optional_string(row, "typname")?.unwrap_or_default();
        let typelem = row
            .try_get::<_, Option<u32>>("typelem")
            .map_err(|err| err.to_string())?
            .unwrap_or(0);
        let generated = pg_optional_string(row, "generated")?.unwrap_or_default();
        let identity = pg_optional_string(row, "identity")?.unwrap_or_default();
        let is_primary_key = row
            .try_get::<_, Option<bool>>("is_primary_key")
            .map_err(|err| err.to_string())?
            .unwrap_or(false);

        let is_array = typname.starts_with('_') || (typtype == "b" && typelem != 0);
        let class = classify_pg_type(&typtype, &typname, is_array);
        let comparable = !matches!(
            typname.as_str(),
            "float4" | "float8" | "json" | "jsonb" | "xml" | "money"
        );
        let editable = if is_primary_key {
            Err("primary key columns cannot be edited".to_string())
        } else if !generated.is_empty() {
            Err("generated columns cannot be edited".to_string())
        } else if !identity.is_empty() {
            Err("identity columns cannot be edited".to_string())
        } else if typtype == "d" {
            Err("domain columns cannot be edited".to_string())
        } else if typtype == "c" {
            Err("composite columns cannot be edited".to_string())
        } else if is_array {
            Err("array columns cannot be edited".to_string())
        } else if typname == "bytea" {
            Err("binary columns cannot be edited".to_string())
        } else if !pg_type_editable(&typtype, &typname) {
            Err(format!("columns of type '{typname}' are not editable"))
        } else {
            Ok(())
        };

        catalog_columns.push(PgColumnCatalog {
            attnum,
            name: attname,
            sql_type,
            nullable,
            typtype,
            typname,
            is_primary_key,
            class,
            editable,
            comparable,
        });
    }

    let primary_keys: Vec<&PgColumnCatalog> = catalog_columns
        .iter()
        .filter(|column| column.is_primary_key)
        .collect();
    if primary_keys.is_empty() {
        return Err("table has no primary key".to_string());
    }

    let by_attnum: HashMap<i16, usize> = catalog_columns
        .iter()
        .enumerate()
        .map(|(index, column)| (column.attnum, index))
        .collect();
    let mut occurrences: HashMap<i16, usize> = HashMap::new();
    for column in provenance {
        if column.table_oid == Some(table_oid)
            && let Some(column_id) = column.column_id
        {
            *occurrences.entry(column_id).or_default() += 1;
        }
    }

    let mut key = Vec::with_capacity(primary_keys.len());
    for primary_key in &primary_keys {
        if !pg_pk_type_allowed(primary_key) {
            return Err(format!(
                "primary key column '{}' has an unsupported type '{}'",
                primary_key.name, primary_key.sql_type
            ));
        }
        let position = provenance.iter().position(|column| {
            column.table_oid == Some(table_oid) && column.column_id == Some(primary_key.attnum)
        });
        let Some(position) = position else {
            return Err(format!(
                "primary key column '{}' is not included in the result set",
                primary_key.name
            ));
        };
        key.push(position);
    }

    let mut columns = Vec::with_capacity(provenance.len());
    for column in provenance {
        let info = if column.table_oid == Some(table_oid) {
            column
                .column_id
                .and_then(|column_id| by_attnum.get(&column_id).copied())
                .map(|index| (&catalog_columns[index], catalog_columns[index].attnum))
        } else {
            None
        };
        match info {
            Some((info, attnum)) => {
                let mut editable = info.editable.clone();
                if occurrences.get(&attnum).copied().unwrap_or(0) > 1 {
                    editable = Err("column appears more than once in the result set".to_string());
                }
                columns.push(Some(EditColumn {
                    name: info.name.clone(),
                    sql_type: info.sql_type.clone(),
                    class: info.class,
                    nullable: info.nullable,
                    editable,
                    comparable: info.comparable,
                }));
            }
            None => columns.push(None),
        }
    }

    Ok(EditTarget {
        dialect: Dialect::Postgres,
        database: None,
        schema: schema_name,
        table: table_name,
        columns,
        key,
    })
}

#[cfg(test)]
mod tests {
    use infradeck_core::{Environment, SecretKey};

    use super::*;

    fn profile(auth: AuthMethod, read_only: bool) -> ConnectionProfile {
        let mut profile = ConnectionProfile::new(
            "primary",
            ServiceKind::Postgres,
            Environment::Dev,
            "localhost",
            auth,
        );
        profile.read_only = read_only;
        profile
    }

    #[test]
    fn maps_sqlstates_to_error_variants() {
        assert!(matches!(map_sqlstate("28P01"), CoreError::Auth(_)));
        assert!(matches!(map_sqlstate("28000"), CoreError::Auth(_)));
        assert!(matches!(map_sqlstate("57014"), CoreError::Cancelled));
        assert!(matches!(
            map_sqlstate("25006"),
            CoreError::ReadOnlyViolation(_)
        ));
        assert!(matches!(map_sqlstate("42P01"), CoreError::Query(_)));
        assert!(matches!(map_sqlstate("08006"), CoreError::Query(_)));
    }

    #[test]
    fn factory_kind_and_support() {
        let factory = PostgresProviderFactory;
        assert_eq!(factory.kind(), ServiceKind::Postgres);

        let credentials = AuthMethod::Credentials {
            username: "infradeck".to_string(),
            secret_key: SecretKey::for_profile(Uuid::new_v4()),
        };
        assert!(factory.supports(&profile(credentials, false)));
        assert!(!factory.supports(&profile(AuthMethod::WindowsAuth, true)));

        let mut mssql = profile(AuthMethod::WindowsAuth, false);
        mssql.kind = ServiceKind::Mssql;
        assert!(!factory.supports(&mssql));
    }

    #[test]
    fn tls_setup_maps_profile_modes() {
        assert!(matches!(
            TlsSetup::for_mode(ProfileTlsMode::Disable).unwrap(),
            TlsSetup::None
        ));
        assert!(matches!(
            TlsSetup::for_mode(ProfileTlsMode::Prefer).unwrap(),
            TlsSetup::Rustls(_)
        ));
        assert!(matches!(
            TlsSetup::for_mode(ProfileTlsMode::Require).unwrap(),
            TlsSetup::Rustls(_)
        ));

        // VerifyFull needs a platform root store. It may fail in minimal environments, but it
        // must never silently downgrade to plaintext.
        match TlsSetup::for_mode(ProfileTlsMode::VerifyFull) {
            Ok(TlsSetup::Rustls(_)) => {}
            Ok(TlsSetup::None) => panic!("verify-full must never disable TLS"),
            Err(err) => assert!(matches!(err, CoreError::Internal(_)), "{err:?}"),
        }
    }

    #[test]
    fn row_limit_bounds_are_documented() {
        assert_eq!(DEFAULT_MAX_ROWS, 5_000);
        assert_eq!(MAX_ROWS_LIMIT, 100_000);
    }

    #[test]
    fn knows_when_a_stopped_statement_may_have_saved_something() {
        use TransactionState::*;
        let phase =
            |sql: &str, before, as_script| Phase::of(&Shape::of(sql, false), before, as_script);
        for (sql, idle, open) in [
            ("DELETE FROM t", Phase::Atomic, Phase::Undoable),
            ("COMMIT", Phase::Atomic, Phase::Atomic),
            ("ROLLBACK", Phase::Atomic, Phase::Undoable),
            // Inside a transaction these cannot commit, only fail.
            ("CALL p()", Phase::Steps, Phase::Undoable),
            ("VACUUM t", Phase::Steps, Phase::Undoable),
            ("CREATE INDEX i ON t (a)", Phase::Atomic, Phase::Undoable),
            (
                "create index concurrently i on t (a)",
                Phase::Steps,
                Phase::Undoable,
            ),
        ] {
            assert_eq!(phase(sql, Idle, false), idle, "{sql:?}");
            assert_eq!(phase(sql, Open, false), open, "{sql:?}");
        }
        for (sql, idle, open) in [
            // The server commits the script, also what the functions in it have written.
            ("SELECT 1; SELECT 2", Phase::Atomic, Phase::Undoable),
            ("DELETE FROM t; SELECT 1", Phase::Atomic, Phase::Undoable),
            (
                "DELETE FROM t; COMMIT; SELECT 1",
                Phase::Steps,
                Phase::Steps,
            ),
            // Nothing is saved here, but the user's transaction may be gone.
            ("ROLLBACK; DELETE FROM t", Phase::Steps, Phase::Steps),
            // Infradeck cannot tell where this ends, so it cannot rule out a `COMMIT`.
            (
                r"INSERT INTO t VALUES ('C:\'); COMMIT",
                Phase::Steps,
                Phase::Steps,
            ),
        ] {
            assert_eq!(phase(sql, Idle, true), idle, "{sql:?}");
            assert_eq!(phase(sql, Open, true), open, "{sql:?}");
        }
    }

    #[test]
    fn a_lost_transaction_holds_back_everything_but_its_end() {
        let answer = |session: &mut ExecSession, sql: &str| {
            session.answer_for_lost_transaction(&Shape::of(sql, false))
        };
        let mut session = ExecSession::default();
        assert!(answer(&mut session, "DELETE FROM t").is_none());

        for (changes, end) in [
            (LostChanges::RolledBack, "ROLLBACK"),
            (LostChanges::RolledBack, "COMMIT"),
            (LostChanges::Unknown, "ROLLBACK"),
            (LostChanges::Unknown, "COMMIT"),
        ] {
            session.lost_transaction = LostTransaction::Unreported(changes);
            // The first statement always hears about it.
            assert!(matches!(answer(&mut session, "SELECT 1"), Some(Err(_))));
            assert!(answer(&mut session, "SELECT 1").is_none());
            for sql in [
                "DELETE FROM t",
                "BEGIN",
                "ROLLBACK TO a",
                "COMMIT AND CHAIN",
            ] {
                assert!(matches!(answer(&mut session, sql), Some(Err(_))), "{sql}");
            }
            let outcome = answer(&mut session, end).expect("the end is answered");
            match (end, changes) {
                ("ROLLBACK", _) => assert!(outcome.is_ok(), "{outcome:?}"),
                (_, LostChanges::RolledBack) => {
                    assert!(matches!(outcome, Err(CoreError::Query(_))), "{outcome:?}");
                }
                (_, LostChanges::Unknown) => {
                    assert!(
                        matches!(outcome, Err(CoreError::CommitUnknown(_))),
                        "{outcome:?}"
                    );
                }
            }
            assert!(answer(&mut session, "DELETE FROM t").is_none());
        }
    }

    #[test]
    fn editability_whitelist_matches_decodable_types() {
        for (typtype, typname) in [
            ("b", "bool"),
            ("b", "int4"),
            ("b", "numeric"),
            ("b", "text"),
            ("b", "varchar"),
            ("b", "jsonb"),
            ("b", "uuid"),
            ("b", "date"),
            ("b", "timestamp"),
            ("b", "timestamptz"),
            ("b", "interval"),
            ("b", "inet"),
            ("e", "mood"),
        ] {
            assert!(
                pg_type_editable(typtype, typname),
                "{typname} should be editable"
            );
        }
        for (typtype, typname) in [
            ("b", "timetz"),
            ("b", "money"),
            ("b", "macaddr"),
            ("b", "macaddr8"),
            ("b", "int4range"),
            ("b", "tsrange"),
            ("b", "bit"),
            ("b", "varbit"),
            ("b", "char"),
            ("b", "point"),
            ("b", "tsvector"),
        ] {
            assert!(
                !pg_type_editable(typtype, typname),
                "{typname} must not be editable"
            );
        }
    }

    #[test]
    fn primary_key_rejects_timetz() {
        let column = |typtype: &str, typname: &str, class: ValueClass| PgColumnCatalog {
            attnum: 1,
            name: "key".to_string(),
            sql_type: typname.to_string(),
            nullable: false,
            typtype: typtype.to_string(),
            typname: typname.to_string(),
            is_primary_key: true,
            class,
            editable: Ok(()),
            comparable: true,
        };
        assert!(!pg_pk_type_allowed(&column(
            "b",
            "timetz",
            ValueClass::Temporal
        )));
        assert!(pg_pk_type_allowed(&column("b", "uuid", ValueClass::Uuid)));
        assert!(pg_pk_type_allowed(&column(
            "b",
            "int4",
            ValueClass::Integer
        )));
        assert!(pg_pk_type_allowed(&column("e", "mood", ValueClass::Text)));
    }

    #[test]
    fn statement_timeout_is_clamped_and_never_zero() {
        assert_eq!(statement_timeout_millis(Duration::from_millis(0)), 1);
        assert_eq!(statement_timeout_millis(Duration::from_millis(250)), 250);
        assert_eq!(statement_timeout_millis(Duration::from_secs(60)), 60_000);
        assert_eq!(
            statement_timeout_millis(Duration::from_secs(365 * 24 * 60 * 60)),
            i32::MAX as u64
        );
    }

    #[test]
    fn parameters_are_text_encoded() {
        let value = CellValue::Int(42);
        let param = Param(&value);
        let mut buffer = BytesMut::new();
        assert!(matches!(
            param.to_sql(&Type::INT4, &mut buffer),
            Ok(IsNull::No)
        ));
        assert_eq!(&buffer[..], b"42");
        assert!(matches!(param.encode_format(&Type::INT4), Format::Text));

        let null = CellValue::Null;
        let param = Param(&null);
        let mut buffer = BytesMut::new();
        assert!(matches!(
            param.to_sql(&Type::INT4, &mut buffer),
            Ok(IsNull::Yes)
        ));
        assert!(buffer.is_empty());
    }

    #[test]
    fn parameter_debug_never_prints_values() {
        let value = CellValue::text("super-secret");
        let debug = format!("{:?}", Param(&value));
        assert_eq!(debug, "text");
        assert!(!debug.contains("secret"));
    }

    fn offline(read_only: bool) -> PostgresProvider {
        let auth = AuthMethod::Credentials {
            username: "postgres".to_string(),
            secret_key: SecretKey::for_profile(Uuid::new_v4()),
        };
        let profile = profile(auth, read_only);
        let config = crate::config::build_config(&profile, None).expect("config must build");
        PostgresProvider {
            id: profile.id,
            read_only,
            closed: AtomicBool::new(false),
            config,
            tls: TlsSetup::None,
            meta: Mutex::new(None),
            exec: Mutex::default(),
        }
    }

    fn empty_batch(read_only: bool) -> EditBatch {
        EditBatch {
            target: Arc::new(EditTarget {
                dialect: Dialect::Postgres,
                database: None,
                schema: "public".to_string(),
                table: "users".to_string(),
                columns: Vec::new(),
                key: Vec::new(),
            }),
            rows: Vec::new(),
            read_only,
        }
    }

    #[tokio::test]
    async fn read_only_provider_rejects_apply_edits_before_connecting() {
        let provider = offline(true);
        let err = provider
            .apply_edits(empty_batch(false))
            .await
            .expect_err("read-only providers must reject edits");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));
    }

    #[tokio::test]
    async fn read_only_batch_rejects_apply_edits_before_connecting() {
        let provider = offline(false);
        let err = provider
            .apply_edits(empty_batch(true))
            .await
            .expect_err("read-only batches must be rejected");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));
    }

    #[tokio::test]
    async fn read_only_provider_rejects_role_changes_before_connecting() {
        let provider = offline(true);
        let change = RoleChange {
            original: None,
            desired: infradeck_core::RoleSpec {
                name: "new_role".to_string(),
                comment: None,
                attributes: infradeck_core::RoleAttributes::default(),
                grants: std::collections::BTreeMap::new(),
            },
            password: None,
        };
        let err = provider
            .apply_role_change(change)
            .await
            .expect_err("read-only providers must reject role changes");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)), "{err:?}");
    }

    #[tokio::test]
    async fn invalid_role_change_is_rejected_before_connecting() {
        let provider = offline(false);
        let change = RoleChange {
            original: None,
            desired: infradeck_core::RoleSpec {
                name: "pg_forbidden".to_string(),
                comment: None,
                attributes: infradeck_core::RoleAttributes::default(),
                grants: std::collections::BTreeMap::new(),
            },
            password: None,
        };
        let err = provider
            .apply_role_change(change)
            .await
            .expect_err("invalid role change must be rejected");
        assert!(matches!(err, CoreError::Query(_)), "{err:?}");
    }

    #[test]
    fn sql_admin_capability_exposes_postgres_object_kinds() {
        let provider = Arc::new(offline(false));
        let admin = provider
            .clone()
            .as_sql_admin()
            .expect("postgres must expose sql admin");
        assert_eq!(
            admin.admin_object_kinds(),
            &[AdminObjectKind::Roles, AdminObjectKind::Tablespaces]
        );
        assert!(provider.as_sql_admin().is_some());
    }

    #[test]
    fn build_explain_sql_wraps_statement_for_both_modes() {
        assert_eq!(
            build_explain_sql("SELECT 1", ExplainMode::Estimated),
            "EXPLAIN (FORMAT JSON, VERBOSE)\nSELECT 1"
        );
        assert_eq!(
            build_explain_sql("DELETE FROM users WHERE id = $1", ExplainMode::Actual),
            "EXPLAIN (ANALYZE, BUFFERS, VERBOSE, FORMAT JSON)\nDELETE FROM users WHERE id = $1"
        );
    }

    #[tokio::test]
    async fn explain_guard_failures_are_rejected_before_connecting() {
        let provider = offline(false);
        let err = provider
            .explain(ExplainRequest::new("   \n", ExplainMode::Estimated))
            .await
            .expect_err("empty SQL must be rejected");
        assert!(matches!(err, CoreError::Query(_)), "{err:?}");

        let err = provider
            .explain(ExplainRequest::new(
                "/* lead */ EXPLAIN EXPLAIN SELECT 1",
                ExplainMode::Estimated,
            ))
            .await
            .expect_err("leading EXPLAIN must be rejected");
        assert!(matches!(err, CoreError::Query(_)), "{err:?}");
        assert!(err.to_string().contains("EXPLAIN"), "{err}");

        let read_only = offline(true);
        let err = read_only
            .explain(ExplainRequest::new(
                "DELETE FROM users",
                ExplainMode::Actual,
            ))
            .await
            .expect_err("actual DML must be rejected on a read-only provider");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)), "{err:?}");

        let err = provider
            .explain(
                ExplainRequest::new("DELETE FROM users", ExplainMode::Actual).with_read_only(true),
            )
            .await
            .expect_err("actual DML must be rejected on a read-only request");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)), "{err:?}");
    }

    #[tokio::test]
    async fn explain_pre_cancelled_request_is_rejected_before_connecting() {
        let provider = offline(false);
        let token = infradeck_core::CancellationToken::new();
        token.cancel();
        let err = provider
            .explain(ExplainRequest::new("SELECT 1", ExplainMode::Estimated).with_cancel(token))
            .await
            .expect_err("cancelled explain request must not connect");
        assert!(matches!(err, CoreError::Cancelled), "{err:?}");
    }

    #[test]
    fn default_database_permission_error_is_detected_and_annotated() {
        let denied = CoreError::Query(
            "permission denied for database \"postgres\" (SQLSTATE 42501)".to_string(),
        );
        assert!(is_default_db_permission_error(&denied));

        let annotated = default_db_permission_hint(denied);
        assert!(matches!(annotated, CoreError::Auth(_)));
        let text = annotated.to_string();
        assert!(text.contains("SQLSTATE 42501"), "{text}");
        assert!(text.contains("Database field"), "{text}");

        let other = CoreError::Query("database \"foo\" does not exist (SQLSTATE 3D000)".into());
        assert!(!is_default_db_permission_error(&other));
    }
}
