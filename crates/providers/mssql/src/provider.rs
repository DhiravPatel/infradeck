//! `tiberius` backed [`SqlProvider`] implementation.
//!
//! The provider keeps one lazily reconnected client behind a mutex. Read-only mode is enforced
//! twice: the T-SQL string guard runs before any I/O and, when active, each batch executes inside
//! an `XACT_ABORT` transaction that a second request always rolls back. When the user left a
//! transaction open on the shared client, a read-only request runs on a connection of its own
//! instead, because that rollback would end the user's transaction too.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::TryStreamExt as _;
use infradeck_core::{
    CancellationToken, CellValue, ColumnMeta, ConnectionProfile, ConnectionProvider, CoreError,
    CoreResult, DiagramSchema, DiagramScope, Dialect, EditBatch, EditColumn, EditOutcome,
    EditTarget, Editability, ExecutionPlan, ExplainMode, ExplainRequest, MAX_DIAGRAM_TABLES,
    ObjectDetails, ParsedTable, PlanFormat, PlanWarning, ProviderFactory, QueryRequest, RoutineRef,
    RowEdit, SecretStore, SequenceRef, ServiceKind, Severity, SqlAdminProvider, SqlProvider,
    TableRef, TabularResult, ValueClass, WarningKind, build_update, ensure_explainable,
    ensure_writable, mssql_convert_expression, parse_mssql_showplans, parse_object_name,
    quote_tsql_ident, raw_only_plan, single_table_select, sql_guard, validate_batch,
};
use tiberius::{Config, QueryItem, QueryStream, Row, ToSql};
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;

use crate::config::build_config;
use crate::conn::{self, MssqlClient};
use crate::decode::{column_type_name, decode};
use crate::diagram;
use crate::metadata;
use crate::object_info;
use crate::session::{
    RowcountCap, Session, SharedLoss, UserRowcount, depends_on_every_row,
    may_run_several_statements,
};

/// Default row limit traditionally shown by clients when no limit is chosen.
///
/// Providers treat an unspecified `max_rows` as "all rows" bounded by [`MAX_ROWS_LIMIT`].
pub const DEFAULT_MAX_ROWS: usize = 5_000;

/// Hard upper bound for requested row limits.
pub const MAX_ROWS_LIMIT: usize = 100_000;

/// Maximum number of result sets kept for one request. The oldest ones make room for later ones.
pub const MAX_RESULT_SETS: usize = 50;

/// Why the result sets of a request that returned several cannot be edited inline.
const SEVERAL_SETS_REASON: &str = "the request returned more than one result set";

/// Why results cannot be edited inline while the user's `SET ROWCOUNT` cuts catalog queries.
const ROWCOUNT_REASON: &str =
    "SET ROWCOUNT may be in effect on this connection; run SET ROWCOUNT 0 to edit results";

/// Why results cannot be edited inline while a transaction is open. Edits are applied over their
/// own connection, so they would not be part of that transaction and could wait for its locks.
const TRANSACTION_REASON: &str =
    "a transaction is open in this console; commit or roll it back to edit rows";

/// Deadline for catalog and connectivity queries.
const META_TIMEOUT: Duration = Duration::from_secs(15);

/// Overall deadline for resolving inline-edit metadata after a successful query.
const EDIT_META_TIMEOUT: Duration = Duration::from_secs(5);

/// Overall deadline for applying an inline edit batch and committing it.
const EDIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default overall deadline for an execution-plan request without an explicit timeout.
const EXPLAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum number of Showplan XML documents collected for one explain request.
const EXPLAIN_MAX_DOCUMENTS: usize = 50;

/// Maximum total raw bytes collected for Showplan XML documents.
const EXPLAIN_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Plan-level warning attached when the Showplan output was capped.
const EXPLAIN_TRUNCATED_MESSAGE: &str =
    "Execution plan output was truncated at limit (50 statements / 16 MiB)";

/// Column name SQL Server uses for Showplan XML result sets.
const SHOWPLAN_COLUMN_NAME: &str = "Microsoft SQL Server 2005 XML Showplan";

/// SQL Server error code for a missing SHOWPLAN permission.
const SHOWPLAN_DENIED_ERROR: u32 = 262;

/// Batch enabling estimated Showplan output for the rest of the session.
const ESTIMATED_EXPLAIN_SETUP_BATCH: &str = "SET SHOWPLAN_XML ON";

/// Batch opening a rollback-only transaction for an actual Showplan request.
const ACTUAL_EXPLAIN_SETUP_BATCH: &str = "SET XACT_ABORT ON; BEGIN TRAN;";

/// Batch enabling actual execution plan output for the rest of the session.
const ACTUAL_EXPLAIN_STATISTICS_BATCH: &str = "SET STATISTICS XML ON";

/// Best-effort rollback batch for an actual Showplan request.
const ACTUAL_EXPLAIN_ROLLBACK_BATCH: &str = "IF @@TRANCOUNT > 0 ROLLBACK TRAN";

/// Reads what a read-only request must leave alone on the shared client of a writable connection.
const SESSION_STATE_QUERY: &str = "SELECT @@TRANCOUNT, @@OPTIONS, DB_NAME()";

/// Bit of `@@OPTIONS` that is set while `IMPLICIT_TRANSACTIONS` is on.
const IMPLICIT_TRANSACTIONS_OPTION: i32 = 2;

/// Bit of `@@OPTIONS` that is set while `XACT_ABORT` is on.
const XACT_ABORT_OPTION: i32 = 16_384;

/// Session setup shared by every inline-edit transaction.
const EDIT_SETUP_BATCH: &str = "\
SET DATEFORMAT ymd;
SET XACT_ABORT ON;
SET NOCOUNT ON;
SET LOCK_TIMEOUT 5000;
BEGIN TRAN;";

/// Microsoft SQL Server connection provider.
pub struct MssqlProvider {
    id: Uuid,
    read_only: bool,
    closed: AtomicBool,
    config: Config,
    client: Mutex<Option<Session>>,
    /// What the user lost with an earlier session and does not know yet.
    loss: SharedLoss,
}

impl MssqlProvider {
    fn from_parts(id: Uuid, read_only: bool, config: Config, client: Option<MssqlClient>) -> Self {
        let loss = SharedLoss::default();
        Self {
            id,
            read_only,
            closed: AtomicBool::new(false),
            config,
            client: Mutex::new(client.map(|client| Session::new(client, loss.clone()))),
            loss,
        }
    }

    /// Opens a provider and connects eagerly so configuration errors surface immediately.
    pub async fn open(config: Config, id: Uuid, read_only: bool) -> CoreResult<Self> {
        let client = conn::connect(&config).await?;
        Ok(Self::from_parts(id, read_only, config, Some(client)))
    }

    /// Opens a provider from an already built `tiberius` configuration.
    ///
    /// This constructor exists for integration tests and tooling that resolves credentials
    /// itself; [`MssqlProviderFactory`] is the production entry point.
    pub async fn connect_with_config(config: Config, read_only: bool) -> CoreResult<Self> {
        Self::open(config, Uuid::new_v4(), read_only).await
    }

    fn ensure_open(&self) -> CoreResult<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Connection("disconnected".to_string()));
        }
        Ok(())
    }

    async fn ensure_client<'a>(
        &self,
        slot: &'a mut Option<Session>,
    ) -> CoreResult<&'a mut MssqlClient> {
        if slot.is_none() {
            let client = conn::connect(&self.config).await?;
            *slot = Some(Session::new(client, self.loss.clone()));
        }
        slot.as_mut()
            .map(|session| &mut session.client)
            .ok_or_else(|| CoreError::Internal("missing MSSQL client".to_string()))
    }

    async fn meta_query(&self, sql: &'static str, params: &[&dyn ToSql]) -> CoreResult<Vec<Row>> {
        self.ensure_open()?;
        // Waiting for a short request is cheaper than another login, but a batch of the user has no
        // time limit.
        let shared = self.shared_for_catalog(META_TIMEOUT).await;
        self.catalog_query(shared, sql, params).await
    }

    pub(crate) async fn admin_query(
        &self,
        sql: &'static str,
        params: &[&dyn ToSql],
    ) -> CoreResult<Vec<Row>> {
        self.ensure_open()?;
        let shared = self.shared_for_catalog(Duration::ZERO).await;
        self.catalog_query(shared, sql, params).await
    }

    /// Runs one catalog query on the `shared` client, or on a connection of its own without one.
    async fn catalog_query(
        &self,
        shared: Option<SharedSession<'_>>,
        sql: &'static str,
        params: &[&dyn ToSql],
    ) -> CoreResult<Vec<Row>> {
        // `disconnect()` may have run while the caller waited for the client.
        self.ensure_open()?;
        let Some(mut guard) = shared else {
            let mut client = self.connect_inspection_client().await?;
            return inspect_query_on_client(&mut client, sql, params).await;
        };
        let client = self.ensure_client(&mut guard).await?;
        let result = inspect_query_on_client(client, sql, params).await;
        if matches!(&result, Err(CoreError::Connection(_) | CoreError::Timeout)) {
            *guard = None;
        }
        result
    }

    /// The shared client if a catalog query can use it.
    ///
    /// That is not the case when another request still holds it after `patience`, or when the
    /// user's own `SET ROWCOUNT` would cut the catalog's answer without any sign.
    async fn shared_for_catalog(&self, patience: Duration) -> Option<SharedSession<'_>> {
        let guard = tokio::time::timeout(patience, self.client.lock())
            .await
            .ok()?;
        let returns_every_row = guard
            .as_ref()
            .is_none_or(|session| session.rowcount == UserRowcount::Known(0));
        returns_every_row.then_some(guard)
    }

    async fn connect_inspection_client(&self) -> CoreResult<MssqlClient> {
        self.connect_separately(None).await
    }

    /// Opens a short-lived connection, in `database` when that is not the profile's own.
    async fn connect_separately(&self, database: Option<&str>) -> CoreResult<MssqlClient> {
        let mut config = self.config.clone();
        if let Some(database) = database {
            config.database(database);
        }
        tokio::time::timeout(META_TIMEOUT, conn::connect(&config))
            .await
            .map_err(|_| CoreError::Timeout)?
    }

    /// Runs `plan` for `request` on `session`.
    ///
    /// The session comes back only when it can be used again. After a cancellation, a timeout or a
    /// connection error it is dropped, which makes the server stop and roll back its open
    /// transaction.
    async fn run_request(
        &self,
        session: Session,
        request: &QueryRequest,
        plan: RunPlan,
    ) -> (Option<Session>, CoreResult<TabularResult>) {
        let cancel = request.cancel.as_ref();
        let sent_writes = AtomicBool::new(false);
        let pipeline = run_pipeline(session, plan, cancel, &sent_writes);
        let limited = async move {
            match request.timeout {
                Some(limit) => tokio::time::timeout(limit, pipeline)
                    .await
                    .map_err(|_| CoreError::Timeout),
                None => Ok(pipeline.await),
            }
        };
        let (session, mut outcome) = match unless_cancelled(cancel, limited).await {
            Ok(Ok(finished)) => finished,
            Ok(Err(err)) | Err(err) => (None, Err(err)),
        };

        let mut session = session.filter(|_| !matches!(&outcome, Err(CoreError::Connection(_))));
        if sent_writes.load(Ordering::SeqCst) {
            outcome = outcome.map_err(unconfirmed_writes);
        }
        if let Some(open_session) = &mut session
            && open_session.transaction_unclear
        {
            // Not cancellable: it takes one round trip, and dropping the client would roll back the
            // very transaction this looks for.
            let state = read_session_state(&mut open_session.client).await;
            open_session.transaction_unclear = false;
            open_session.stakes.transaction = state
                .as_ref()
                .map_or(true, |state| state.needs_own_connection);
            if matches!(&state, Err(CoreError::Connection(_) | CoreError::Timeout)) {
                session = None;
            }
        }
        if request.resolve_edit_target
            && !self.read_only
            && let Ok(result) = &mut outcome
            && let Some(open_session) = &mut session
        {
            if !result.more_results.is_empty() {
                mark_sets_not_editable(result);
            } else if open_session.stakes.transaction {
                result.editability = Editability::Unavailable(TRANSACTION_REASON.to_string());
            } else if open_session.rowcount != UserRowcount::Known(0) {
                // The lookup has to use this session, because another one may be in a different
                // database, and half a list of key columns could update the wrong rows.
                result.editability = Editability::Unavailable(ROWCOUNT_REASON.to_string());
            } else {
                let lookup = resolve_editability(
                    &mut open_session.client,
                    &request.sql,
                    result.columns.len(),
                );
                let (editability, healthy) = tokio::time::timeout(EDIT_META_TIMEOUT, lookup)
                    .await
                    .unwrap_or_else(|_| {
                        let reason = "edit metadata lookup timed out".to_string();
                        (Editability::Unavailable(reason), false)
                    });
                result.editability = editability;
                if !healthy {
                    session = None;
                }
            }
        }
        (session, outcome)
    }
}

#[async_trait]
impl ConnectionProvider for MssqlProvider {
    fn id(&self) -> Uuid {
        self.id
    }

    fn kind(&self) -> ServiceKind {
        ServiceKind::Mssql
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    async fn test_connection(&self) -> CoreResult<()> {
        self.ensure_open()?;
        let mut guard = self.client.lock().await;
        self.ensure_open()?;

        let outcome = {
            let client = self.ensure_client(&mut guard).await?;
            tokio::time::timeout(META_TIMEOUT, async {
                let stream = client
                    .simple_query("SELECT 1")
                    .await
                    .map_err(conn::map_tiberius_error)?;
                stream
                    .into_results()
                    .await
                    .map_err(conn::map_tiberius_error)?;
                Ok::<(), CoreError>(())
            })
            .await
        };

        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                if matches!(err, CoreError::Connection(_)) {
                    *guard = None;
                }
                Err(err)
            }
            Err(_) => {
                *guard = None;
                Err(CoreError::Timeout)
            }
        }
    }

    async fn disconnect(&self) -> CoreResult<()> {
        self.closed.store(true, Ordering::SeqCst);
        let session = {
            let mut guard = self.client.lock().await;
            guard.take()
        };

        if let Some(session) = session
            && let Err(err) = session.client.close().await
        {
            tracing::debug!("failed to close the MSSQL connection cleanly: {err}");
        }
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
impl SqlProvider for MssqlProvider {
    async fn list_databases(&self) -> CoreResult<Vec<String>> {
        let rows = self.meta_query(metadata::LIST_DATABASES, &[]).await?;

        rows.into_iter()
            .map(|row| {
                let name: Option<&str> = row.try_get(0).map_err(conn::map_tiberius_error)?;
                name.map(str::to_string).ok_or_else(|| {
                    CoreError::Query("query returned a NULL database name".to_string())
                })
            })
            .collect()
    }

    async fn list_tables(&self, schema: Option<&str>) -> CoreResult<Vec<TableRef>> {
        let schema = schema.map(str::to_string);
        let params: [&dyn ToSql; 1] = [&schema];
        let rows = self.meta_query(metadata::LIST_TABLES, &params).await?;

        rows.into_iter()
            .map(|row| {
                let schema_name: Option<&str> = row
                    .try_get("schema_name")
                    .map_err(conn::map_tiberius_error)?;
                let object_name: Option<&str> = row
                    .try_get("object_name")
                    .map_err(conn::map_tiberius_error)?;
                let object_type: Option<&str> = row
                    .try_get("object_type")
                    .map_err(conn::map_tiberius_error)?;

                let schema_name = schema_name.map(str::to_string).ok_or_else(|| {
                    CoreError::Query("query returned a NULL schema name".to_string())
                })?;
                let object_name = object_name.map(str::to_string).ok_or_else(|| {
                    CoreError::Query("query returned a NULL object name".to_string())
                })?;
                let object_type = object_type.map(str::to_string).ok_or_else(|| {
                    CoreError::Query("query returned a NULL object type".to_string())
                })?;
                let row_count: Option<i64> =
                    row.try_get("row_count").map_err(conn::map_tiberius_error)?;

                Ok(TableRef {
                    schema: Some(schema_name),
                    name: object_name,
                    kind: metadata::object_kind_label(&object_type).to_string(),
                    row_estimate: row_count
                        .filter(|count| *count >= 0)
                        .map(|count| count as u64),
                })
            })
            .collect()
    }

    async fn describe_table(&self, table: &TableRef) -> CoreResult<Vec<ColumnMeta>> {
        let schema = table.schema.clone();
        let params: [&dyn ToSql; 2] = [&table.name, &schema];
        let rows = self.meta_query(metadata::DESCRIBE_TABLE, &params).await?;

        rows.into_iter()
            .map(|row| {
                let name: Option<&str> = row
                    .try_get("column_name")
                    .map_err(conn::map_tiberius_error)?;
                let type_name: Option<&str> =
                    row.try_get("type_name").map_err(conn::map_tiberius_error)?;
                let nullable: Option<bool> = row
                    .try_get("is_nullable")
                    .map_err(conn::map_tiberius_error)?;

                Ok(ColumnMeta {
                    name: name.map(str::to_string).ok_or_else(|| {
                        CoreError::Query("query returned a NULL column name".to_string())
                    })?,
                    type_name: type_name.map(str::to_string),
                    nullable,
                })
            })
            .collect()
    }

    async fn describe_object(&self, name: &str) -> CoreResult<ObjectDetails> {
        let quoted = quote_object_name(name)?;
        self.ensure_open()?;
        match self.shared_for_catalog(Duration::ZERO).await {
            Some(mut guard) => {
                self.ensure_open()?;
                let result = {
                    let client = self.ensure_client(&mut guard).await?;
                    describe_object_on_client(client, name, &quoted).await
                };
                if matches!(&result, Err(CoreError::Connection(_) | CoreError::Timeout)) {
                    *guard = None;
                }
                result
            }
            None => {
                let mut client = self.connect_inspection_client().await?;
                let result = describe_object_on_client(&mut client, name, &quoted).await;
                drop(client);
                result
            }
        }
    }

    async fn load_diagram(&self, scope: DiagramScope) -> CoreResult<DiagramSchema> {
        self.ensure_open()?;
        match self.shared_for_catalog(Duration::ZERO).await {
            Some(mut guard) => {
                self.ensure_open()?;
                let result = {
                    let client = self.ensure_client(&mut guard).await?;
                    load_diagram_on_client(client, &scope).await
                };
                if matches!(&result, Err(CoreError::Connection(_) | CoreError::Timeout)) {
                    *guard = None;
                }
                result
            }
            None => {
                let mut client = self.connect_inspection_client().await?;
                let result = load_diagram_on_client(&mut client, &scope).await;
                drop(client);
                result
            }
        }
    }

    async fn execute(&self, request: QueryRequest) -> CoreResult<TabularResult> {
        self.ensure_open()?;
        let cancel = request.cancel.as_ref();
        ensure_not_cancelled(cancel)?;

        // Layer 1: reject write SQL before opening a connection or touching the network.
        let read_only =
            sql_guard::enforce_dialect(&request, self.read_only, sql_guard::Dialect::TSql)?;

        if !request.params.is_empty() {
            return Err(CoreError::Unsupported(
                "parameters are not supported by the MSSQL provider",
            ));
        }

        let batches: Vec<String> = sql_guard::split_batches(&request.sql)
            .into_iter()
            .map(str::to_string)
            .collect();
        if batches.is_empty() {
            return Ok(TabularResult::empty());
        }

        let max_rows = request
            .max_rows
            .map_or(MAX_ROWS_LIMIT, |limit| limit.min(MAX_ROWS_LIMIT));

        let mut plan = RunPlan {
            batches,
            read_only,
            max_rows,
            xact_abort: false,
        };

        // Another request can hold the client for minutes, so the wait itself is cancellable.
        let mut guard = unless_cancelled(cancel, self.client.lock()).await?;
        // `disconnect()` may have run while we waited for the lock.
        self.ensure_open()?;
        // A request that is read-only by itself may come from a tool, so it does not use up what
        // the user has to know.
        if !read_only && let Some(answer) = self.loss.answer(&plan.batches) {
            return answer;
        }
        let client = unless_cancelled(cancel, self.ensure_client(&mut guard)).await??;

        if read_only && !self.read_only {
            // Not cancellable: it takes one round trip, and dropping the client would roll back
            // the very transaction this looks for.
            let state = read_session_state(client).await;
            if matches!(&state, Err(CoreError::Connection(_) | CoreError::Timeout)) {
                *guard = None;
            }
            let state = state?;
            if state.needs_own_connection {
                drop(guard);
                let connect = self.connect_separately(state.database.as_deref());
                let client = unless_cancelled(cancel, connect).await??;
                let session = Session::new(client, SharedLoss::default());
                let (_, outcome) = self.run_request(session, &request, plan).await;
                return outcome;
            }
            plan.xact_abort = state.xact_abort;
        }

        // Checked while the client is still in its slot, so a request that was cancelled before it
        // sent anything keeps the connection and the user's open transaction.
        ensure_not_cancelled(cancel)?;
        let session = guard
            .take()
            .ok_or_else(|| CoreError::Internal("missing MSSQL client".to_string()))?;
        let (session, outcome) = self.run_request(session, &request, plan).await;
        *guard = session;
        outcome
    }

    async fn explain(&self, req: ExplainRequest) -> CoreResult<ExecutionPlan> {
        self.ensure_open()?;
        if req
            .cancel
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            return Err(CoreError::Cancelled);
        }
        let effective_read_only = req.effective_read_only(self.read_only);
        // Reject non-explainable SQL before opening a connection or touching the network.
        ensure_explainable(&req.sql, req.mode, effective_read_only, Dialect::TSql)?;

        let deadline = tokio::time::Instant::now() + req.timeout.unwrap_or(EXPLAIN_TIMEOUT);
        // The explain request uses a dedicated connection so session state such as SHOWPLAN_XML
        // ON can never leak into the console's main client.
        let mut client = {
            let connect = conn::connect(&self.config);
            tokio::select! {
                result = connect => result?,
                _ = wait_for_cancel(req.cancel.as_ref()) => return Err(CoreError::Cancelled),
                _ = tokio::time::sleep_until(deadline) => return Err(CoreError::Timeout),
            }
        };

        let collected = {
            let work = run_explain(&mut client, &req);
            tokio::pin!(work);
            tokio::select! {
                result = &mut work => result,
                _ = wait_for_cancel(req.cancel.as_ref()) => Err(CoreError::Cancelled),
                _ = tokio::time::sleep_until(deadline) => Err(CoreError::Timeout),
            }
        };
        // Dropping the dedicated client closes the session; SQL Server rolls back any open
        // transaction when the connection goes away.
        drop(client);

        let CollectedPlans { docs, truncated } = collected?;
        if docs.is_empty() {
            return Err(CoreError::Query(
                "No execution plan was returned for this statement".to_string(),
            ));
        }

        let raw_plan = docs.join("\n");
        let mut plan = match parse_mssql_showplans(&docs) {
            Ok(mut plan) => {
                plan.mode = req.mode;
                plan
            }
            Err(parse_err) => raw_only_plan(
                raw_plan,
                PlanFormat::Xml,
                Dialect::TSql,
                req.mode,
                parse_err.to_string(),
            ),
        };
        if truncated {
            plan.warnings.push(PlanWarning::new(
                WarningKind::Other,
                Severity::Warning,
                EXPLAIN_TRUNCATED_MESSAGE,
            ));
        }
        Ok(plan)
    }

    async fn apply_edits(&self, batch: EditBatch) -> CoreResult<EditOutcome> {
        ensure_writable(self.read_only || batch.read_only)?;
        validate_batch(&batch)?;
        self.ensure_open()?;

        let deadline = tokio::time::Instant::now() + EDIT_TIMEOUT;
        let mut client = tokio::time::timeout_at(deadline, conn::connect(&self.config))
            .await
            .map_err(|_| CoreError::Timeout)??;

        let stream = tokio::time::timeout_at(deadline, client.simple_query(EDIT_SETUP_BATCH))
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(conn::map_tiberius_error)?;
        tokio::time::timeout_at(deadline, stream.into_results())
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(conn::map_tiberius_error)?;

        let mut outcome_rows = Vec::with_capacity(batch.rows.len());
        for (row_index, row) in batch.rows.iter().enumerate() {
            let statement = build_update(&batch.target, row)?;
            let (update_sql, params) = statement.parameterized();
            let query_sql = format!("{update_sql};\nSELECT CAST(@@ROWCOUNT AS int) AS matched;");
            let mut query = tiberius::Query::new(query_sql);
            for value in &params {
                query.bind(cell_to_param_string(value)?);
            }
            let stream = tokio::time::timeout_at(deadline, query.query(&mut client))
                .await
                .map_err(|_| CoreError::Timeout)?
                .map_err(conn::map_tiberius_error)?;
            let results = tokio::time::timeout_at(deadline, stream.into_results())
                .await
                .map_err(|_| CoreError::Timeout)?
                .map_err(conn::map_tiberius_error)?;
            let matched = results
                .last()
                .and_then(|rows| rows.first())
                .and_then(|row| row.get::<i32, _>(0))
                .ok_or_else(|| CoreError::Query("UPDATE did not return a row count".to_string()))?;
            if matched != 1 {
                best_effort_rollback(&mut client).await;
                return Err(CoreError::EditConflict {
                    row: row_index,
                    matched: u64::try_from(matched).unwrap_or(0),
                });
            }

            let select_sql = build_readback_sql(&batch.target, row)?;
            let mut select_query = tiberius::Query::new(select_sql);
            for value in &row.key {
                select_query.bind(cell_to_param_string(value)?);
            }
            let stream = tokio::time::timeout_at(deadline, select_query.query(&mut client))
                .await
                .map_err(|_| CoreError::Timeout)?
                .map_err(conn::map_tiberius_error)?;
            let rows = tokio::time::timeout_at(deadline, stream.into_first_result())
                .await
                .map_err(|_| CoreError::Timeout)?
                .map_err(conn::map_tiberius_error)?;
            if rows.len() != 1 {
                best_effort_rollback(&mut client).await;
                return Err(CoreError::EditConflict {
                    row: row_index,
                    matched: rows.len() as u64,
                });
            }
            let mut rows = rows.into_iter();
            if let Some(row) = rows.next() {
                outcome_rows.push(decode_row(row));
            }
        }

        let commit = tokio::time::timeout_at(deadline, async {
            let stream = client.simple_query("COMMIT TRAN;").await?;
            stream.into_results().await?;
            Ok::<(), tiberius::error::Error>(())
        })
        .await;

        match commit {
            Err(_) => Err(CoreError::CommitUnknown(
                "timed out while committing the edit transaction; outcome is unknown".to_string(),
            )),
            Ok(Ok(())) => Ok(EditOutcome { rows: outcome_rows }),
            Ok(Err(err)) => {
                if matches!(&err, tiberius::error::Error::Server(_)) {
                    Err(conn::map_tiberius_error(err))
                } else {
                    Err(CoreError::CommitUnknown(format!(
                        "connection lost during COMMIT: {}",
                        conn::map_tiberius_error(err)
                    )))
                }
            }
        }
    }

    fn preview_sql(&self, table: &TableRef, limit: usize) -> String {
        metadata::preview_sql(table, limit)
    }

    async fn list_routines(&self, schema: Option<&str>) -> CoreResult<Vec<RoutineRef>> {
        let schema = schema.map(str::to_string);
        let params: [&dyn ToSql; 1] = [&schema];
        let rows = self.meta_query(metadata::LIST_ROUTINES, &params).await?;
        rows.iter().map(object_info::map_routine_row).collect()
    }

    async fn list_sequences(&self, schema: Option<&str>) -> CoreResult<Vec<SequenceRef>> {
        let schema = schema.map(str::to_string);
        let params: [&dyn ToSql; 1] = [&schema];
        let rows = self.meta_query(metadata::LIST_SEQUENCES, &params).await?;
        rows.iter().map(object_info::map_sequence_row).collect()
    }

    async fn get_routine_definition(&self, routine: &RoutineRef) -> CoreResult<String> {
        self.ensure_open()?;
        match self.shared_for_catalog(Duration::ZERO).await {
            Some(mut guard) => {
                self.ensure_open()?;
                let result = {
                    let client = self.ensure_client(&mut guard).await?;
                    get_routine_definition_on_client(client, routine).await
                };
                if matches!(&result, Err(CoreError::Connection(_) | CoreError::Timeout)) {
                    *guard = None;
                }
                result
            }
            None => {
                let mut client = self.connect_inspection_client().await?;
                let result = get_routine_definition_on_client(&mut client, routine).await;
                drop(client);
                result
            }
        }
    }
}

/// Parses and re-quotes a possibly qualified object name for SQL Server.
fn quote_object_name(name: &str) -> CoreResult<String> {
    if name.trim().is_empty() {
        return Err(CoreError::Query(
            "Object name must not be empty".to_string(),
        ));
    }
    let parts = parse_object_name(name, Dialect::TSql)
        .ok_or_else(|| CoreError::Query(format!("Invalid object name: {name}")))?;
    Ok(parts
        .iter()
        .map(|part| quote_tsql_ident(part))
        .collect::<Vec<_>>()
        .join("."))
}

/// The shared session, locked by one request.
type SharedSession<'a> = MutexGuard<'a, Option<Session>>;

/// Runs one metadata query on an inspection client with the catalog timeout applied.
async fn inspect_query_on_client(
    client: &mut MssqlClient,
    sql: &str,
    params: &[&dyn ToSql],
) -> CoreResult<Vec<Row>> {
    let local_params: Vec<&dyn ToSql> = params.to_vec();
    let outcome = tokio::time::timeout(META_TIMEOUT, async {
        let stream = client
            .query(sql, &local_params)
            .await
            .map_err(conn::map_tiberius_error)?;
        stream
            .into_first_result()
            .await
            .map_err(conn::map_tiberius_error)
    })
    .await;
    match outcome {
        Ok(result) => result,
        Err(_) => Err(CoreError::Timeout),
    }
}

/// Rejects three-part object names that target a database other than the current session's.
fn validate_object_database(
    parts: &[String],
    current_database: Option<&str>,
    raw_name: &str,
) -> CoreResult<()> {
    let [database, _, _] = parts else {
        return Ok(());
    };
    let Some(current_database) = current_database.filter(|name| !name.trim().is_empty()) else {
        return Err(CoreError::Query(format!(
            "Cannot verify the target database of {raw_name}: DB_NAME() returned no database"
        )));
    };
    if database.eq_ignore_ascii_case(current_database) {
        return Ok(());
    }
    Err(CoreError::Query(format!(
        "Cross-database object inspection is not supported: {raw_name} targets database \
         {database} but the session is connected to {current_database}"
    )))
}

/// Implements `describe_object` against one selected client.
async fn describe_object_on_client(
    client: &mut MssqlClient,
    name: &str,
    quoted: &str,
) -> CoreResult<ObjectDetails> {
    let parts = parse_object_name(name, Dialect::TSql)
        .ok_or_else(|| CoreError::Query(format!("Invalid object name: {name}")))?;
    let resolved = inspect_query_on_client(client, metadata::RESOLVE_OBJECT, &[&quoted]).await?;
    let resolved_row = resolved.first();
    let current_database: Option<String> = match resolved_row {
        Some(row) => {
            let name: Option<&str> = row
                .try_get("database_name")
                .map_err(conn::map_tiberius_error)?;
            name.map(str::to_string)
        }
        None => None,
    };
    validate_object_database(&parts, current_database.as_deref(), name)?;
    let object_id: Option<i32> = match resolved_row {
        Some(row) => row.try_get("object_id").map_err(conn::map_tiberius_error)?,
        None => None,
    };
    let Some(object_id) = object_id else {
        return Err(CoreError::Query(format!("Object not found: {name}")));
    };

    let header_rows =
        inspect_query_on_client(client, metadata::OBJECT_HEADER, &[&object_id]).await?;
    let Some(header_row) = header_rows.first() else {
        return Err(CoreError::Query(format!("Object not found: {name}")));
    };
    let header = object_info::map_header_row(header_row)?;

    let columns = inspect_query_on_client(client, metadata::OBJECT_COLUMNS, &[&object_id])
        .await?
        .iter()
        .map(object_info::map_column_row)
        .collect::<CoreResult<Vec<_>>>()?;

    let index_parts = inspect_query_on_client(client, metadata::OBJECT_INDEXES, &[&object_id])
        .await?
        .iter()
        .map(object_info::map_index_part)
        .collect::<CoreResult<Vec<_>>>()?;
    let indexes = object_info::group_index_parts(&index_parts);

    let fk_parts = inspect_query_on_client(client, metadata::OBJECT_FOREIGN_KEYS, &[&object_id])
        .await?
        .iter()
        .map(object_info::map_foreign_key_part)
        .collect::<CoreResult<Vec<_>>>()?;
    let (foreign_keys, referenced_by) = object_info::group_foreign_keys(&fk_parts);

    let row_count_rows =
        inspect_query_on_client(client, metadata::OBJECT_ROW_COUNT, &[&object_id]).await?;
    let row_estimate = match row_count_rows.first() {
        Some(row) => object_info::map_row_count(row)?,
        None => None,
    };

    let triggers = load_triggers_on_client(client, object_id, name).await?;

    Ok(ObjectDetails {
        schema: header.schema,
        name: header.name,
        kind: header.kind,
        columns,
        indexes,
        foreign_keys,
        referenced_by,
        row_estimate,
        triggers,
    })
}

/// Loads triggers for one object, falling back to an empty list when catalog access is denied.
async fn load_triggers_on_client(
    client: &mut MssqlClient,
    object_id: i32,
    name: &str,
) -> CoreResult<Vec<infradeck_core::TriggerInfo>> {
    let result =
        match inspect_query_on_client(client, metadata::OBJECT_TRIGGERS, &[&object_id]).await {
            Ok(rows) => rows
                .iter()
                .map(object_info::map_trigger_row)
                .collect::<CoreResult<Vec<_>>>(),
            Err(err) => Err(err),
        };
    match result {
        Ok(rows) => Ok(object_info::group_trigger_rows(&rows)),
        Err(CoreError::Query(err) | CoreError::Auth(err)) => {
            tracing::debug!("failed to load triggers for {name}: {err}");
            Ok(Vec::new())
        }
        Err(err) => Err(err),
    }
}

/// Loads one routine definition from SQL Server and classifies hidden definitions.
async fn get_routine_definition_on_client(
    client: &mut MssqlClient,
    routine: &RoutineRef,
) -> CoreResult<String> {
    let schema = routine.schema.clone().unwrap_or_else(|| "dbo".to_string());
    let params: [&dyn ToSql; 2] = [&schema, &routine.name];
    let rows = inspect_query_on_client(client, metadata::ROUTINE_DEFINITION, &params).await?;
    let Some(row) = rows.first() else {
        return Err(CoreError::Query(format!(
            "Routine not found: {} (refresh the explorer)",
            object_info::routine_display(routine)
        )));
    };
    let definition: Option<&str> = row
        .try_get("definition")
        .map_err(conn::map_tiberius_error)?;
    let object_type: Option<&str> = row
        .try_get("object_type")
        .map_err(conn::map_tiberius_error)?;
    let is_encrypted: Option<i32> = row
        .try_get("is_encrypted")
        .map_err(conn::map_tiberius_error)?;
    match definition {
        Some(sql) => Ok(sql.to_string()),
        None => Err(object_info::missing_routine_definition_error(
            routine,
            object_type.unwrap_or(""),
            is_encrypted,
        )),
    }
}

/// Runs a diagram table-list query and assembles the resulting diagram on one client.
async fn load_diagram_tables_on_client(
    client: &mut MssqlClient,
    sql: &str,
    params: &[&dyn ToSql],
) -> CoreResult<DiagramSchema> {
    let rows = inspect_query_on_client(client, sql, params).await?;
    let table_rows = rows
        .iter()
        .map(diagram::map_table_row)
        .collect::<CoreResult<Vec<_>>>()?;
    build_diagram_on_client(client, table_rows).await
}

/// Fetches columns and relations for selected tables and assembles them into a diagram.
async fn build_diagram_on_client(
    client: &mut MssqlClient,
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

    let ids: Vec<i32> = table_rows.iter().map(|row| row.object_id).collect();
    let placeholders = (1..=ids.len())
        .map(|index| format!("@P{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let params: Vec<&dyn ToSql> = ids.iter().map(|id| id as &dyn ToSql).collect();

    let columns_sql = metadata::diagram_columns_sql(&placeholders);
    let column_rows = inspect_query_on_client(client, &columns_sql, &params)
        .await?
        .iter()
        .map(diagram::map_column_row)
        .collect::<CoreResult<Vec<_>>>()?;

    let foreign_keys_sql = metadata::diagram_foreign_keys_sql(&placeholders);
    let relation_parts = inspect_query_on_client(client, &foreign_keys_sql, &params)
        .await?
        .iter()
        .map(diagram::map_relation_part)
        .collect::<CoreResult<Vec<_>>>()?;

    let mut schema = diagram::assemble_diagram(table_rows, column_rows, relation_parts);
    schema.truncated = truncated;
    Ok(schema)
}

/// Implements `load_diagram` against one selected client.
async fn load_diagram_on_client(
    client: &mut MssqlClient,
    scope: &DiagramScope,
) -> CoreResult<DiagramSchema> {
    match scope {
        DiagramScope::Database => {
            load_diagram_tables_on_client(client, metadata::DIAGRAM_TABLES_DATABASE, &[]).await
        }
        DiagramScope::Schema(schema) => {
            let params: [&dyn ToSql; 1] = [schema];
            load_diagram_tables_on_client(client, metadata::DIAGRAM_TABLES_SCHEMA, &params).await
        }
        DiagramScope::Table(table_id) => {
            let quoted = if table_id.schema.is_empty() {
                quote_tsql_ident(&table_id.name)
            } else {
                format!(
                    "{}.{}",
                    quote_tsql_ident(&table_id.schema),
                    quote_tsql_ident(&table_id.name)
                )
            };
            let rows =
                inspect_query_on_client(client, metadata::DIAGRAM_TABLES_FOCUS, &[&quoted]).await?;
            let table_rows = rows
                .iter()
                .map(diagram::map_table_row)
                .collect::<CoreResult<Vec<_>>>()?;
            if table_rows.is_empty() {
                return Err(CoreError::Query(format!("Object not found: {table_id}")));
            }
            build_diagram_on_client(client, table_rows).await
        }
        DiagramScope::Tables(ids) => {
            let mut ids = ids.clone();
            ids.sort();
            ids.dedup();
            if ids.is_empty() {
                return Err(CoreError::Query(
                    "None of the selected tables were found".into(),
                ));
            }
            let mut storage: Vec<&str> = Vec::new();
            let mut count = 0usize;
            for id in ids.iter().take(MAX_DIAGRAM_TABLES + 1) {
                storage.push(id.schema.as_str());
                storage.push(id.name.as_str());
                count += 1;
            }
            let sql = metadata::diagram_tables_selected_sql(count);
            let params: Vec<&dyn ToSql> = storage.iter().map(|value| value as &dyn ToSql).collect();
            let rows = inspect_query_on_client(client, &sql, &params).await?;
            let table_rows = rows
                .iter()
                .map(diagram::map_table_row)
                .collect::<CoreResult<Vec<_>>>()?;
            if table_rows.is_empty() {
                return Err(CoreError::Query(
                    "None of the selected tables were found".into(),
                ));
            }
            build_diagram_on_client(client, table_rows).await
        }
    }
}

/// What to run on a session, and how.
struct RunPlan {
    batches: Vec<String>,
    /// Wraps every batch in a transaction that is rolled back.
    read_only: bool,
    /// Row limit of each result set.
    max_rows: usize,
    /// The session's own `XACT_ABORT` setting, put back after each read-only batch.
    xact_abort: bool,
}

/// State of the shared session that decides where a read-only request can run.
#[derive(Debug, PartialEq, Eq)]
struct SessionState {
    /// Whether the user has a transaction open that the request must not roll back, or a setting
    /// that opens one with the next statement.
    needs_own_connection: bool,
    /// Whether `XACT_ABORT` is on.
    xact_abort: bool,
    /// Current database, which `USE` may have changed.
    database: Option<String>,
}

impl SessionState {
    /// Interprets the columns of [`SESSION_STATE_QUERY`].
    ///
    /// A missing transaction count counts as an open transaction: session options such as
    /// `SET NOEXEC ON` or `SET SHOWPLAN_XML ON` keep the query from answering.
    fn new(transactions: Option<i32>, options: Option<i32>, database: Option<String>) -> Self {
        let is_on = |option: i32| options.is_some_and(|options| options & option != 0);
        Self {
            needs_own_connection: transactions != Some(0) || is_on(IMPLICIT_TRANSACTIONS_OPTION),
            xact_abort: is_on(XACT_ABORT_OPTION),
            database,
        }
    }
}

async fn read_session_state(client: &mut MssqlClient) -> CoreResult<SessionState> {
    let read = async {
        let stream = client.simple_query(SESSION_STATE_QUERY).await?;
        stream.into_first_result().await
    };
    let rows = tokio::time::timeout(META_TIMEOUT, read)
        .await
        .map_err(|_| CoreError::Timeout)?
        .map_err(conn::map_tiberius_error)?;
    let row = rows.first();
    let number = |index: usize| row.and_then(|row| row.try_get::<i32, _>(index).ok().flatten());
    let database = row.and_then(|row| row.try_get::<&str, _>(2).ok().flatten());
    Ok(SessionState::new(
        number(0),
        number(1),
        database.map(str::to_string),
    ))
}

/// Runs every batch in order and collects their result sets.
///
/// The first failing batch ends the run with its error, and the sets collected so far are dropped;
/// [`note_lost_work`] says so. The session is missing from the result when its settings could not be
/// restored. `sent_writes` is set before the first batch that may change data is sent.
async fn run_pipeline(
    mut session: Session,
    plan: RunPlan,
    cancel: Option<&CancellationToken>,
    sent_writes: &AtomicBool,
) -> (Option<Session>, CoreResult<TabularResult>) {
    let mut sets = ResultSets::new(plan.max_rows);

    for (index, batch) in plan.batches.iter().enumerate() {
        // Nothing is in flight between two batches, so the session stays usable.
        if let Err(err) = ensure_not_cancelled(cancel) {
            return (Some(session), Err(err));
        }
        if !plan.read_only && may_write(batch) {
            sent_writes.store(true, Ordering::SeqCst);
        }
        session.note_batch(batch);
        let in_transaction = session.stakes.transaction;
        let outcome = run_batch(&mut session, batch, &plan, &mut sets).await;
        let cleanup = if plan.read_only {
            end_read_only_batch(&mut session.client, plan.xact_abort).await
        } else {
            Ok(())
        };
        let clean = cleanup.is_ok();
        if let Err(mut err) = outcome.and(cleanup) {
            // Some errors make the server roll the transaction back.
            session.transaction_unclear |= in_transaction;
            note_lost_work(&mut err, &plan.batches, index, sets.has_rows());
            return (clean.then_some(session), Err(err));
        }
    }

    (Some(session), Ok(sets.finish()))
}

/// Whether a batch may change data, which includes everything the guard cannot vouch for.
fn may_write(batch: &str) -> bool {
    !sql_guard::is_read_only_dialect(batch, Dialect::TSql)
}

/// Turns an error that hides the fate of the changes into one that says it is unknown.
fn unconfirmed_writes(err: CoreError) -> CoreError {
    let reason = match err {
        CoreError::Cancelled => "the script was stopped".to_string(),
        CoreError::Timeout => "the script timed out".to_string(),
        CoreError::Connection(message) => format!("the connection was lost ({message})"),
        err => return err,
    };
    CoreError::CommitUnknown(format!("{reason}, but part of its work may be committed"))
}

/// Adds to the error of the batch at `failed` what the user cannot see: which other statements may
/// have changed data, that rows arrived before the error, and which batches did not run.
fn note_lost_work(err: &mut CoreError, batches: &[String], failed: usize, has_rows: bool) {
    let (CoreError::Query(message) | CoreError::Auth(message)) = err else {
        return;
    };
    let sent = &batches[..=failed];
    let several = failed > 0 || may_run_several_statements(&batches[failed]);
    let mut notes = Vec::new();
    if several && sent.iter().any(|batch| may_write(batch)) {
        notes.push(
            "Other statements of the script, before or after this one, may have run and may be \
             committed.",
        );
    }
    if has_rows {
        notes.push("Rows that arrived before the error are not shown.");
    }
    if failed + 1 < batches.len() {
        notes.push("The batches after the next GO were not run.");
    }
    for note in notes {
        message.push_str(if message.ends_with('.') { " " } else { ". " });
        message.push_str(note);
    }
}

/// Whether a batch may be capped with `SET ROWCOUNT`.
///
/// `SET ROWCOUNT` silently truncates `INSERT`, `UPDATE` and `DELETE` as well as `SELECT`, so it
/// must only be applied to read-only work. Read-only sessions are already validated by the SQL
/// guard; writable sessions still need the per-batch read-only check. Batches that compute
/// something from every row are read completely as well.
fn should_apply_rowcount(batch: &str, read_only: bool) -> bool {
    (read_only || !may_write(batch)) && !depends_on_every_row(batch)
}

/// Opens a transaction around a read-only batch, which [`read_only_cleanup`] rolls back.
///
/// Even a statement that slips past the string guard cannot commit.
fn read_only_script(batch: &str) -> String {
    format!("SET XACT_ABORT ON;\nBEGIN TRAN;\n{batch}")
}

/// Ends the transaction of a read-only batch and restores the session's `XACT_ABORT`.
fn read_only_cleanup(xact_abort: bool) -> String {
    let setting = if xact_abort { "ON" } else { "OFF" };
    format!("IF @@TRANCOUNT > 0 ROLLBACK TRAN;\nSET XACT_ABORT {setting};")
}

/// Executes one T-SQL batch and adds its result sets to `sets`.
async fn run_batch(
    session: &mut Session,
    batch: &str,
    plan: &RunPlan,
    sets: &mut ResultSets,
) -> CoreResult<()> {
    let script = if plan.read_only {
        Cow::Owned(read_only_script(batch))
    } else {
        Cow::Borrowed(batch)
    };
    let client = &mut session.client;

    let cap = rowcount_cap(session.rowcount, batch, plan.read_only, plan.max_rows);
    if let Some(cap) = cap {
        drain_control_query(client, format!("SET ROWCOUNT {}", cap.limit))
            .await
            .map_err(conn::map_tiberius_error)?;
    }

    let outcome = match client.simple_query(script).await {
        Ok(stream) => collect_result_sets(stream, sets).await,
        Err(err) => Err(conn::map_tiberius_error(err)),
    };

    if let Some(cap) = cap {
        // Always put the session setting back, even when the batch failed. A failed reset means
        // the session state is unknown, so surface a connection error to force a reconnect instead
        // of returning a dirty client to the pool.
        drain_control_query(client, format!("SET ROWCOUNT {}", cap.restore))
            .await
            .map_err(|err| CoreError::Connection(format!("failed to reset SET ROWCOUNT: {err}")))?;
    }

    session.rowcount = session.rowcount.after_batch(batch, outcome.is_ok());
    outcome
}

/// The `SET ROWCOUNT` change for `batch`: one row more than `max_rows`, so a cut is noticed.
fn rowcount_cap(
    user: UserRowcount,
    batch: &str,
    read_only: bool,
    max_rows: usize,
) -> Option<RowcountCap> {
    if max_rows == 0 || !should_apply_rowcount(batch, read_only) {
        return None;
    }
    user.cap(max_rows.min(MAX_ROWS_LIMIT) as u64 + 1)
}

/// Runs a small session-control batch and drains its response completely.
async fn drain_control_query(
    client: &mut MssqlClient,
    sql: String,
) -> Result<(), tiberius::error::Error> {
    let stream = client.simple_query(sql).await?;
    stream.into_results().await?;
    Ok(())
}

/// Rolls back what a read-only batch did, whether it failed or not.
///
/// This is a request of its own, because an error or a `RETURN` skips the rest of the batch. After a
/// failure the session may still have `XACT_ABORT` on or a transaction open and must not be used
/// again.
async fn end_read_only_batch(client: &mut MssqlClient, xact_abort: bool) -> CoreResult<()> {
    drain_control_query(client, read_only_cleanup(xact_abort))
        .await
        .map_err(|err| {
            CoreError::Connection(format!("failed to end the read-only transaction: {err}"))
        })
}

/// Result sets of one request, limited in number and in rows per set.
struct ResultSets {
    max_rows: usize,
    sets: VecDeque<TabularResult>,
    /// Oldest sets that made room for later ones, see [`MAX_RESULT_SETS`].
    dropped: usize,
    /// Whether the rows that arrive now belong to the last set.
    keeping: bool,
}

impl ResultSets {
    fn new(max_rows: usize) -> Self {
        Self {
            max_rows,
            sets: VecDeque::new(),
            dropped: 0,
            keeping: false,
        }
    }

    /// Starts the next result set. A set without columns holds no data and is skipped.
    fn start(&mut self, columns: Vec<ColumnMeta>) {
        self.keeping = !columns.is_empty();
        if !self.keeping {
            return;
        }
        if self.sets.len() == MAX_RESULT_SETS {
            self.sets.pop_front();
            self.dropped += 1;
        }
        self.sets.push_back(TabularResult::new(columns, Vec::new()));
    }

    /// Adds a row to the current set. `row` is only called when the row is kept.
    fn push(&mut self, row: impl FnOnce() -> Vec<CellValue>) {
        if !self.keeping {
            return;
        }
        if let Some(set) = self.sets.back_mut() {
            if set.rows.len() < self.max_rows {
                set.rows.push(row());
            } else {
                set.truncated = true;
            }
        }
    }

    /// Whether any row arrived.
    fn has_rows(&self) -> bool {
        self.sets.iter().any(|set| !set.rows.is_empty()) || self.dropped > 0
    }

    /// Returns the first kept set with the others in its `more_results`.
    fn finish(mut self) -> TabularResult {
        let mut first = self.sets.pop_front().unwrap_or_default();
        first.more_results = self.sets.into();
        first.dropped_results = self.dropped;
        first
    }
}

/// Reads the whole response into `sets`, so the connection stays usable even when rows are dropped.
async fn collect_result_sets(mut stream: QueryStream<'_>, sets: &mut ResultSets) -> CoreResult<()> {
    while let Some(item) = stream.try_next().await.map_err(conn::map_tiberius_error)? {
        match item {
            QueryItem::Metadata(meta) => sets.start(column_meta(meta.columns())),
            QueryItem::Row(row) => sets.push(|| decode_row(row)),
        }
    }
    Ok(())
}

/// Explains on every set of `result` why it cannot be edited.
fn mark_sets_not_editable(result: &mut TabularResult) {
    let reason = Editability::Unavailable(SEVERAL_SETS_REASON.to_string());
    for set in &mut result.more_results {
        set.editability = reason.clone();
    }
    result.editability = reason;
}

fn column_meta(columns: &[tiberius::Column]) -> Vec<ColumnMeta> {
    columns
        .iter()
        .map(|column| ColumnMeta {
            name: column.name().to_string(),
            type_name: Some(column_type_name(column.column_type()).to_string()),
            nullable: None,
        })
        .collect()
}

fn decode_row(row: Row) -> Vec<CellValue> {
    row.into_iter().map(decode).collect()
}

async fn wait_for_cancel(cancel: Option<&CancellationToken>) {
    match cancel {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

fn ensure_not_cancelled(cancel: Option<&CancellationToken>) -> CoreResult<()> {
    match cancel {
        Some(token) if token.is_cancelled() => Err(CoreError::Cancelled),
        _ => Ok(()),
    }
}

/// Runs `work` until `cancel` fires, then drops it.
///
/// The token is polled first: when both are ready the cancellation wins, so a request that finally
/// gets the shared client after Stop was pressed sends nothing.
async fn unless_cancelled<T>(
    cancel: Option<&CancellationToken>,
    work: impl Future<Output = T>,
) -> CoreResult<T> {
    tokio::select! {
        biased;
        () = wait_for_cancel(cancel) => Err(CoreError::Cancelled),
        value = work => Ok(value),
    }
}

/// Role of one session batch in an execution-plan request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExplainBatchRole {
    Setup,
    Statement,
    Teardown,
}

/// One simple-query batch sent on the dedicated explain connection.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExplainBatch {
    role: ExplainBatchRole,
    sql: String,
}

/// Builds the exact simple-query batch sequence for `mode`.
fn explain_batches(sql: &str, mode: ExplainMode) -> Vec<ExplainBatch> {
    let setup = |batch: &str| ExplainBatch {
        role: ExplainBatchRole::Setup,
        sql: batch.to_string(),
    };
    match mode {
        ExplainMode::Estimated => vec![
            setup(ESTIMATED_EXPLAIN_SETUP_BATCH),
            ExplainBatch {
                role: ExplainBatchRole::Statement,
                sql: sql.to_string(),
            },
        ],
        ExplainMode::Actual => vec![
            setup(ACTUAL_EXPLAIN_SETUP_BATCH),
            setup(ACTUAL_EXPLAIN_STATISTICS_BATCH),
            ExplainBatch {
                role: ExplainBatchRole::Statement,
                // A bare procedure call must be the first statement in its batch, so keeping a
                // harmless SET in front makes that syntax invalid at the server parser level too.
                sql: format!("SET NOCOUNT ON;\n{sql}"),
            },
            ExplainBatch {
                role: ExplainBatchRole::Teardown,
                sql: ACTUAL_EXPLAIN_ROLLBACK_BATCH.to_string(),
            },
        ],
    }
}

/// Whether a result-set metadata block is SQL Server's Showplan XML result set.
fn is_showplan_metadata(columns: &[tiberius::Column]) -> bool {
    columns.len() == 1 && columns[0].name() == SHOWPLAN_COLUMN_NAME
}

/// Formats the user-facing message for SQL Server's SHOWPLAN permission error.
fn explain_error_for_code(code: u32, message: &str) -> Option<String> {
    (code == SHOWPLAN_DENIED_ERROR).then(|| {
        format!(
            "SQL Server denied access to the execution plan: SHOWPLAN permission is required \
             ({message})"
        )
    })
}

fn map_explain_error(err: tiberius::error::Error) -> CoreError {
    if let tiberius::error::Error::Server(token) = &err
        && let Some(message) = explain_error_for_code(token.code(), token.message())
    {
        return CoreError::Query(message);
    }
    conn::map_tiberius_error(err)
}

#[derive(Debug, Default)]
struct CollectedPlans {
    docs: Vec<String>,
    truncated: bool,
}

/// Runs the explain batch sequence for `request` on the dedicated client.
async fn run_explain(
    client: &mut MssqlClient,
    request: &ExplainRequest,
) -> CoreResult<CollectedPlans> {
    let batches = explain_batches(&request.sql, request.mode);
    let mut collected: Option<CollectedPlans> = None;
    let outcome = async {
        for batch in &batches {
            match batch.role {
                ExplainBatchRole::Setup => {
                    drain_explain_batch(client, &batch.sql).await?;
                }
                ExplainBatchRole::Statement => {
                    let stream = client
                        .simple_query(&batch.sql)
                        .await
                        .map_err(map_explain_error)?;
                    collected = Some(collect_showplan_documents(stream).await?);
                }
                ExplainBatchRole::Teardown => {
                    // Executed below once the statement outcome is known, so rollback still
                    // happens when the statement batch fails.
                }
            }
        }
        Ok::<(), CoreError>(())
    }
    .await;

    if request.mode == ExplainMode::Actual {
        best_effort_explain_rollback(client).await;
    }

    outcome?;
    collected
        .ok_or_else(|| CoreError::Internal("EXPLAIN batch sequence had no statement".to_string()))
}

/// Runs a small session-control batch and drains its response completely.
async fn drain_explain_batch(client: &mut MssqlClient, sql: &str) -> CoreResult<()> {
    let stream = client.simple_query(sql).await.map_err(map_explain_error)?;
    stream.into_results().await.map_err(map_explain_error)?;
    Ok(())
}

/// Best-effort rollback for an actual execution-plan transaction.
async fn best_effort_explain_rollback(client: &mut MssqlClient) {
    match client.simple_query(ACTUAL_EXPLAIN_ROLLBACK_BATCH).await {
        Ok(stream) => {
            if let Err(err) = stream.into_results().await {
                tracing::debug!("failed to drain the MSSQL EXPLAIN rollback response: {err}");
            }
        }
        Err(err) => tracing::debug!("failed to roll back the MSSQL EXPLAIN transaction: {err}"),
    }
}

/// Collects Showplan XML documents from a statement's response stream.
///
/// Normal result rows are discarded as soon as they are seen instead of being buffered.
async fn collect_showplan_documents(mut stream: QueryStream<'_>) -> CoreResult<CollectedPlans> {
    let mut current_is_plan_set = false;
    let mut collected = CollectedPlans::default();
    let mut total_bytes = 0usize;

    while let Some(item) = stream.try_next().await.map_err(map_explain_error)? {
        match item {
            QueryItem::Metadata(metadata) => {
                current_is_plan_set = is_showplan_metadata(metadata.columns());
            }
            QueryItem::Row(row) => {
                if !current_is_plan_set {
                    // Discard normal result rows immediately without buffering them.
                    continue;
                }
                let Some(data) = row.into_iter().next() else {
                    continue;
                };
                let CellValue::Text(text) = decode(data) else {
                    continue;
                };
                let trimmed = text.trim();
                if !trimmed.contains("<ShowPlanXML") {
                    continue;
                }
                if collected.truncated {
                    continue;
                }
                let next_bytes = total_bytes.saturating_add(trimmed.len());
                if collected.docs.len() >= EXPLAIN_MAX_DOCUMENTS || next_bytes > EXPLAIN_MAX_BYTES {
                    collected.truncated = true;
                    continue;
                }
                total_bytes = next_bytes;
                collected.docs.push(trimmed.to_string());
            }
        }
    }

    Ok(collected)
}

/// Creates [`MssqlProvider`] instances for MSSQL profiles.
pub struct MssqlProviderFactory;

#[async_trait]
impl ProviderFactory for MssqlProviderFactory {
    fn kind(&self) -> ServiceKind {
        ServiceKind::Mssql
    }

    fn supports(&self, profile: &ConnectionProfile) -> bool {
        profile.kind == ServiceKind::Mssql
            && matches!(
                profile.auth,
                infradeck_core::AuthMethod::Credentials { .. }
                    | infradeck_core::AuthMethod::WindowsAuth
            )
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secrets: Arc<dyn SecretStore>,
    ) -> CoreResult<Arc<dyn ConnectionProvider>> {
        let has_explicit_database = profile
            .database
            .as_deref()
            .map(str::trim)
            .is_some_and(|database| !database.is_empty());
        let config = build_config(profile, secrets.as_ref())?;
        let provider = MssqlProvider::open(config, profile.id, profile.read_only)
            .await
            .map_err(|err| annotate_default_database_error(err, has_explicit_database))?;
        Ok(Arc::new(provider))
    }
}

fn annotate_default_database_error(err: CoreError, has_explicit_database: bool) -> CoreError {
    if has_explicit_database {
        return err;
    }
    let is_db_access_error = match &err {
        CoreError::Auth(message) | CoreError::Query(message) => {
            message.contains("Cannot open database")
                || message.contains("not able to access the database")
        }
        _ => false,
    };
    if !is_db_access_error {
        return err;
    }
    match err {
        CoreError::Auth(message) => CoreError::Auth(format!(
            "{message} Specify a database name your account has access to in the Database field."
        )),
        CoreError::Query(message) => CoreError::Auth(format!(
            "{message} Specify a database name your account has access to in the Database field."
        )),
        other => other,
    }
}

struct DmvColumn {
    source_database: Option<String>,
    source_schema: Option<String>,
    source_table: Option<String>,
    source_column: Option<String>,
    system_type_name: Option<String>,
    nullable: bool,
    computed: bool,
    identity: bool,
}

struct ResolvedMssqlColumn {
    base_name: String,
    sql_type: String,
    nullable: bool,
    class: ValueClass,
    editable: Result<(), String>,
    comparable: bool,
    pk_allowed: bool,
}

fn get_opt_string(row: &Row, name: &str) -> Result<Option<String>, String> {
    let value: Option<&str> = row.try_get(name).map_err(|err| err.to_string())?;
    Ok(value.map(str::to_string))
}

fn get_opt_i32(row: &Row, name: &str) -> Result<Option<i32>, String> {
    row.try_get(name).map_err(|err| err.to_string())
}

fn get_opt_bool(row: &Row, name: &str) -> Result<Option<bool>, String> {
    row.try_get(name).map_err(|err| err.to_string())
}

async fn mssql_catalog_rows(
    client: &mut MssqlClient,
    sql: &'static str,
    params: &[&dyn ToSql],
    healthy: &mut bool,
) -> Result<Vec<Row>, String> {
    let local_params: Vec<&dyn ToSql> = params.to_vec();
    let outcome = tokio::time::timeout(META_TIMEOUT, async {
        let stream = client
            .query(sql, &local_params)
            .await
            .map_err(conn::map_tiberius_error)?;
        stream
            .into_first_result()
            .await
            .map_err(conn::map_tiberius_error)
    })
    .await;

    match outcome {
        Err(_) => {
            *healthy = false;
            Err("edit metadata lookup timed out".to_string())
        }
        Ok(Err(err)) => {
            if !matches!(
                &err,
                CoreError::Query(_) | CoreError::Auth(_) | CoreError::ReadOnlyViolation(_)
            ) {
                *healthy = false;
            }
            Err(err.to_string())
        }
        Ok(Ok(rows)) => Ok(rows),
    }
}

fn parsed_object_name(parsed: &ParsedTable) -> String {
    let mut parts = Vec::new();
    if let Some(database) = &parsed.database {
        parts.push(quote_tsql_ident(database));
    }
    if let Some(schema) = &parsed.schema {
        parts.push(quote_tsql_ident(schema));
    }
    parts.push(quote_tsql_ident(&parsed.table));
    parts.join(".")
}

fn type_base_name(sql_type: &str) -> String {
    sql_type
        .trim()
        .split(['(', ' '])
        .next()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_ascii_lowercase()
}

fn classify_mssql_type(base: &str) -> ValueClass {
    match base {
        "tinyint" | "smallint" | "int" | "bigint" => ValueClass::Integer,
        "decimal" | "numeric" => ValueClass::Decimal,
        "float" | "real" => ValueClass::Float,
        "bit" => ValueClass::Bool,
        "uniqueidentifier" => ValueClass::Uuid,
        "date" | "time" | "datetime" | "smalldatetime" | "datetime2" | "datetimeoffset" => {
            ValueClass::Temporal
        }
        "char" | "varchar" | "nchar" | "nvarchar" | "text" | "ntext" => ValueClass::Text,
        _ => ValueClass::Other,
    }
}

fn mssql_pk_allowed(base: &str) -> bool {
    matches!(
        base,
        "tinyint"
            | "smallint"
            | "int"
            | "bigint"
            | "decimal"
            | "numeric"
            | "bit"
            | "uniqueidentifier"
            | "char"
            | "varchar"
            | "nchar"
            | "nvarchar"
            | "date"
            | "time"
            | "datetime"
            | "smalldatetime"
            | "datetime2"
            | "datetimeoffset"
    )
}

async fn resolve_editability(
    client: &mut MssqlClient,
    sql: &str,
    column_count: usize,
) -> (Editability, bool) {
    let mut healthy = true;
    let outcome = resolve_editability_inner(client, sql, column_count, &mut healthy).await;
    let editability = match outcome {
        Ok(target) => Editability::Editable(Arc::new(target)),
        Err(reason) => Editability::Unavailable(reason),
    };
    (editability, healthy)
}

async fn resolve_editability_inner(
    client: &mut MssqlClient,
    sql: &str,
    column_count: usize,
    healthy: &mut bool,
) -> Result<EditTarget, String> {
    let parsed = single_table_select(sql, Dialect::TSql)?;

    let sql_param = sql.to_string();
    let dmv_params: [&dyn ToSql; 1] = [&sql_param];
    let dmv_rows =
        mssql_catalog_rows(client, metadata::EDIT_RESULT_COLUMNS, &dmv_params, healthy).await?;
    if dmv_rows.len() != column_count {
        return Err("column metadata does not match the result set".to_string());
    }

    let mut columns = Vec::with_capacity(dmv_rows.len());
    for row in &dmv_rows {
        let ordinal = get_opt_i32(row, "column_ordinal")?
            .ok_or_else(|| "column ordinal is NULL".to_string())?;
        if ordinal <= 0 {
            return Err("column ordinal is invalid".to_string());
        }
        columns.push(DmvColumn {
            source_database: get_opt_string(row, "source_database")?,
            source_schema: get_opt_string(row, "source_schema")?,
            source_table: get_opt_string(row, "source_table")?,
            source_column: get_opt_string(row, "source_column")?,
            system_type_name: get_opt_string(row, "system_type_name")?,
            nullable: get_opt_bool(row, "is_nullable")?.unwrap_or(false),
            computed: get_opt_bool(row, "is_computed_column")?.unwrap_or(false),
            identity: get_opt_bool(row, "is_identity_column")?.unwrap_or(false),
        });
    }

    let mut table: Option<(String, String)> = None;
    for column in &columns {
        if let Some(source_table) = &column.source_table {
            if column.source_database.is_none() {
                return Err("column source database is missing".to_string());
            }
            let source_schema = column
                .source_schema
                .clone()
                .ok_or_else(|| "column source schema is missing".to_string())?;
            match &table {
                None => table = Some((source_schema, source_table.clone())),
                Some((schema_name, table_name))
                    if schema_name.eq_ignore_ascii_case(&source_schema)
                        && table_name.eq_ignore_ascii_case(source_table) => {}
                Some(_) => {
                    return Err("query selects columns from more than one table".to_string());
                }
            }
        }
    }
    let Some((source_schema, source_table)) = table else {
        return Err("query does not select columns from a table".to_string());
    };

    let parsed_name = parsed_object_name(&parsed);
    let object_params: [&dyn ToSql; 3] = [&parsed_name, &source_schema, &source_table];
    let object_rows =
        mssql_catalog_rows(client, metadata::EDIT_TABLE_OBJECT, &object_params, healthy).await?;
    let object_row = object_rows
        .first()
        .ok_or_else(|| "table verification returned no rows".to_string())?;
    let database_name = get_opt_string(object_row, "database_name")?
        .ok_or_else(|| "DB_NAME() returned NULL".to_string())?;
    let parsed_object_id = get_opt_i32(object_row, "parsed_object_id")?;
    let source_object_id = get_opt_i32(object_row, "source_object_id")?;
    let source_type = get_opt_string(object_row, "source_type")?;
    if source_object_id.is_none()
        || parsed_object_id.is_none()
        || parsed_object_id != source_object_id
    {
        return Err("query does not resolve to the described table".to_string());
    }
    if source_type.as_deref().map(str::trim) != Some("U") {
        return Err("only user tables are editable".to_string());
    }
    if let Some(parsed_database) = &parsed.database
        && !parsed_database.eq_ignore_ascii_case(&database_name)
    {
        return Err("cross-database edits are not supported".to_string());
    }
    for column in &columns {
        if let Some(source_database) = &column.source_database
            && !source_database.eq_ignore_ascii_case(&database_name)
        {
            return Err("cross-database edits are not supported".to_string());
        }
    }

    let pk_params: [&dyn ToSql; 2] = [&source_schema, &source_table];
    let pk_rows =
        mssql_catalog_rows(client, metadata::EDIT_PRIMARY_KEY, &pk_params, healthy).await?;
    let mut pk_names = Vec::with_capacity(pk_rows.len());
    for row in &pk_rows {
        let name = get_opt_string(row, "column_name")?
            .ok_or_else(|| "primary key column name is NULL".to_string())?;
        pk_names.push(name);
    }
    if pk_names.is_empty() {
        return Err("table has no primary key".to_string());
    }

    let type_rows =
        mssql_catalog_rows(client, metadata::EDIT_TABLE_COLUMNS, &pk_params, healthy).await?;
    let mut catalog: HashMap<String, (String, bool)> = HashMap::new();
    for row in &type_rows {
        let name =
            get_opt_string(row, "column_name")?.ok_or_else(|| "column name is NULL".to_string())?;
        let type_name = get_opt_string(row, "type_name")?.unwrap_or_default();
        let is_udt = get_opt_bool(row, "is_user_defined")?.unwrap_or(false);
        catalog.insert(name.to_ascii_lowercase(), (type_name, is_udt));
    }

    let mut occurrences: HashMap<String, usize> = HashMap::new();
    for column in &columns {
        if column.source_table.is_some()
            && let Some(source_column) = &column.source_column
        {
            *occurrences
                .entry(source_column.to_ascii_lowercase())
                .or_default() += 1;
        }
    }
    let pk_set: HashSet<String> = pk_names
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut resolved = Vec::with_capacity(columns.len());
    for column in &columns {
        if column.source_table.is_none() {
            resolved.push(None);
            continue;
        }
        let source_column = column
            .source_column
            .clone()
            .ok_or_else(|| "column source name is missing".to_string())?;
        let lower = source_column.to_ascii_lowercase();
        let Some(sql_type) = column
            .system_type_name
            .clone()
            .filter(|type_name| !type_name.trim().is_empty())
        else {
            return Err(format!(
                "column '{source_column}' type metadata is unavailable"
            ));
        };
        let (catalog_type_name, is_udt) = catalog.get(&lower).cloned().ok_or_else(|| {
            format!("column '{source_column}' was not found in the table catalog")
        })?;
        let base = type_base_name(&sql_type);
        let catalog_base = type_base_name(&catalog_type_name);
        let is_udt = is_udt || catalog_type_name.contains('.');
        let class = classify_mssql_type(&base);
        let is_pk = pk_set.contains(&lower);
        let duplicate = occurrences.get(&lower).copied().unwrap_or(0) > 1;
        let rowversion = matches!(base.as_str(), "timestamp" | "rowversion")
            || matches!(catalog_base.as_str(), "timestamp" | "rowversion");
        let binary = matches!(base.as_str(), "binary" | "varbinary" | "image")
            || matches!(catalog_base.as_str(), "binary" | "varbinary" | "image");
        let sql_variant = base == "sql_variant" || catalog_base == "sql_variant";
        let editable = if is_pk {
            Err("primary key columns cannot be edited".to_string())
        } else if column.computed {
            Err("computed columns cannot be edited".to_string())
        } else if column.identity {
            Err("identity columns cannot be edited".to_string())
        } else if duplicate {
            Err("column appears more than once in the result set".to_string())
        } else if is_udt {
            Err("user-defined types are not editable".to_string())
        } else if rowversion {
            Err("rowversion columns cannot be edited".to_string())
        } else if binary {
            Err("binary columns cannot be edited".to_string())
        } else if sql_variant {
            Err("sql_variant columns cannot be edited".to_string())
        } else {
            Ok(())
        };
        let comparable = !matches!(
            base.as_str(),
            "float"
                | "real"
                | "datetime"
                | "smalldatetime"
                | "text"
                | "ntext"
                | "xml"
                | "money"
                | "smallmoney"
        ) && !matches!(
            catalog_base.as_str(),
            "float"
                | "real"
                | "datetime"
                | "smalldatetime"
                | "text"
                | "ntext"
                | "xml"
                | "money"
                | "smallmoney"
        );
        let pk_allowed = mssql_pk_allowed(&base) && !is_udt;
        resolved.push(Some(ResolvedMssqlColumn {
            base_name: source_column,
            sql_type,
            nullable: column.nullable,
            class,
            editable,
            comparable,
            pk_allowed,
        }));
    }

    let mut key = Vec::with_capacity(pk_names.len());
    for pk_name in &pk_names {
        let index = columns
            .iter()
            .position(|column| {
                column.source_table.is_some()
                    && column
                        .source_column
                        .as_deref()
                        .is_some_and(|name| name.eq_ignore_ascii_case(pk_name))
            })
            .ok_or_else(|| {
                format!("primary key column '{pk_name}' is not included in the result set")
            })?;
        let info = resolved[index]
            .as_ref()
            .ok_or_else(|| format!("primary key column '{pk_name}' is not a base column"))?;
        if !info.pk_allowed {
            return Err(format!(
                "primary key column '{}' has an unsupported type '{}'",
                info.base_name, info.sql_type
            ));
        }
        key.push(index);
    }

    let edit_columns = resolved
        .into_iter()
        .map(|column| {
            column.map(|column| EditColumn {
                name: column.base_name,
                sql_type: column.sql_type,
                class: column.class,
                nullable: column.nullable,
                editable: column.editable,
                comparable: column.comparable,
            })
        })
        .collect();

    Ok(EditTarget {
        dialect: Dialect::TSql,
        database: Some(database_name),
        schema: source_schema,
        table: source_table,
        columns: edit_columns,
        key,
    })
}

fn cell_to_param_string(cell: &CellValue) -> CoreResult<Option<String>> {
    match cell {
        CellValue::Null => Ok(None),
        CellValue::Text(value) | CellValue::Other(value) => Ok(Some(value.to_string())),
        CellValue::Bool(value) => Ok(Some(if *value {
            "true".to_string()
        } else {
            "false".to_string()
        })),
        CellValue::Int(value) => Ok(Some(value.to_string())),
        CellValue::Float(value) => {
            let text = if value.is_nan() {
                "NaN".to_string()
            } else if *value == f64::INFINITY {
                "Infinity".to_string()
            } else if *value == f64::NEG_INFINITY {
                "-Infinity".to_string()
            } else {
                value.to_string()
            };
            Ok(Some(text))
        }
        CellValue::Bytes(_) => Err(CoreError::Query(
            "binary values are not supported as edit parameters".to_string(),
        )),
    }
}

fn qualified_mssql_table(target: &EditTarget) -> String {
    match &target.database {
        Some(database) if !database.is_empty() => format!(
            "{}.{}.{}",
            quote_tsql_ident(database),
            quote_tsql_ident(&target.schema),
            quote_tsql_ident(&target.table)
        ),
        _ => format!(
            "{}.{}",
            quote_tsql_ident(&target.schema),
            quote_tsql_ident(&target.table)
        ),
    }
}

fn build_readback_sql(target: &EditTarget, row: &RowEdit) -> CoreResult<String> {
    let mut columns = Vec::with_capacity(row.cells.len());
    for cell in &row.cells {
        let column = target
            .columns
            .get(cell.col)
            .and_then(Option::as_ref)
            .ok_or_else(|| CoreError::Internal("validated edit column is missing".to_string()))?;
        columns.push(quote_tsql_ident(&column.name));
    }
    if columns.is_empty() {
        return Err(CoreError::Internal("row has no edited columns".to_string()));
    }

    let mut predicates = Vec::with_capacity(target.key.len());
    let mut param_index = 0usize;
    for &key_index in &target.key {
        let column = target
            .columns
            .get(key_index)
            .and_then(Option::as_ref)
            .ok_or_else(|| CoreError::Internal("validated key column is missing".to_string()))?;
        param_index += 1;
        let placeholder = format!("@P{param_index}");
        let value = if column.class == ValueClass::Text {
            placeholder
        } else {
            mssql_convert_expression(&column.sql_type, &placeholder)
        };
        predicates.push(format!("{} = {}", quote_tsql_ident(&column.name), value));
    }
    if predicates.is_empty() {
        return Err(CoreError::Internal("edit target has no key".to_string()));
    }

    Ok(format!(
        "SELECT {} FROM {} WHERE {}",
        columns.join(", "),
        qualified_mssql_table(target),
        predicates.join(" AND ")
    ))
}

async fn best_effort_rollback(client: &mut MssqlClient) {
    match client
        .simple_query("IF @@TRANCOUNT > 0 ROLLBACK TRAN;")
        .await
    {
        Ok(stream) => {
            if let Err(err) = stream.into_results().await {
                tracing::debug!("failed to drain the MSSQL rollback response: {err}");
            }
        }
        Err(err) => tracing::debug!("failed to roll back the MSSQL edit transaction: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use infradeck_core::{
        AdminObjectKind, AuthMethod, Environment, InMemorySecretStore, SecretKey, TabularResult,
    };

    use super::*;
    use crate::fake_server::{Cell, FakeServer, Reply, int_set};

    fn credentials() -> AuthMethod {
        AuthMethod::Credentials {
            username: "sa".to_string(),
            secret_key: SecretKey::for_profile(Uuid::new_v4()),
        }
    }

    fn profile(auth: AuthMethod, read_only: bool) -> ConnectionProfile {
        let mut profile = ConnectionProfile::new(
            "primary",
            ServiceKind::Mssql,
            Environment::Dev,
            "sql.internal",
            auth,
        );
        profile.read_only = read_only;
        profile
    }

    fn offline(read_only: bool) -> MssqlProvider {
        let profile = profile(credentials(), read_only);
        let config = build_config(&profile, &InMemorySecretStore::new()).expect("config");
        MssqlProvider::from_parts(profile.id, read_only, config, None)
    }

    #[test]
    fn factory_kind_and_support() {
        let factory = MssqlProviderFactory;
        assert_eq!(factory.kind(), ServiceKind::Mssql);

        assert!(factory.supports(&profile(credentials(), false)));
        assert!(factory.supports(&profile(AuthMethod::WindowsAuth, false)));

        let mut postgres = profile(credentials(), false);
        postgres.kind = ServiceKind::Postgres;
        assert!(!factory.supports(&postgres));
    }

    #[test]
    fn connection_metadata_is_exposed_without_connecting() {
        let provider = offline(true);
        assert_eq!(provider.kind(), ServiceKind::Mssql);
        assert!(provider.read_only());
        assert_ne!(provider.id(), Uuid::nil());
    }

    #[test]
    fn three_part_object_names_must_target_the_current_database() {
        let parts = parse_object_name("[Sales].[dbo].[orders]", Dialect::TSql).expect("parses");
        assert!(validate_object_database(&parts, Some("Sales"), "[Sales].[dbo].[orders]").is_ok());
        assert!(validate_object_database(&parts, Some("sales"), "[Sales].[dbo].[orders]").is_ok());
        let err = validate_object_database(&parts, Some("Other"), "[Sales].[dbo].[orders]")
            .expect_err("cross-database inspection must be rejected");
        assert!(matches!(err, CoreError::Query(_)), "{err:?}");
        assert!(
            err.to_string().contains("Cross-database"),
            "unexpected error: {err}"
        );

        let local = parse_object_name("[dbo].[orders]", Dialect::TSql).expect("parses");
        assert!(validate_object_database(&local, None, "[dbo].[orders]").is_ok());
    }

    #[test]
    fn preview_sql_uses_top_and_escapes_brackets() {
        let provider = offline(false);
        let table = TableRef {
            schema: Some("dbo".to_string()),
            name: "we]ird".to_string(),
            kind: "table".to_string(),

            row_estimate: None,
        };
        assert_eq!(
            provider.preview_sql(&table, 25),
            "SELECT TOP (25) * FROM [dbo].[we]]ird]"
        );
    }

    #[tokio::test]
    async fn read_only_violations_are_rejected_before_connecting() {
        let provider = offline(true);
        let err = provider
            .execute(QueryRequest::new("DELETE FROM [dbo].[users]"))
            .await
            .expect_err("writes must be blocked");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));
    }

    #[tokio::test]
    async fn empty_scripts_return_an_empty_result_without_connecting() {
        let provider = offline(false);
        let result = provider
            .execute(QueryRequest::new("   \nGO\n  "))
            .await
            .expect("empty script");
        assert_eq!(result, TabularResult::empty());
    }

    #[tokio::test]
    async fn parameters_are_rejected_before_connecting() {
        let provider = offline(false);
        let err = provider
            .execute(QueryRequest::new("SELECT @P1").with_params(vec![CellValue::Int(1)]))
            .await
            .expect_err("parameters are unsupported");
        assert!(matches!(err, CoreError::Unsupported(_)));
    }

    #[tokio::test]
    async fn pre_cancelled_requests_do_not_connect() {
        let provider = offline(false);
        let token = CancellationToken::new();
        token.cancel();
        let err = provider
            .execute(QueryRequest::new("SELECT 1").with_cancel(token))
            .await
            .expect_err("cancelled before start");
        assert!(matches!(err, CoreError::Cancelled));
    }

    #[tokio::test]
    async fn disconnected_providers_fail_cleanly() {
        let provider = offline(false);
        provider.disconnect().await.expect("disconnect");
        assert!(matches!(
            provider.test_connection().await,
            Err(CoreError::Connection(_))
        ));
        assert!(matches!(
            provider.execute(QueryRequest::new("SELECT 1")).await,
            Err(CoreError::Connection(_))
        ));
    }

    #[test]
    fn row_limit_bounds_are_documented() {
        assert_eq!(DEFAULT_MAX_ROWS, 5_000);
        assert_eq!(MAX_ROWS_LIMIT, 100_000);
    }

    #[test]
    fn edit_transaction_pins_dateformat_and_readback_uses_style_121() {
        assert!(
            EDIT_SETUP_BATCH.contains("SET DATEFORMAT ymd;"),
            "edit transactions must not depend on the login language"
        );

        let target = EditTarget {
            dialect: Dialect::TSql,
            database: Some("app".to_string()),
            schema: "dbo".to_string(),
            table: "events".to_string(),
            columns: vec![
                Some(EditColumn {
                    name: "moment".to_string(),
                    sql_type: "datetime".to_string(),
                    class: ValueClass::Temporal,
                    nullable: false,
                    editable: Err("primary key columns cannot be edited".to_string()),
                    comparable: false,
                }),
                Some(EditColumn {
                    name: "start_at".to_string(),
                    sql_type: "smalldatetime".to_string(),
                    class: ValueClass::Temporal,
                    nullable: true,
                    editable: Ok(()),
                    comparable: true,
                }),
                Some(EditColumn {
                    name: "note".to_string(),
                    sql_type: "nvarchar(20)".to_string(),
                    class: ValueClass::Text,
                    nullable: true,
                    editable: Ok(()),
                    comparable: true,
                }),
            ],
            key: vec![0],
        };
        let row = RowEdit {
            key: vec![CellValue::text("2026-12-17 12:34:56")],
            cells: vec![infradeck_core::CellEdit {
                col: 2,
                old: CellValue::Null,
                new: infradeck_core::EditValue::Text(Arc::from("updated")),
            }],
        };
        let sql = build_readback_sql(&target, &row).expect("readback sql");
        assert!(
            sql.contains("WHERE [moment] = CONVERT(datetime, @P1, 121)"),
            "{sql}"
        );
        assert_eq!(
            mssql_convert_expression("smalldatetime", "@P1"),
            "CONVERT(smalldatetime, @P1, 121)"
        );
    }

    fn empty_edit_batch(read_only: bool) -> EditBatch {
        EditBatch {
            target: Arc::new(EditTarget {
                dialect: Dialect::TSql,
                database: None,
                schema: "dbo".to_string(),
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
            .apply_edits(empty_edit_batch(false))
            .await
            .expect_err("read-only providers must reject edits");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));
    }

    #[tokio::test]
    async fn read_only_batch_rejects_apply_edits_before_connecting() {
        let provider = offline(false);
        let err = provider
            .apply_edits(empty_edit_batch(true))
            .await
            .expect_err("read-only batches must be rejected");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));
    }

    #[test]
    fn rowcount_is_applied_only_to_read_only_batches_on_writable_connections() {
        assert!(should_apply_rowcount("SELECT * FROM dbo.users", false));
        assert!(should_apply_rowcount(
            "WITH recent AS (SELECT 1 AS id) SELECT * FROM recent",
            false
        ));
        assert!(should_apply_rowcount(
            "SET NOCOUNT ON; SELECT * FROM dbo.users",
            false
        ));
        assert!(should_apply_rowcount(
            "UPDATE dbo.users SET active = 0",
            true
        ));

        assert!(!should_apply_rowcount(
            "UPDATE dbo.users SET active = 0",
            false
        ));
        assert!(!should_apply_rowcount("DELETE FROM dbo.users", false));
        assert!(!should_apply_rowcount(
            "INSERT INTO dbo.users (name) VALUES ('a')",
            false
        ));
        assert!(!should_apply_rowcount(
            "SELECT 1; DELETE FROM dbo.users",
            false
        ));

        // A cap would change the total without any sign, on a read-only connection as well.
        let total = "DECLARE @total money = 0; SELECT @total += amount FROM orders; SELECT @total";
        assert!(!should_apply_rowcount(total, false));
        assert!(!should_apply_rowcount(total, true));
    }

    #[test]
    fn explain_batch_sequence_matches_estimated_and_actual_modes() {
        let estimated = explain_batches("SELECT 1", ExplainMode::Estimated);
        let estimated: Vec<(ExplainBatchRole, &str)> = estimated
            .iter()
            .map(|batch| (batch.role, batch.sql.as_str()))
            .collect();
        assert_eq!(
            estimated,
            vec![
                (ExplainBatchRole::Setup, "SET SHOWPLAN_XML ON"),
                (ExplainBatchRole::Statement, "SELECT 1"),
            ]
        );

        let actual = explain_batches("UPDATE dbo.users SET active = 0", ExplainMode::Actual);
        let actual: Vec<(ExplainBatchRole, &str)> = actual
            .iter()
            .map(|batch| (batch.role, batch.sql.as_str()))
            .collect();
        assert_eq!(
            actual,
            vec![
                (ExplainBatchRole::Setup, "SET XACT_ABORT ON; BEGIN TRAN;"),
                (ExplainBatchRole::Setup, "SET STATISTICS XML ON"),
                (
                    ExplainBatchRole::Statement,
                    "SET NOCOUNT ON;\nUPDATE dbo.users SET active = 0"
                ),
                (
                    ExplainBatchRole::Teardown,
                    "IF @@TRANCOUNT > 0 ROLLBACK TRAN"
                ),
            ]
        );
    }

    #[test]
    fn showplan_metadata_requires_one_exact_column() {
        let xml_type = tiberius::ColumnType::Xml;
        assert!(is_showplan_metadata(&[tiberius::Column::new(
            "Microsoft SQL Server 2005 XML Showplan".to_string(),
            xml_type,
        )]));
        assert!(!is_showplan_metadata(&[]));
        assert!(!is_showplan_metadata(&[
            tiberius::Column::new(
                "Microsoft SQL Server 2005 XML Showplan".to_string(),
                xml_type,
            ),
            tiberius::Column::new("extra".to_string(), tiberius::ColumnType::Int4),
        ]));
        assert!(!is_showplan_metadata(&[tiberius::Column::new(
            "plan".to_string(),
            xml_type,
        )]));
    }

    #[test]
    fn showplan_permission_error_262_is_formatted_for_users() {
        let formatted = explain_error_for_code(262, "SHOWPLAN permission denied in database 'app'")
            .expect("error 262 must map to a friendly message");
        assert!(formatted.contains("SHOWPLAN permission"), "{formatted}");
        assert!(
            formatted.contains("SHOWPLAN permission denied in database 'app'"),
            "{formatted}"
        );
        assert!(explain_error_for_code(208, "Invalid object name").is_none());
    }

    #[test]
    fn sql_admin_capability_exposes_mssql_object_kinds() {
        let provider = Arc::new(offline(false));
        let admin = provider
            .clone()
            .as_sql_admin()
            .expect("mssql must expose sql admin");
        assert_eq!(
            admin.admin_object_kinds(),
            &[
                AdminObjectKind::ServerPrincipals,
                AdminObjectKind::LinkedServers,
                AdminObjectKind::DatabasePrincipals,
            ]
        );
    }

    #[tokio::test]
    async fn apply_role_change_is_unsupported_for_mssql() {
        let provider = offline(false);
        let change = infradeck_core::RoleChange {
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
            .expect_err("mssql role changes are inspect-only");
        assert!(matches!(err, CoreError::Unsupported(_)), "{err:?}");
    }

    #[tokio::test]
    async fn explain_guard_failures_are_rejected_before_connecting() {
        let provider = offline(false);
        let empty = provider
            .explain(ExplainRequest::new("  \n", ExplainMode::Estimated))
            .await
            .expect_err("empty SQL must be rejected");
        assert!(matches!(empty, CoreError::Query(_)), "{empty:?}");

        let leading = provider
            .explain(ExplainRequest::new(
                "/* lead */ EXPLAIN SELECT 1",
                ExplainMode::Estimated,
            ))
            .await
            .expect_err("leading EXPLAIN must be rejected");
        assert!(matches!(leading, CoreError::Query(_)), "{leading:?}");

        let read_only = offline(true);
        let dml = read_only
            .explain(ExplainRequest::new(
                "DELETE FROM [dbo].[users]",
                ExplainMode::Actual,
            ))
            .await
            .expect_err("actual DML must be rejected on a read-only provider");
        assert!(matches!(dml, CoreError::ReadOnlyViolation(_)), "{dml:?}");

        let go = provider
            .explain(ExplainRequest::new(
                "SELECT 1\nGO\nSELECT 2",
                ExplainMode::Estimated,
            ))
            .await
            .expect_err("GO batch separator must be rejected");
        assert!(matches!(go, CoreError::Query(_)), "{go:?}");

        let showplan = provider
            .explain(ExplainRequest::new(
                "SET SHOWPLAN_XML OFF",
                ExplainMode::Estimated,
            ))
            .await
            .expect_err("SHOWPLAN token must be rejected");
        assert!(matches!(showplan, CoreError::Query(_)), "{showplan:?}");
    }

    #[test]
    fn default_database_open_error_appends_hint_only_when_database_is_omitted() {
        let make_open_err = || {
            CoreError::Auth(
                "SQL Server authentication failed: Cannot open database \"master\" requested by the login."
                    .to_string(),
            )
        };
        let hinted = annotate_default_database_error(make_open_err(), false);
        assert!(hinted.to_string().contains("Database field"), "{hinted}");

        let explicit = annotate_default_database_error(make_open_err(), true);
        assert!(
            !explicit.to_string().contains("Database field"),
            "{explicit}"
        );

        let bad_pass =
            CoreError::Auth("SQL Server authentication failed: Login failed for user 'sa'.".into());
        let unchanged = annotate_default_database_error(bad_pass, false);
        assert!(
            !unchanged.to_string().contains("Database field"),
            "{unchanged}"
        );
    }

    fn int_rows(set: &TabularResult) -> Vec<CellValue> {
        set.rows.iter().map(|row| row[0].clone()).collect()
    }

    fn named_columns(names: &[&str]) -> Vec<ColumnMeta> {
        names
            .iter()
            .map(|name| ColumnMeta {
                name: name.to_string(),
                type_name: None,
                nullable: None,
            })
            .collect()
    }

    #[test]
    fn result_sets_keep_their_order_and_have_their_own_row_limit() {
        let mut sets = ResultSets::new(2);
        sets.start(named_columns(&["a"]));
        for value in 1..=3 {
            sets.push(|| vec![CellValue::Int(value)]);
        }
        sets.start(Vec::new());
        sets.push(|| unreachable!("a set without columns has no rows to keep"));
        sets.start(named_columns(&["b"]));
        for value in 4..=5 {
            sets.push(|| vec![CellValue::Int(value)]);
        }

        let first = sets.finish();
        assert_eq!(first.columns[0].name, "a");
        assert_eq!(int_rows(&first), [CellValue::Int(1), CellValue::Int(2)]);
        assert!(first.truncated);
        let [second] = first.more_results.as_slice() else {
            panic!("expected one more result: {:?}", first.more_results);
        };
        assert_eq!(second.columns[0].name, "b");
        assert_eq!(int_rows(second), [CellValue::Int(4), CellValue::Int(5)]);
        assert!(!second.truncated, "both rows of the second set were kept");
    }

    #[test]
    fn result_sets_over_the_limit_replace_the_oldest_and_are_counted() {
        let mut sets = ResultSets::new(10);
        for number in 1..=MAX_RESULT_SETS as i64 + 3 {
            sets.start(named_columns(&["n"]));
            sets.push(|| vec![CellValue::Int(number)]);
        }

        let first = sets.finish();
        assert_eq!(first.dropped_results, 3);
        assert_eq!(int_rows(&first), [CellValue::Int(4)]);
        assert_eq!(first.more_results.len(), MAX_RESULT_SETS - 1);
        let last = first.more_results.last().expect("last set");
        assert_eq!(int_rows(last), [CellValue::Int(MAX_RESULT_SETS as i64 + 3)]);
        // Every set that is shown has all its rows, so none may claim that a row limit cut it.
        assert!(!first.truncated && first.more_results.iter().all(|set| !set.truncated));
    }

    #[test]
    fn requests_without_result_sets_are_empty() {
        assert_eq!(ResultSets::new(10).finish(), TabularResult::empty());
    }

    #[test]
    fn several_result_sets_are_never_editable() {
        let mut result = TabularResult::new(named_columns(&["a"]), Vec::new());
        result.more_results = vec![result.clone(), result.clone()];
        mark_sets_not_editable(&mut result);
        let expected = Editability::Unavailable(SEVERAL_SETS_REASON.to_string());
        assert_eq!(result.editability, expected);
        for set in &result.more_results {
            assert_eq!(set.editability, expected);
        }
    }

    #[test]
    fn session_state_finds_open_transactions_and_xact_abort() {
        let state = SessionState::new(Some(0), Some(5_496), Some("app".to_string()));
        assert_eq!(
            state,
            SessionState {
                needs_own_connection: false,
                xact_abort: false,
                database: Some("app".to_string()),
            }
        );
        assert!(SessionState::new(Some(0), Some(5_496 | 16_384), None).xact_abort);
        assert!(SessionState::new(Some(1), Some(0), None).needs_own_connection);
        assert!(SessionState::new(Some(3), Some(0), None).needs_own_connection);
        assert!(
            SessionState::new(None, None, None).needs_own_connection,
            "an unknown state must not be treated as free of transactions"
        );
        assert!(
            SessionState::new(Some(0), Some(5_496 | 2), None).needs_own_connection,
            "the next statement opens a transaction"
        );
    }

    #[test]
    fn read_only_scripts_roll_back_and_restore_xact_abort() {
        assert_eq!(
            read_only_script("SELECT 1 -- note"),
            "SET XACT_ABORT ON;\nBEGIN TRAN;\nSELECT 1 -- note"
        );
        for (xact_abort, setting) in [(true, "ON"), (false, "OFF")] {
            assert_eq!(
                read_only_cleanup(xact_abort),
                format!("IF @@TRANCOUNT > 0 ROLLBACK TRAN;\nSET XACT_ABORT {setting};")
            );
        }
    }

    #[test]
    fn rowcount_caps_ask_for_one_row_more_than_the_limit() {
        let cap = |batch, max_rows| rowcount_cap(UserRowcount::Known(0), batch, false, max_rows);
        assert_eq!(cap("SELECT 1", 500).map(|cap| cap.limit), Some(501));
        assert_eq!(
            cap("SELECT 1", usize::MAX).map(|cap| cap.limit),
            Some(MAX_ROWS_LIMIT as u64 + 1)
        );
        assert_eq!(cap("SELECT 1", 0), None);
        assert_eq!(cap("DELETE FROM t", 500), None);
        assert_eq!(
            rowcount_cap(UserRowcount::Known(10), "SELECT 1", true, 500),
            None
        );
    }

    #[tokio::test]
    async fn a_ready_cancellation_wins_over_ready_work() {
        let token = CancellationToken::new();
        let done = std::future::ready(1);
        assert!(matches!(unless_cancelled(Some(&token), done).await, Ok(1)));
        assert!(matches!(unless_cancelled(None, async { 2 }).await, Ok(2)));
        token.cancel();
        for _ in 0..100 {
            let outcome = unless_cancelled(Some(&token), std::future::ready(1)).await;
            assert!(matches!(outcome, Err(CoreError::Cancelled)));
        }
    }

    /// Generous deadline for steps that must not wait for anything.
    const SOON: Duration = Duration::from_secs(30);

    fn provider_for(server: &FakeServer) -> Arc<MssqlProvider> {
        Arc::new(MssqlProvider::from_parts(
            Uuid::new_v4(),
            false,
            server.config(),
            None,
        ))
    }

    /// Answer to [`SESSION_STATE_QUERY`].
    fn state_reply(transactions: i32, options: i32) -> Reply {
        let row = vec![
            Cell::Int(transactions),
            Cell::Int(options),
            Cell::Text("used_db"),
        ];
        Reply::Sets(vec![("state", vec![row])])
    }

    /// Runs `request` in the background until it waits for something.
    async fn start(
        provider: &Arc<MssqlProvider>,
        request: QueryRequest,
    ) -> tokio::task::JoinHandle<CoreResult<TabularResult>> {
        let provider = provider.clone();
        let running = tokio::spawn(async move { provider.execute(request).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        running
    }

    async fn finish(
        running: tokio::task::JoinHandle<CoreResult<TabularResult>>,
    ) -> CoreResult<TabularResult> {
        tokio::time::timeout(SOON, running)
            .await
            .expect("the request must end")
            .expect("the request must not panic")
    }

    #[tokio::test]
    async fn waiting_for_the_client_can_be_cancelled() {
        let server = FakeServer::start(|_, _| Reply::empty());
        let provider = provider_for(&server);
        let held = provider.client.lock().await;
        let token = CancellationToken::new();
        let request = QueryRequest::new("DELETE FROM t").with_cancel(token.clone());
        let running = start(&provider, request).await;
        assert!(!running.is_finished());

        token.cancel();
        let outcome = finish(running).await;
        drop(held);
        assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");
        assert!(server.logins().is_empty(), "nothing may reach the server");
    }

    #[tokio::test]
    async fn cancel_wins_when_the_client_becomes_free_at_the_same_time() {
        let server = FakeServer::start(|_, _| Reply::empty());
        let provider = provider_for(&server);
        let held = provider.client.lock().await;
        let token = CancellationToken::new();
        let request = QueryRequest::new("DELETE FROM t").with_cancel(token.clone());
        let running = start(&provider, request).await;

        drop(held);
        token.cancel();
        let outcome = finish(running).await;
        assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");
        assert!(server.logins().is_empty(), "nothing may reach the server");
    }

    #[tokio::test]
    async fn connecting_can_be_cancelled() {
        // The connection is accepted by the operating system, but nobody answers the login.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut config = FakeServer::start(|_, _| Reply::empty()).config();
        config.port(listener.local_addr().expect("address").port());
        let provider = Arc::new(MssqlProvider::from_parts(
            Uuid::new_v4(),
            false,
            config,
            None,
        ));
        let token = CancellationToken::new();
        let request = QueryRequest::new("DELETE FROM t").with_cancel(token.clone());
        let running = start(&provider, request).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!running.is_finished());

        token.cancel();
        let outcome = tokio::time::timeout(Duration::from_secs(5), running)
            .await
            .expect("cancelling must not wait for the connection")
            .expect("the request must not panic");
        assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");
        assert!(provider.client.lock().await.is_none());
    }

    #[tokio::test]
    async fn a_batch_after_the_cancellation_is_not_sent() {
        let token = CancellationToken::new();
        let cancel = token.clone();
        let server = FakeServer::start(move |_, _| {
            cancel.cancel();
            Reply::empty()
        });
        let provider = provider_for(&server);
        let script = "UPDATE t SET a = 1\nGO\nUPDATE t SET a = 2";
        let outcome = provider
            .execute(QueryRequest::new(script).with_cancel(token))
            .await;
        // "Cancelled" alone would hide that the first batch ran.
        assert!(
            matches!(outcome, Err(CoreError::CommitUnknown(_))),
            "{outcome:?}"
        );
        assert_eq!(
            server.batches(),
            [(0, "UPDATE t SET a = 1".to_string())],
            "the second batch must stay unsent"
        );
    }

    #[tokio::test]
    async fn cancelling_a_running_batch_drops_the_connection() {
        let server = FakeServer::start(|_, batch| match batch {
            "SELECT * FROM big" => Reply::Hang,
            _ => Reply::ints("n", &[1]),
        });
        let provider = provider_for(&server);
        let outcome = stop(&server, &provider, "SELECT * FROM big").await;
        assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");

        let next = provider.execute(QueryRequest::new("DELETE FROM t")).await;
        assert_eq!(int_rows(&next.expect("next request")), [CellValue::Int(1)]);
        assert_eq!(server.batches_on(1), ["DELETE FROM t"]);
    }

    /// Runs `sql`, which gets no answer, and stops it once it has reached the server.
    async fn stop(
        server: &FakeServer,
        provider: &Arc<MssqlProvider>,
        sql: &str,
    ) -> CoreResult<TabularResult> {
        let token = CancellationToken::new();
        let running = start(provider, QueryRequest::new(sql).with_cancel(token.clone())).await;
        while !server.batches().iter().any(|(_, batch)| batch == sql) && !running.is_finished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        token.cancel();
        finish(running).await
    }

    #[tokio::test]
    async fn a_stopped_batch_that_writes_has_an_unknown_outcome() {
        let server = FakeServer::start(|_, _| Reply::Hang);
        let provider = provider_for(&server);
        let stopped = stop(&server, &provider, "UPDATE t SET a = 1").await;
        assert!(
            matches!(&stopped, Err(CoreError::CommitUnknown(reason)) if reason.contains("stopped")),
            "{stopped:?}"
        );

        let limited = QueryRequest {
            timeout: Some(Duration::from_millis(50)),
            ..QueryRequest::new("DELETE FROM t")
        };
        let late = provider.execute(limited.clone()).await;
        assert!(
            matches!(&late, Err(CoreError::CommitUnknown(reason)) if reason.contains("timed out")),
            "{late:?}"
        );
        let read = QueryRequest {
            sql: "SELECT 1".to_string(),
            ..limited
        };
        let late = provider.execute(read).await;
        assert!(matches!(late, Err(CoreError::Timeout)), "{late:?}");

        let lost = unconfirmed_writes(CoreError::Connection("reset by peer".to_string()));
        assert!(
            matches!(&lost, CoreError::CommitUnknown(reason) if reason.contains("reset by peer")),
            "{lost:?}"
        );
        let refused = unconfirmed_writes(CoreError::Query("no such table".to_string()));
        assert!(matches!(refused, CoreError::Query(_)), "{refused:?}");
    }

    /// A server that keeps one open transaction per connection and never answers `HANGING`.
    fn transactional_server() -> FakeServer {
        let open = std::sync::Mutex::new(HashSet::new());
        FakeServer::start(move |connection, batch| {
            let mut open = open.lock().expect("transactions");
            match batch {
                HANGING => return Reply::Hang,
                SESSION_STATE_QUERY => {
                    return state_reply(i32::from(open.contains(&connection)), 0);
                }
                "BEGIN TRAN" | "EXEC begin_work" => {
                    open.insert(connection);
                }
                "COMMIT" | "ROLLBACK" => {
                    open.remove(&connection);
                }
                "UPDATE t SET deadlock = 1" => {
                    open.remove(&connection);
                    return Reply::Error(Vec::new(), "deadlock victim");
                }
                _ => {}
            }
            Reply::empty()
        })
    }

    const HANGING: &str = "SELECT * FROM big";

    /// The error message of `sql`, which must not run.
    async fn refused(provider: &MssqlProvider, sql: &str) -> String {
        match provider.execute(QueryRequest::new(sql)).await {
            Err(CoreError::Query(message)) => message,
            other => panic!("`{sql}` must be refused, got {other:?}"),
        }
    }

    async fn run(provider: &MssqlProvider, sql: &str) -> TabularResult {
        provider
            .execute(QueryRequest::new(sql))
            .await
            .unwrap_or_else(|err| panic!("`{sql}` must run, got {err}"))
    }

    #[tokio::test]
    async fn stopping_a_statement_never_turns_a_transaction_into_autocommit() {
        for begin in ["BEGIN TRAN", "EXEC begin_work"] {
            let server = transactional_server();
            let provider = provider_for(&server);
            run(&provider, begin).await;
            run(&provider, "DELETE FROM t").await;
            let stopped = stop(&server, &provider, HANGING).await;
            assert!(matches!(stopped, Err(CoreError::Cancelled)), "{stopped:?}");

            for _ in 0..2 {
                let message = refused(&provider, "DELETE FROM u").await;
                assert!(message.contains("rolled back"), "{message}");
            }
            assert_eq!(server.logins().len(), 1, "nothing reaches a new session");
            // Something Infradeck runs by itself must not use up the message or lift the block.
            let own = QueryRequest::new("SELECT 1").with_read_only(true);
            provider.execute(own).await.expect("read-only request");
            refused(&provider, "DELETE FROM u").await;

            run(&provider, "SELECT 1").await;
            run(&provider, "ROLLBACK").await;
            run(&provider, "DELETE FROM u").await;
            assert_eq!(
                server.batches_on(1).last().expect("batch"),
                "DELETE FROM u",
                "`ROLLBACK` ends the block and is not sent itself"
            );
        }
    }

    #[tokio::test]
    async fn every_way_to_lose_the_session_is_noticed() {
        let server = transactional_server();
        let provider = provider_for(&server);
        run(&provider, "BEGIN TRAN").await;
        *provider.client.lock().await = None;
        refused(&provider, "DELETE FROM t").await;
        assert!(
            refused(&provider, "COMMIT")
                .await
                .contains("nothing was committed")
        );

        // The caller goes away without pressing Stop.
        run(&provider, "BEGIN TRAN").await;
        let running = start(&provider, QueryRequest::new(HANGING)).await;
        while server
            .batches_on(1)
            .last()
            .is_none_or(|last| last != HANGING)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        running.abort();
        assert!(running.await.expect_err("aborted").is_cancelled());
        refused(&provider, "DELETE FROM t").await;
        run(&provider, "ROLLBACK").await;

        // A transaction that ended before leaves nothing to lose.
        for end in ["COMMIT", "UPDATE t SET deadlock = 1"] {
            run(&provider, "BEGIN TRAN").await;
            let _ = provider.execute(QueryRequest::new(end)).await;
            *provider.client.lock().await = None;
            run(&provider, "DELETE FROM t").await;
        }
    }

    #[tokio::test]
    async fn a_reset_session_is_reported_once() {
        let server = transactional_server();
        let provider = provider_for(&server);
        run(&provider, "USE warehouse").await;
        let _ = stop(&server, &provider, HANGING).await;
        let message = refused(&provider, "DELETE FROM t").await;
        assert!(message.contains("USE"), "{message}");
        assert_eq!(server.logins().len(), 1);
        run(&provider, "DELETE FROM t").await;
    }

    #[tokio::test]
    async fn results_are_not_editable_while_a_transaction_is_open() {
        let server = transactional_server();
        let provider = provider_for(&server);
        run(&provider, "BEGIN TRAN").await;
        let select = QueryRequest::new("SELECT * FROM t").with_resolve_edit_target(true);
        let result = provider.execute(select.clone()).await.expect("select");
        let reason = Editability::Unavailable(TRANSACTION_REASON.to_string());
        assert_eq!(result.editability, reason);

        run(&provider, "COMMIT").await;
        let result = provider.execute(select).await.expect("select");
        assert_ne!(result.editability, reason);
    }

    #[tokio::test]
    async fn the_session_state_is_only_read_when_a_transaction_may_have_changed() {
        let server = transactional_server();
        let provider = provider_for(&server);
        // `@@ROWCOUNT` has to be the number of deleted rows, not of rows Infradeck asked for.
        let script = ["BEGIN TRAN", "DELETE FROM t", "SELECT @@ROWCOUNT"];
        for sql in script {
            let request = QueryRequest::new(sql)
                .with_max_rows(500)
                .with_resolve_edit_target(true);
            provider.execute(request).await.expect("statement");
        }
        assert_eq!(
            server.batches_on(0),
            [script[0], SESSION_STATE_QUERY, script[1], script[2]]
        );
    }

    #[tokio::test]
    async fn a_chunked_delete_leaves_later_reads_capped() {
        let server = FakeServer::start(|_, _| Reply::empty());
        let provider = provider_for(&server);
        let delete = "SET ROWCOUNT 1000\nWHILE 1 = 1\nBEGIN\n  DELETE FROM log\n  \
                      IF @@ROWCOUNT = 0 BREAK\nEND\nSET ROWCOUNT 0";
        for sql in [delete, "SELECT * FROM big"] {
            let request = QueryRequest::new(sql).with_max_rows(500);
            provider.execute(request).await.expect("statement");
        }
        assert_eq!(
            server.batches_on(0),
            [
                delete,
                "SET ROWCOUNT 501",
                "SELECT * FROM big",
                "SET ROWCOUNT 0"
            ]
        );
    }

    #[tokio::test]
    async fn every_result_set_of_every_batch_is_returned_in_order() {
        let server = FakeServer::start(|_, batch| match batch {
            "EXEC two_sets" => Reply::Sets(vec![int_set("a", &[1, 2, 3]), int_set("b", &[])]),
            "EXEC no_set" => Reply::empty(),
            "EXEC one_set" => Reply::ints("c", &[4]),
            SESSION_STATE_QUERY => state_reply(0, 0),
            other => panic!("unexpected batch {other:?}"),
        });
        let provider = provider_for(&server);
        let script = "EXEC two_sets\nGO\nEXEC no_set\nGO\nEXEC one_set";
        let request = QueryRequest::new(script)
            .with_max_rows(2)
            .with_resolve_edit_target(true);
        let first = provider.execute(request).await.expect("script");

        assert_eq!(first.columns[0].name, "a");
        assert_eq!(int_rows(&first), [CellValue::Int(1), CellValue::Int(2)]);
        assert!(first.truncated);
        let names: Vec<&str> = first
            .more_results
            .iter()
            .map(|set| set.columns[0].name.as_str())
            .collect();
        assert_eq!(names, ["b", "c"]);
        assert!(first.more_results[0].rows.is_empty());
        assert_eq!(int_rows(&first.more_results[1]), [CellValue::Int(4)]);
        assert_eq!(
            first.editability,
            Editability::Unavailable(SEVERAL_SETS_REASON.to_string())
        );
        let batches = server.batches_on(0);
        assert_eq!(batches.len(), 4, "no edit metadata is looked up");
        assert_eq!(batches[3], SESSION_STATE_QUERY);
    }

    #[tokio::test]
    async fn a_failing_batch_ends_the_request_with_its_error() {
        let server = FakeServer::start(|_, batch| match batch {
            "EXEC fails" => Reply::Error(vec![int_set("b", &[2])], "it broke"),
            SESSION_STATE_QUERY => state_reply(0, 0),
            _ => Reply::ints("a", &[1]),
        });
        let provider = provider_for(&server);
        let script = "EXEC works\nGO\nEXEC fails\nGO\nEXEC never";
        let err = provider
            .execute(QueryRequest::new(script))
            .await
            .expect_err("the second batch fails");
        let message = err.to_string();
        assert!(message.contains("it broke"), "{message}");
        assert!(
            message.ends_with("The batches after the next GO were not run."),
            "{message}"
        );
        assert_eq!(
            server.batches_on(0),
            ["EXEC works", "EXEC fails", SESSION_STATE_QUERY]
        );

        provider
            .execute(QueryRequest::new("EXEC works"))
            .await
            .expect("the connection stays usable");
        assert_eq!(server.logins().len(), 1);
    }

    #[tokio::test]
    async fn a_failing_batch_says_what_the_user_cannot_see() {
        const OTHERS: &str = ". Other statements of the script, before or after this one, may have \
                              run and may be committed.";
        let others_and_rows = format!("{OTHERS} Rows that arrived before the error are not shown.");
        for (sql, read_only, notes) in [
            (
                "SELECT * FROM orders; DELETE FROM queue; SELECT * FROM custmers",
                false,
                others_and_rows.as_str(),
            ),
            ("DELETE FROM queue SELECT * FROM custmers", false, OTHERS),
            // SQL Server goes on after many errors.
            ("SELECT * FROM custmers; DELETE FROM queue", false, OTHERS),
            ("EXEC copy_custmers", false, OTHERS),
            ("dbo.copy_custmers", false, OTHERS),
            (
                "SELECT * FROM orders SELECT * FROM custmers",
                true,
                ". Rows that arrived before the error are not shown.",
            ),
            ("DELETE FROM custmers", false, ""),
            (
                "CREATE PROC p AS DELETE FROM t; SELECT * FROM custmers",
                false,
                "",
            ),
        ] {
            let server = FakeServer::start(|_, batch| match batch {
                SESSION_STATE_QUERY => state_reply(0, 0),
                _ if batch.contains("FROM orders") => {
                    Reply::Error(vec![int_set("a", &[1]), int_set("b", &[])], "it broke")
                }
                _ if batch.contains("custmers") => Reply::Error(Vec::new(), "it broke"),
                _ => Reply::empty(),
            });
            let err = provider_for(&server)
                .execute(QueryRequest::new(sql).with_read_only(read_only))
                .await
                .expect_err("the batch fails");
            assert_eq!(
                err.to_string(),
                format!("query error: it broke (SQL Server error 50000){notes}"),
                "{sql}"
            );
        }
    }

    #[test]
    fn lost_work_is_noted_on_every_server_error() {
        let batches = ["DELETE FROM a".to_string(), "SELECT 1".to_string()];
        let mut auth = CoreError::Auth("denied".to_string());
        note_lost_work(&mut auth, &batches, 1, false);
        assert!(matches!(auth, CoreError::Auth(_)), "{auth:?}");
        assert!(
            auth.to_string().contains("denied. Other statements"),
            "{auth}"
        );
        let mut cancelled = CoreError::Cancelled;
        note_lost_work(&mut cancelled, &batches, 1, true);
        assert!(matches!(cancelled, CoreError::Cancelled));

        // Nothing but the failed `DELETE` was sent.
        let mut first = CoreError::Query("broke".to_string());
        note_lost_work(&mut first, &batches, 0, false);
        assert_eq!(
            first.to_string(),
            "query error: broke. The batches after the next GO were not run."
        );
        let read_only = ["SELECT 1".to_string(), "SELECT 2".to_string()];
        let mut err = CoreError::Query("broke".to_string());
        note_lost_work(&mut err, &read_only, 1, false);
        assert_eq!(err.to_string(), "query error: broke");
    }

    #[tokio::test]
    async fn read_only_requests_leave_an_open_transaction_alone() {
        for fails in [false, true] {
            let server = FakeServer::start(move |_, batch| match batch {
                SESSION_STATE_QUERY => state_reply(1, 0),
                _ if fails && batch.contains("SELECT 7") => Reply::Error(Vec::new(), "it broke"),
                _ if batch.contains("SELECT 7") => Reply::ints("n", &[7]),
                _ => Reply::empty(),
            });
            let provider = provider_for(&server);
            provider
                .execute(QueryRequest::new("BEGIN TRAN; UPDATE t SET a = 1"))
                .await
                .expect("user transaction");
            let outcome = provider
                .execute(QueryRequest::new("SELECT 7").with_read_only(true))
                .await;
            assert_eq!(outcome.is_err(), fails, "{outcome:?}");

            assert_eq!(
                server.batches_on(0),
                [
                    "BEGIN TRAN; UPDATE t SET a = 1",
                    SESSION_STATE_QUERY,
                    SESSION_STATE_QUERY
                ],
                "the user's session may only be asked for its state"
            );
            assert_eq!(server.logins(), ["profile_db", "used_db"]);
            assert!(server.batches_on(1).contains(&read_only_script("SELECT 7")));

            provider
                .execute(QueryRequest::new("COMMIT"))
                .await
                .expect("commit");
            assert_eq!(
                server.batches_on(0)[3..],
                ["COMMIT", SESSION_STATE_QUERY],
                "the transaction is still the user's"
            );
        }
    }

    #[tokio::test]
    async fn read_only_requests_restore_the_session_without_a_transaction() {
        for (options, setting) in [(0, "OFF"), (XACT_ABORT_OPTION, "ON")] {
            for fails in [false, true] {
                let server = FakeServer::start(move |_, batch| match batch {
                    SESSION_STATE_QUERY => state_reply(0, options),
                    _ if fails && batch.contains("SELECT 7") => {
                        Reply::Error(Vec::new(), "it broke")
                    }
                    _ => Reply::empty(),
                });
                let provider = provider_for(&server);
                let request = QueryRequest::new("SELECT 7")
                    .with_read_only(true)
                    .with_max_rows(500);
                let outcome = provider.execute(request).await;
                assert_eq!(outcome.is_err(), fails, "{outcome:?}");

                assert_eq!(server.logins().len(), 1);
                let xact_abort = read_only_cleanup(options != 0);
                let expected = [
                    SESSION_STATE_QUERY,
                    "SET ROWCOUNT 501",
                    &read_only_script("SELECT 7"),
                    "SET ROWCOUNT 0",
                    // Its own request, because `SELECT 7 RETURN` skips the rest of a batch.
                    &xact_abort,
                ];
                assert_eq!(server.batches_on(0), expected);
                assert!(xact_abort.ends_with(&format!("SET XACT_ABORT {setting};")));
            }
        }
    }

    #[tokio::test]
    async fn a_session_that_cannot_be_cleaned_up_is_not_used_again() {
        let server = FakeServer::start(|_, batch| match batch {
            SESSION_STATE_QUERY => state_reply(0, 0),
            _ if batch.contains("ROLLBACK TRAN") => Reply::Error(Vec::new(), "it broke"),
            _ => Reply::empty(),
        });
        let provider = provider_for(&server);
        let request = QueryRequest::new("SELECT 7").with_read_only(true);
        assert!(provider.execute(request).await.is_err());
        assert!(provider.client.lock().await.is_none());
    }

    #[tokio::test]
    async fn a_request_cancelled_while_the_state_is_read_keeps_the_connection() {
        let token = CancellationToken::new();
        let cancel = token.clone();
        let server = FakeServer::start(move |_, _| {
            cancel.cancel();
            state_reply(0, 0)
        });
        let provider = provider_for(&server);
        let request = QueryRequest::new("SELECT 7")
            .with_read_only(true)
            .with_cancel(token);
        let outcome = provider.execute(request).await;
        assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");
        assert_eq!(server.batches_on(0), [SESSION_STATE_QUERY]);
        assert!(provider.client.lock().await.is_some());
    }

    #[tokio::test]
    async fn quoted_text_behind_go_never_becomes_a_statement() {
        for sql in [
            "SELECT 1\nGO '\nCOMMIT; DELETE FROM t --'",
            "SELECT 1\nGO /*\nCOMMIT; DELETE FROM t;\n--*/",
        ] {
            let server = FakeServer::start(|_, _| Reply::empty());
            let provider = MssqlProvider::from_parts(Uuid::new_v4(), true, server.config(), None);
            provider
                .execute(QueryRequest::new(sql).with_max_rows(500))
                .await
                .expect("the guard sees one harmless batch");
            assert_eq!(
                server.batches_on(0),
                [
                    "SET ROWCOUNT 501",
                    &read_only_script(sql),
                    "SET ROWCOUNT 0",
                    &read_only_cleanup(false)
                ],
                "the server has to get that batch and nothing else"
            );
        }
    }

    #[tokio::test]
    async fn defining_a_module_keeps_infradecks_row_limit() {
        let server = FakeServer::start(|_, _| Reply::empty());
        let provider = provider_for(&server);
        let module = "CREATE PROCEDURE p AS SET ROWCOUNT 100; DELETE FROM log; SET ROWCOUNT 0;";
        for sql in [module, "SELECT * FROM big"] {
            provider
                .execute(QueryRequest::new(sql).with_max_rows(500))
                .await
                .expect("statement");
        }
        assert_eq!(
            server.batches_on(0),
            [
                module,
                "SET ROWCOUNT 501",
                "SELECT * FROM big",
                "SET ROWCOUNT 0"
            ]
        );
    }

    #[tokio::test]
    async fn the_users_rowcount_does_not_cut_catalog_queries() {
        let server = FakeServer::start(|_, _| Reply::empty());
        let provider = provider_for(&server);
        let routine = RoutineRef {
            schema: None,
            name: "p".to_string(),
            kind: infradeck_core::RoutineKind::Procedure,
            arguments: None,
            return_type: None,
        };
        provider.list_databases().await.expect("databases");
        provider
            .execute(QueryRequest::new("SET ROWCOUNT 10"))
            .await
            .expect("set");
        provider.list_databases().await.expect("databases");
        provider.list_tables(None).await.expect("tables");
        provider
            .admin_query(metadata::LIST_LINKED_SERVERS, &[])
            .await
            .expect("linked servers");
        // The fake catalog knows no objects; only the connection that was asked matters here.
        let _ = provider.describe_object("t").await;
        let _ = provider.get_routine_definition(&routine).await;
        let _ = provider.load_diagram(DiagramScope::Database).await;
        assert_eq!(
            server.batches_on(0),
            [metadata::LIST_DATABASES, "SET ROWCOUNT 10"],
            "the limited session is not asked"
        );
        let others: Vec<String> = (1..=6).flat_map(|index| server.batches_on(index)).collect();
        assert_eq!(
            others,
            [
                metadata::LIST_DATABASES,
                metadata::LIST_TABLES,
                metadata::LIST_LINKED_SERVERS,
                metadata::RESOLVE_OBJECT,
                metadata::ROUTINE_DEFINITION,
                metadata::DIAGRAM_TABLES_DATABASE,
            ]
        );

        provider
            .execute(QueryRequest::new("SET ROWCOUNT 0"))
            .await
            .expect("reset");
        provider.list_databases().await.expect("databases");
        assert_eq!(
            server.batches_on(0)[2..],
            ["SET ROWCOUNT 0", metadata::LIST_DATABASES],
            "the shared session is used again"
        );
    }

    #[tokio::test]
    async fn catalog_queries_do_not_wait_for_a_long_batch() {
        let server = FakeServer::start(|_, _| Reply::empty());
        let provider = provider_for(&server);
        let held = provider.client.lock().await;
        let patience = Duration::from_millis(10);
        assert!(provider.shared_for_catalog(patience).await.is_none());
        provider
            .admin_query(metadata::LIST_LINKED_SERVERS, &[])
            .await
            .expect("linked servers");
        drop(held);
        assert!(provider.shared_for_catalog(patience).await.is_some());
        assert_eq!(server.logins().len(), 1);
    }

    #[tokio::test]
    async fn results_are_not_editable_while_the_users_rowcount_cuts_the_catalog() {
        let server = FakeServer::start(|_, _| Reply::ints("id", &[1]));
        let provider = provider_for(&server);
        let select = || QueryRequest::new("SELECT * FROM t").with_resolve_edit_target(true);
        provider
            .execute(QueryRequest::new("SET ROWCOUNT 10"))
            .await
            .expect("set");
        let limited = provider.execute(select()).await.expect("select");
        assert_eq!(
            limited.editability,
            Editability::Unavailable(ROWCOUNT_REASON.to_string())
        );
        assert_eq!(server.batches_on(0), ["SET ROWCOUNT 10", "SELECT * FROM t"]);
        assert_eq!(server.logins().len(), 1);

        provider
            .execute(QueryRequest::new("SET ROWCOUNT 0"))
            .await
            .expect("reset");
        provider.execute(select()).await.expect("select");
        assert!(
            server
                .batches_on(0)
                .contains(&metadata::EDIT_RESULT_COLUMNS.to_string())
        );
    }

    #[tokio::test]
    async fn the_users_rowcount_survives_infradecks_row_limit() {
        let server = FakeServer::start(|_, _| Reply::empty());
        let provider = provider_for(&server);
        for sql in [
            "SET ROWCOUNT 10",
            "SELECT 1",
            "SET ROWCOUNT 5000",
            "SELECT 2",
        ] {
            provider
                .execute(QueryRequest::new(sql).with_max_rows(500))
                .await
                .expect("statement");
        }
        assert_eq!(
            server.batches_on(0),
            [
                "SET ROWCOUNT 10",
                "SELECT 1",
                "SET ROWCOUNT 5000",
                "SET ROWCOUNT 501",
                "SELECT 2",
                "SET ROWCOUNT 5000",
            ]
        );
    }
}
