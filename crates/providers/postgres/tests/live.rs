//! Live PostgreSQL integration tests.
//!
//! These tests are ignored by default. Run them against a disposable database with:
//!
//! ```text
//! $env:INFRADECK_TEST_POSTGRES_URL = "host=localhost user=postgres password=secret dbname=postgres"
//! cargo test -p infradeck-provider-postgres --test live -- --ignored
//! ```
//!
//! The database user must be able to create and drop a temporary sequence for the server-side
//! read-only test; when it cannot, that test is skipped with a message.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use infradeck_core::{
    CancellationToken, CellEdit, CellValue, ConnectionProvider, CoreError, DiagramScope, EditBatch,
    EditTarget, EditValue, Editability, ExplainMode, ExplainRequest, QueryRequest, RoleAttributes,
    RoleChange, RoleSpec, RowEdit, SqlAdminProvider, SqlProvider, TableId, TableRef, TabularResult,
    TlsMode,
};
use infradeck_provider_postgres::PostgresProvider;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_postgres::Config;
use tokio_postgres::config::{Host, SslMode, TargetSessionAttrs};

fn base_config() -> Option<Config> {
    let url = std::env::var("INFRADECK_TEST_POSTGRES_URL").ok()?;
    Some(
        url.parse()
            .expect("INFRADECK_TEST_POSTGRES_URL must be a valid postgres connection string"),
    )
}

async fn connect(read_only: bool) -> Option<PostgresProvider> {
    let config = base_config()?;
    Some(
        PostgresProvider::connect_with_config(config, read_only)
            .await
            .expect("failed to connect to INFRADECK_TEST_POSTGRES_URL"),
    )
}

fn cell<'a>(result: &'a TabularResult, column: &str) -> &'a CellValue {
    let index = result
        .columns
        .iter()
        .position(|candidate| candidate.name == column)
        .unwrap_or_else(|| panic!("missing column {column} in {:?}", result.columns));
    &result.rows[0][index]
}

fn text(cell: &CellValue) -> &str {
    match cell {
        CellValue::Text(value) => value,
        other => panic!("expected text, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn connects_and_disconnects() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    provider.test_connection().await.expect("ping");
    assert!(!provider.read_only());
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

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn lists_catalogs() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let databases = provider.list_databases().await.expect("list databases");
    assert!(!databases.is_empty());

    let tables = provider
        .list_tables(Some("public"))
        .await
        .expect("list tables");
    assert!(
        tables
            .iter()
            .all(|table| table.schema.as_deref() == Some("public"))
    );
    assert!(tables.iter().all(|table| !table.kind.is_empty()));

    let pg_class = TableRef {
        schema: Some("pg_catalog".to_string()),
        name: "pg_class".to_string(),
        kind: "table".to_string(),

        row_estimate: None,
    };
    let columns = provider
        .describe_table(&pg_class)
        .await
        .expect("describe pg_class");
    assert!(columns.iter().any(|column| column.name == "relname"));
    assert!(columns.iter().all(|column| column.type_name.is_some()));
    assert!(columns.iter().all(|column| column.nullable.is_some()));
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn decodes_wide_type_matrix() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let sql = r#"
        SELECT
            TRUE AS b,
            42::int2 AS i2,
            (-7)::int4 AS i4,
            9000000000::int8 AS i8,
            1.5::float4 AS f4,
            (-2.25)::float8 AS f8,
            12.34::numeric AS num,
            'Ayşe'::text AS txt,
            '{"a": 1}'::json AS j,
            '{"b": 2}'::jsonb AS jb,
            'deadbeef-0123-4567-89ab-cdef00112233'::uuid AS u,
            DATE '2000-01-01' AS d,
            TIME '12:34:56.789' AS t,
            TIMESTAMP '2000-01-01 00:00:01.5' AS ts,
            TIMESTAMPTZ '2000-01-01 00:00:00+00' AS tstz,
            INTERVAL '1 year 2 mons 3 days 04:05:06.789' AS iv,
            '\xdead'::bytea AS by,
            '192.168.1.1'::inet AS inet,
            '10.0.0.0/8'::cidr AS cidr,
            ARRAY[1, NULL, 3]::int4[] AS arr
    "#;
    let result = provider
        .execute(QueryRequest::new(sql))
        .await
        .expect("wide select");

    assert_eq!(cell(&result, "b"), &CellValue::Bool(true));
    assert_eq!(cell(&result, "i2"), &CellValue::Int(42));
    assert_eq!(cell(&result, "i4"), &CellValue::Int(-7));
    assert_eq!(cell(&result, "i8"), &CellValue::Int(9_000_000_000));
    assert_eq!(cell(&result, "f4"), &CellValue::Float(1.5));
    assert_eq!(cell(&result, "f8"), &CellValue::Float(-2.25));
    assert_eq!(text(cell(&result, "num")), "12.34");
    assert_eq!(text(cell(&result, "txt")), "Ayşe");
    assert!(text(cell(&result, "j")).contains("\"a\""));
    assert!(text(cell(&result, "jb")).contains("\"b\""));
    assert_eq!(
        text(cell(&result, "u")),
        "deadbeef-0123-4567-89ab-cdef00112233"
    );
    assert_eq!(text(cell(&result, "d")), "2000-01-01");
    assert_eq!(text(cell(&result, "t")), "12:34:56.789");
    assert_eq!(text(cell(&result, "ts")), "2000-01-01 00:00:01.5");
    assert_eq!(text(cell(&result, "tstz")), "2000-01-01 00:00:00+00");
    assert_eq!(
        text(cell(&result, "iv")),
        "1 year 2 mons 3 days 04:05:06.789"
    );
    assert_eq!(
        cell(&result, "by"),
        &CellValue::Bytes([0xde, 0xad].as_slice().into())
    );
    assert_eq!(text(cell(&result, "inet")), "192.168.1.1");
    assert_eq!(text(cell(&result, "cidr")), "10.0.0.0/8");
    assert_eq!(text(cell(&result, "arr")), "{1,NULL,3}");
    assert_eq!(result.row_count(), 1);
    assert!(!result.truncated);
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn applies_max_rows_and_truncated_flag() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let result = provider
        .execute(QueryRequest::new("SELECT generate_series(1, 50) AS n").with_max_rows(10))
        .await
        .expect("limited select");

    assert_eq!(result.columns.len(), 1);
    assert_eq!(result.columns[0].name, "n");
    assert_eq!(result.row_count(), 10);
    assert!(result.truncated);
    assert_eq!(result.rows[0][0], CellValue::Int(1));
    assert_eq!(result.rows[9][0], CellValue::Int(10));
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn blocks_writes_in_read_only_mode() {
    let Some(provider) = connect(true).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    // Layer 1: the string guard rejects the statement before it reaches the server.
    assert!(matches!(
        provider
            .execute(QueryRequest::new(
                "CREATE TABLE infradeck_should_not_exist (id int)"
            ))
            .await,
        Err(CoreError::ReadOnlyViolation(_))
    ));

    // Layer 2: `nextval` is a plain SELECT from the guard's point of view but performs a write,
    // so only the read-only transaction can reject it.
    let Some(writable) = connect(false).await else {
        return;
    };
    let sequence = format!(
        "infradeck_test_seq_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    if let Err(err) = writable
        .execute(QueryRequest::new(format!("CREATE SEQUENCE {sequence}")))
        .await
    {
        eprintln!("skipping layer-2 check: cannot create a sequence: {err}");
        return;
    }

    let outcome = provider
        .execute(QueryRequest::new(format!("SELECT nextval('{sequence}')")))
        .await;
    let _ = writable
        .execute(QueryRequest::new(format!(
            "DROP SEQUENCE IF EXISTS {sequence}"
        )))
        .await;

    assert!(
        matches!(outcome, Err(CoreError::ReadOnlyViolation(_))),
        "expected the server-side read-only transaction to reject nextval, got {outcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn cancels_queries_and_reuses_the_connection() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let token = CancellationToken::new();
    let canceller = {
        let token = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            token.cancel();
        })
    };

    let started = Instant::now();
    let cancelled = provider
        .execute(
            QueryRequest::new("SELECT pg_sleep(30)")
                .with_cancel(token)
                .with_timeout(Duration::from_secs(20)),
        )
        .await;
    canceller.await.expect("canceller task");
    assert!(
        matches!(cancelled, Err(CoreError::Cancelled)),
        "{cancelled:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));

    // The connection must be usable again after the drain.
    let reused = provider
        .execute(QueryRequest::new("SELECT 1 AS one"))
        .await
        .expect("query after cancellation");
    assert_eq!(reused.rows[0][0], CellValue::Int(1));

    let timed_out = provider
        .execute(QueryRequest::new("SELECT pg_sleep(30)").with_timeout(Duration::from_millis(300)))
        .await;
    assert!(
        matches!(timed_out, Err(CoreError::Timeout)),
        "{timed_out:?}"
    );

    let reused = provider
        .execute(QueryRequest::new("SELECT 2 AS two"))
        .await
        .expect("query after timeout");
    assert_eq!(reused.rows[0][0], CellValue::Int(2));
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn runs_multi_statement_scripts() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let result = provider
        .execute(QueryRequest::new("SELECT 1 AS a; SELECT 2 AS b"))
        .await
        .expect("multi statement script");
    assert_eq!(result.columns.len(), 1);
    assert_eq!(result.columns[0].name, "b");
    assert_eq!(result.row_count(), 1);
    assert_eq!(text(&result.rows[0][0]), "2");

    let Some(read_only) = connect(true).await else {
        return;
    };
    let read_only_result = read_only
        .execute(QueryRequest::new("SELECT 3 AS c; SELECT 4 AS d"))
        .await
        .expect("read-only multi statement script");
    assert_eq!(read_only_result.columns[0].name, "d");
    // Read-only scripts run statement by statement, so values keep their type.
    assert_eq!(read_only_result.rows[0][0], CellValue::Int(4));

    // The string guard still runs before the read-only transaction wrapper.
    assert!(matches!(
        read_only
            .execute(QueryRequest::new(
                "SELECT 1; CREATE TABLE infradeck_should_not_exist (id int)"
            ))
            .await,
        Err(CoreError::ReadOnlyViolation(_))
    ));
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn reports_invalid_sql_as_query_errors() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let error = provider
        .execute(QueryRequest::new(
            "SELECT * FROM infradeck_table_that_does_not_exist",
        ))
        .await
        .expect_err("missing table must fail");
    assert!(matches!(error, CoreError::Query(_)), "{error:?}");
}

fn unique_suffix() -> String {
    // The clock alone does not keep tests apart that start at the same moment.
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!(
        "{}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

fn editable_target(result: &TabularResult) -> Arc<EditTarget> {
    match &result.editability {
        Editability::Editable(target) => target.clone(),
        other => panic!("expected editable target, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn inline_edit_happy_path_and_alias_swap() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let table = format!("infradeck_edit_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE {table} (id int PRIMARY KEY, name text NOT NULL, score int NULL, note text NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO {table} VALUES (1, 'alpha', 10, NULL), (2, 'beta', 20, 'keep')"
        )))
        .await
        .expect("insert rows");

    let result = provider
        .execute(
            QueryRequest::new(format!(
                "SELECT id, name, score, note FROM {table} ORDER BY id"
            ))
            .with_resolve_edit_target(true),
        )
        .await
        .expect("select with edit target");
    let target = editable_target(&result);
    assert_eq!(target.key, vec![0]);
    assert_eq!(target.columns.len(), 4);
    let id_column = target.columns[0].as_ref().expect("id column");
    assert_eq!(id_column.name, "id");
    assert!(id_column.editable.is_err());
    assert_eq!(
        target.columns[1].as_ref().expect("name column").name,
        "name"
    );

    let batch = EditBatch {
        target: target.clone(),
        rows: vec![RowEdit {
            key: vec![result.rows[0][0].clone()],
            cells: vec![
                CellEdit {
                    col: 1,
                    old: result.rows[0][1].clone(),
                    new: EditValue::Text(Arc::from("Ayşe O'Neil")),
                },
                CellEdit {
                    col: 2,
                    old: result.rows[0][2].clone(),
                    new: EditValue::Null,
                },
                CellEdit {
                    col: 3,
                    old: result.rows[0][3].clone(),
                    new: EditValue::Text(Arc::from("back\\slash")),
                },
            ],
        }],
        read_only: false,
    };
    let outcome = provider.apply_edits(batch).await.expect("apply edits");
    assert_eq!(outcome.rows.len(), 1);
    assert_eq!(outcome.rows[0][0], CellValue::text("Ayşe O'Neil"));
    assert_eq!(outcome.rows[0][1], CellValue::Null);
    assert_eq!(outcome.rows[0][2], CellValue::text("back\\slash"));

    let aliased = provider
        .execute(
            QueryRequest::new(format!(
                "SELECT t.name AS display_name, t.id AS ident, t.score AS points \
                 FROM {table} AS t WHERE t.id = 2"
            ))
            .with_resolve_edit_target(true),
        )
        .await
        .expect("aliased select");
    let aliased_target = editable_target(&aliased);
    assert_eq!(aliased_target.key, vec![1]);
    assert_eq!(
        aliased_target.columns[0].as_ref().expect("name").name,
        "name"
    );
    assert!(
        aliased_target.columns[1]
            .as_ref()
            .expect("id")
            .editable
            .is_err()
    );

    let outcome = provider
        .apply_edits(EditBatch {
            target: aliased_target,
            rows: vec![RowEdit {
                key: vec![aliased.rows[0][1].clone()],
                cells: vec![CellEdit {
                    col: 0,
                    old: aliased.rows[0][0].clone(),
                    new: EditValue::Text(Arc::from("Değişti")),
                }],
            }],
            read_only: false,
        })
        .await
        .expect("apply aliased edit");
    assert_eq!(outcome.rows[0][0], CellValue::text("Değişti"));

    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE IF EXISTS {table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn inline_edit_rejects_views_and_trigger_failures_roll_back() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let suffix = unique_suffix();
    let table = format!("infradeck_edit_{suffix}");
    let view = format!("infradeck_edit_view_{suffix}");
    let function = format!("infradeck_edit_fn_{suffix}");
    let trigger = format!("infradeck_edit_trg_{suffix}");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE {table} (id int PRIMARY KEY, name text NOT NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO {table} VALUES (1, 'alpha')"
        )))
        .await
        .expect("insert row");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE VIEW {view} AS SELECT id, name FROM {table}"
        )))
        .await
        .expect("create view");

    let view_result = provider
        .execute(
            QueryRequest::new(format!("SELECT id, name FROM {view}"))
                .with_resolve_edit_target(true),
        )
        .await
        .expect("select view");
    assert!(
        matches!(view_result.editability, Editability::Unavailable(_)),
        "views must not be editable: {:?}",
        view_result.editability
    );

    let trigger_created = provider
        .execute(QueryRequest::new(format!(
            "CREATE OR REPLACE FUNCTION {function}() RETURNS trigger AS $$ \
             BEGIN IF NEW.name = 'blocked' THEN RAISE EXCEPTION 'blocked by trigger'; END IF; \
             RETURN NEW; END; $$ LANGUAGE plpgsql"
        )))
        .await
        .is_ok()
        && provider
            .execute(QueryRequest::new(format!(
                "CREATE TRIGGER {trigger} BEFORE UPDATE ON {table} FOR EACH ROW EXECUTE FUNCTION {function}()"
            )))
            .await
            .is_ok();

    if trigger_created {
        let result = provider
            .execute(
                QueryRequest::new(format!("SELECT id, name FROM {table}"))
                    .with_resolve_edit_target(true),
            )
            .await
            .expect("select for trigger");
        let target = editable_target(&result);
        let error = provider
            .apply_edits(EditBatch {
                target,
                rows: vec![RowEdit {
                    key: vec![CellValue::Int(1)],
                    cells: vec![CellEdit {
                        col: 1,
                        old: result.rows[0][1].clone(),
                        new: EditValue::Text(Arc::from("blocked")),
                    }],
                }],
                read_only: false,
            })
            .await
            .expect_err("trigger must reject the edit");
        assert!(matches!(error, CoreError::Query(_)), "{error:?}");
        let check = provider
            .execute(QueryRequest::new(format!(
                "SELECT name FROM {table} WHERE id = 1"
            )))
            .await
            .expect("check row");
        assert_eq!(check.rows[0][0], CellValue::text("alpha"));
    }

    let _ = provider
        .execute(QueryRequest::new(format!("DROP VIEW IF EXISTS {view}")))
        .await;
    let _ = provider
        .execute(QueryRequest::new(format!(
            "DROP FUNCTION IF EXISTS {function}() CASCADE"
        )))
        .await;
    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE IF EXISTS {table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn inline_edit_conflict_rolls_back_batch() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let table = format!("infradeck_edit_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE {table} (id int PRIMARY KEY, name text NOT NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO {table} VALUES (1, 'alpha'), (2, 'beta')"
        )))
        .await
        .expect("insert rows");
    let result = provider
        .execute(
            QueryRequest::new(format!("SELECT id, name FROM {table} ORDER BY id"))
                .with_resolve_edit_target(true),
        )
        .await
        .expect("select");
    let target = editable_target(&result);

    let error = provider
        .apply_edits(EditBatch {
            target,
            rows: vec![
                RowEdit {
                    key: vec![CellValue::Int(1)],
                    cells: vec![CellEdit {
                        col: 1,
                        old: CellValue::text("alpha"),
                        new: EditValue::Text(Arc::from("changed")),
                    }],
                },
                RowEdit {
                    key: vec![CellValue::Int(2)],
                    cells: vec![CellEdit {
                        col: 1,
                        old: CellValue::text("stale"),
                        new: EditValue::Text(Arc::from("changed2")),
                    }],
                },
            ],
            read_only: false,
        })
        .await
        .expect_err("stale second row must conflict");
    assert!(
        matches!(error, CoreError::EditConflict { row: 1, matched: 0 }),
        "{error:?}"
    );

    let check = provider
        .execute(QueryRequest::new(format!(
            "SELECT id, name FROM {table} ORDER BY id"
        )))
        .await
        .expect("check rows");
    assert_eq!(check.rows[0][1], CellValue::text("alpha"));
    assert_eq!(check.rows[1][1], CellValue::text("beta"));

    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE IF EXISTS {table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn explain_dml_rolls_back_and_keeps_connection_clean() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let table = format!("infradeck_explain_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE {table} (id int PRIMARY KEY, name text NOT NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO {table} VALUES (1, 'alpha')"
        )))
        .await
        .expect("insert row");

    for mode in [ExplainMode::Estimated, ExplainMode::Actual] {
        let plan = provider
            .explain(ExplainRequest::new(
                format!("INSERT INTO {table} VALUES (2, 'ghost')"),
                mode,
            ))
            .await
            .expect("explain insert");
        assert_eq!(plan.mode, mode);
        assert!(plan.parse_error.is_none(), "{:?}", plan.parse_error);
        assert!(!plan.nodes.is_empty());
    }

    let plan = provider
        .explain(ExplainRequest::new(
            format!("UPDATE {table} SET name = 'changed' WHERE id = 1"),
            ExplainMode::Actual,
        ))
        .await
        .expect("explain update");
    assert_eq!(plan.mode, ExplainMode::Actual);

    let check = provider
        .execute(QueryRequest::new(format!(
            "SELECT id, name FROM {table} ORDER BY id"
        )))
        .await
        .expect("check table contents");
    assert_eq!(check.row_count(), 1);
    assert_eq!(check.rows[0][0], CellValue::Int(1));
    assert_eq!(check.rows[0][1], CellValue::text("alpha"));

    let after = provider
        .execute(QueryRequest::new("SELECT 42 AS answer"))
        .await
        .expect("execute after explain");
    assert_eq!(after.columns.len(), 1);
    assert_eq!(after.columns[0].name, "answer");
    assert_eq!(after.rows[0][0], CellValue::Int(42));

    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE IF EXISTS {table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn explain_rejects_multi_statement_script_and_keeps_table() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    let table = format!("infradeck_explain_multi_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE {table} (id int PRIMARY KEY)"
        )))
        .await
        .expect("create table");

    for mode in [ExplainMode::Estimated, ExplainMode::Actual] {
        let err = provider
            .explain(ExplainRequest::new(
                format!("SELECT 1; DROP TABLE {table}"),
                mode,
            ))
            .await
            .expect_err("multi-statement EXPLAIN must be rejected");
        assert!(matches!(err, CoreError::Query(_)), "{err:?}");
    }

    provider
        .execute(QueryRequest::new(format!("SELECT 1 FROM {table}")))
        .await
        .expect("table must still exist");

    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE IF EXISTS {table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn explain_uses_dedicated_connection_and_preserves_open_transaction() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };

    provider
        .execute(QueryRequest::new("BEGIN"))
        .await
        .expect("begin transaction");
    provider
        .execute(QueryRequest::new(
            "SET LOCAL application_name = 'infradeck_explain_tx'",
        ))
        .await
        .expect("set transaction-local setting");

    let plan = provider
        .explain(ExplainRequest::new("SELECT 1", ExplainMode::Actual))
        .await
        .expect("explain while user transaction is open");
    assert!(!plan.nodes.is_empty());

    let check = provider
        .execute(QueryRequest::new(
            "SELECT current_setting('application_name') AS app",
        ))
        .await
        .expect("query on the console connection");
    assert_eq!(text(&check.rows[0][0]), "infradeck_explain_tx");

    provider
        .execute(QueryRequest::new("ROLLBACK"))
        .await
        .expect("rollback transaction");
}

async fn create_object_inspection_schema(provider: &PostgresProvider, schema: &str) {
    provider
        .execute(QueryRequest::new(format!("CREATE SCHEMA {schema}")))
        .await
        .expect("create schema");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE {schema}.parents (\
                 org_id int NOT NULL, \
                 id int NOT NULL, \
                 name text NOT NULL DEFAULT 'x', \
                 CONSTRAINT pk_parents PRIMARY KEY (org_id, id)\
             )"
        )))
        .await
        .expect("create parents");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE {schema}.children (\
                 org_id int NOT NULL, \
                 parent_id int NOT NULL, \
                 seq int NOT NULL, \
                 note text NULL, \
                 CONSTRAINT pk_children PRIMARY KEY (org_id, parent_id, seq), \
                 CONSTRAINT fk_children_parent FOREIGN KEY (org_id, parent_id) \
                     REFERENCES {schema}.parents (org_id, id)\
             )"
        )))
        .await
        .expect("create children");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE INDEX idx_children_note ON {schema}.children (parent_id) INCLUDE (note)"
        )))
        .await
        .expect("create index");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO {schema}.parents (org_id, id, name) VALUES (1, 10, 'root')"
        )))
        .await
        .expect("insert parent");
    provider
        .execute(QueryRequest::new(format!("ANALYZE {schema}.parents")))
        .await
        .expect("analyze parents");
}

async fn drop_object_inspection_schema(provider: &PostgresProvider, schema: &str) {
    let _ = provider
        .execute(QueryRequest::new(format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE"
        )))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn describes_objects_with_composite_keys_indexes_and_defaults() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = format!("infradeck_obj_{}", unique_suffix());
    create_object_inspection_schema(&provider, &schema).await;

    let parents = provider
        .describe_object(&format!("{schema}.parents"))
        .await
        .expect("describe parents");
    assert_eq!(parents.schema, schema);
    assert_eq!(parents.name, "parents");
    assert_eq!(parents.kind, "table");
    assert_eq!(parents.row_estimate, Some(1));
    assert!(
        parents
            .columns
            .iter()
            .any(|column| column.name == "id" && column.is_pk)
    );
    assert!(
        parents
            .columns
            .iter()
            .any(|column| column.name == "name" && column.default.is_some())
    );
    assert!(parents.indexes.iter().any(|index| {
        index.name == "pk_parents" && index.primary && index.columns == vec!["org_id", "id"]
    }));
    let referenced_by = parents
        .referenced_by
        .iter()
        .find(|foreign_key| foreign_key.name == "fk_children_parent")
        .expect("incoming composite foreign key");
    assert_eq!(referenced_by.table, "children");
    assert_eq!(referenced_by.columns, vec!["org_id", "parent_id"]);
    assert_eq!(referenced_by.ref_columns, vec!["org_id", "id"]);

    let children = provider
        .describe_object(&format!("{schema}.children"))
        .await
        .expect("describe children");
    let outgoing = children
        .foreign_keys
        .iter()
        .find(|foreign_key| foreign_key.name == "fk_children_parent")
        .expect("outgoing composite foreign key");
    assert_eq!(outgoing.columns, vec!["org_id", "parent_id"]);
    assert_eq!(outgoing.ref_columns, vec!["org_id", "id"]);
    let index = children
        .indexes
        .iter()
        .find(|index| index.name == "idx_children_note")
        .expect("include index");
    assert_eq!(index.columns, vec!["parent_id"]);
    assert_eq!(index.included, vec!["note"]);

    assert!(matches!(
        provider.describe_object("").await,
        Err(CoreError::Query(_))
    ));
    assert!(matches!(
        provider.describe_object("bad name here").await,
        Err(CoreError::Query(_))
    ));
    assert!(matches!(
        provider.describe_object(&format!("{schema}.missing")).await,
        Err(CoreError::Query(_))
    ));

    drop_object_inspection_schema(&provider, &schema).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn loads_diagrams_for_schema_and_table_scopes() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = format!("infradeck_diag_{}", unique_suffix());
    create_object_inspection_schema(&provider, &schema).await;

    let diagram = provider
        .load_diagram(DiagramScope::Schema(schema.clone()))
        .await
        .expect("schema diagram");
    assert_eq!(diagram.tables.len(), 2);
    assert!(!diagram.truncated);
    assert_eq!(diagram.relations.len(), 1);
    let relation = &diagram.relations[0];
    assert_eq!(relation.name, "fk_children_parent");
    assert_eq!(relation.from_table.name, "children");
    assert_eq!(relation.to_table.name, "parents");
    assert_eq!(relation.from_columns, vec!["org_id", "parent_id"]);
    assert_eq!(relation.to_columns, vec!["org_id", "id"]);

    let focus = provider
        .load_diagram(DiagramScope::Table(TableId {
            schema: schema.clone(),
            name: "children".to_string(),
        }))
        .await
        .expect("table diagram");
    assert_eq!(focus.tables.len(), 2);
    assert_eq!(focus.tables[0].id.name, "children");
    assert_eq!(focus.relations.len(), 1);
    let children = &focus.tables[0];
    assert!(
        children
            .columns
            .iter()
            .any(|column| column.name == "parent_id" && column.is_pk && column.is_fk)
    );

    let database = provider
        .load_diagram(DiagramScope::Database)
        .await
        .expect("database diagram");
    assert!(!database.tables.is_empty());

    assert!(matches!(
        provider
            .load_diagram(DiagramScope::Table(TableId {
                schema: schema.clone(),
                name: "missing".to_string(),
            }))
            .await,
        Err(CoreError::Query(_))
    ));

    drop_object_inspection_schema(&provider, &schema).await;
}

async fn run(provider: &PostgresProvider, sql: &str) -> TabularResult {
    provider
        .execute(QueryRequest::new(sql))
        .await
        .unwrap_or_else(|err| panic!("`{sql}` failed: {err}"))
}

/// Cancels `token` from a thread of its own, because timers of the runtime only count milliseconds.
fn cancel_after(token: &CancellationToken, delay: Duration) -> std::thread::JoinHandle<()> {
    let token = token.clone();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        token.cancel();
    })
}

/// Creates a table with the rows `(1, 'old')` and `(2, 'old')`.
async fn create_transaction_table(provider: &PostgresProvider) -> String {
    let table = format!("infradeck_tx_{}", unique_suffix());
    run(
        provider,
        &format!("CREATE TABLE {table} (id int PRIMARY KEY, value text)"),
    )
    .await;
    run(
        provider,
        &format!("INSERT INTO {table} VALUES (1, 'old'), (2, 'old')"),
    )
    .await;
    table
}

/// Counts rows matching `condition` over a separate connection, so only committed data counts.
async fn committed(table: &str, condition: &str) -> CellValue {
    let provider = connect(false).await.expect("second connection");
    let result = run(
        &provider,
        &format!("SELECT count(*) FROM {table} WHERE {condition}"),
    )
    .await;
    result.rows[0][0].clone()
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn reads_do_not_end_the_open_transaction() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;

    for read in [
        format!("SELECT * FROM {table};"),
        format!("WITH rows AS (SELECT * FROM {table}) SELECT * FROM rows -- comment"),
        format!("TABLE {table}"),
        "VALUES (1), (2)".to_string(),
        "SHOW search_path".to_string(),
        format!("EXPLAIN SELECT * FROM {table}"),
        format!("SELECT 1; SELECT * FROM {table}"),
    ] {
        run(&provider, "BEGIN").await;
        run(&provider, &format!("UPDATE {table} SET value = 'new'")).await;
        run(&provider, &read).await;
        assert_eq!(
            committed(&table, "value = 'new'").await,
            CellValue::Int(0),
            "`{read}` committed the open transaction"
        );
        run(&provider, "ROLLBACK").await;
        assert_eq!(
            committed(&table, "value = 'old'").await,
            CellValue::Int(2),
            "`{read}` made the rollback useless"
        );
    }

    // Without a transaction nothing changes: writes commit at once.
    run(&provider, &format!("UPDATE {table} SET value = 'new'")).await;
    assert_eq!(committed(&table, "value = 'new'").await, CellValue::Int(2));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn reads_in_a_transaction_see_its_changes_and_keep_the_row_limit() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;

    run(&provider, "BEGIN").await;
    run(
        &provider,
        &format!("INSERT INTO {table} SELECT n, 'more' FROM generate_series(3, 100) AS n"),
    )
    .await;
    let limited = provider
        .execute(
            QueryRequest::new(format!("SELECT id, value FROM {table} ORDER BY id DESC"))
                .with_max_rows(10)
                .with_resolve_edit_target(true),
        )
        .await
        .expect("limited read");
    assert_eq!(limited.row_count(), 10);
    assert!(limited.truncated);
    assert_eq!(limited.rows[0][0], CellValue::Int(100));
    assert_eq!(limited.columns[0].type_name.as_deref(), Some("int4"));
    assert!(
        matches!(&limited.editability, Editability::Unavailable(reason) if reason.contains("transaction")),
        "{:?}",
        limited.editability
    );

    // The cursor is closed again, so the next read and a bound parameter work too.
    let all = run(&provider, &format!("SELECT * FROM {table}")).await;
    assert_eq!(all.row_count(), 100);
    assert!(!all.truncated);
    let bound = provider
        .execute(
            QueryRequest::new(format!("SELECT value FROM {table} WHERE value = $1"))
                .with_params(vec![CellValue::Text("more".into())])
                .with_max_rows(5),
        )
        .await
        .expect("bound read");
    assert_eq!(bound.row_count(), 5);
    assert!(bound.truncated);

    run(&provider, "COMMIT").await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(100));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Previews and filters of other tabs share the session. One that fails must not cost the user the
/// transaction, and must not let later writes escape from it either.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_failed_or_stopped_read_leaves_the_open_transaction_alone() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;

    let failing = [
        format!("SELECT 1 / (id - 2) FROM {table}"),
        format!("SELECT no_such_column FROM {table}"),
        format!("SELECT 1; SELECT no_such_column FROM {table}"),
        "SELECT FROM WHERE".to_string(),
    ];
    // The read-only guard refuses these, although they only read.
    let unknown_to_the_guard = [
        format!(r"SELECT no_such_column FROM {table} WHERE value ~ '\d';"),
        format!("SELECT ('{{}}'::jsonb #>> '{{a}}'), no_such_column FROM {table}"),
        format!("SELECT no_such_column FROM {table} FOR UPDATE"),
        format!("SELECT DISTINCT id FROM {table} FOR UPDATE"),
        format!("EXPLAIN ANALYZE SELECT no_such_column FROM {table}"),
    ];
    let mut reads: Vec<QueryRequest> = Vec::from(unknown_to_the_guard.map(QueryRequest::new));
    for sql in failing {
        reads.push(QueryRequest::new(sql.clone()));
        reads.push(QueryRequest::new(sql).with_read_only(true));
    }
    for read_only in [false, true] {
        reads.push(
            QueryRequest::new("SELECT pg_sleep(30)")
                .with_read_only(read_only)
                .with_timeout(Duration::from_millis(200)),
        );
    }

    for ending in ["COMMIT", "ROLLBACK"] {
        run(&provider, "BEGIN").await;
        run(&provider, &format!("DELETE FROM {table} WHERE id = 1")).await;
        for read in &reads {
            let outcome = provider.execute(read.clone()).await;
            assert!(outcome.is_err(), "`{}`: {outcome:?}", read.sql);
            let left = run(&provider, &format!("SELECT count(*) FROM {table}")).await;
            assert_eq!(left.rows[0][0], CellValue::Int(1), "after `{}`", read.sql);
        }
        run(&provider, &format!("INSERT INTO {table} VALUES (3, 'new')")).await;
        assert_eq!(committed(&table, "id = 3").await, CellValue::Int(0));
        run(&provider, ending).await;
        let saved = if ending == "COMMIT" { 1 } else { 0 };
        assert_eq!(committed(&table, "id = 3").await, CellValue::Int(saved));
        run(&provider, &format!("TRUNCATE {table}")).await;
        run(
            &provider,
            &format!("INSERT INTO {table} VALUES (1, 'old'), (2, 'old')"),
        )
        .await;
    }
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// These statements must come before the transaction has read anything, so Infradeck must not read
/// anything itself.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_new_transaction_can_still_be_configured() {
    let (Some(provider), Some(other)) = (connect(false).await, connect(false).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;

    run(&provider, "BEGIN").await;
    run(&provider, "SHOW transaction_isolation").await;
    run(&provider, "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE").await;
    let level = run(&provider, "SHOW transaction_isolation").await;
    assert_eq!(text(&level.rows[0][0]), "serializable");
    run(&provider, "ROLLBACK").await;

    run(&other, "BEGIN ISOLATION LEVEL REPEATABLE READ").await;
    let snapshot = run(&other, "SELECT pg_export_snapshot()").await;
    let snapshot = text(&snapshot.rows[0][0]).to_string();
    run(&provider, "BEGIN ISOLATION LEVEL REPEATABLE READ").await;
    run(&provider, &format!("SET TRANSACTION SNAPSHOT '{snapshot}'")).await;
    run(&provider, "ROLLBACK").await;
    run(&other, "ROLLBACK").await;

    // A lock taken first protects against changes from before the first read.
    run(&provider, "BEGIN ISOLATION LEVEL REPEATABLE READ").await;
    run(&other, &format!("UPDATE {table} SET value = 'new'")).await;
    run(
        &provider,
        &format!("LOCK TABLE {table} IN SHARE ROW EXCLUSIVE MODE"),
    )
    .await;
    let seen = run(
        &provider,
        &format!("SELECT value FROM {table} WHERE id = 1"),
    )
    .await;
    assert_eq!(text(&seen.rows[0][0]), "new");
    run(&provider, "COMMIT").await;
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn committing_a_failed_transaction_is_not_a_success() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;

    for commit in ["COMMIT", "end work;", "/* done */ COMMIT AND CHAIN"] {
        run(&provider, "BEGIN").await;
        run(&provider, &format!("INSERT INTO {table} VALUES (3, 'new')")).await;
        let duplicate = provider
            .execute(QueryRequest::new(format!(
                "INSERT INTO {table} VALUES (1, 'x')"
            )))
            .await;
        assert!(
            matches!(duplicate, Err(CoreError::Query(_))),
            "{duplicate:?}"
        );
        for sql in [
            format!("SELECT * FROM {table}"),
            format!("DELETE FROM {table}"),
        ] {
            let refused = provider.execute(QueryRequest::new(sql)).await;
            assert!(
                matches!(&refused, Err(CoreError::Query(message)) if message.contains("aborted")),
                "{refused:?}"
            );
        }
        let outcome = provider.execute(QueryRequest::new(commit)).await;
        assert!(
            matches!(&outcome, Err(CoreError::Query(message)) if message.contains("nothing was committed")),
            "`{commit}`: {outcome:?}"
        );
        if commit.contains("CHAIN") {
            run(&provider, "ROLLBACK").await;
        }
        assert_eq!(committed(&table, "id = 3").await, CellValue::Int(0));
        run(&provider, &format!("UPDATE {table} SET value = 'x'")).await;
        assert_eq!(committed(&table, "value = 'x'").await, CellValue::Int(2));
    }
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// A backslash in a plain string means something else with old server settings, so Infradeck cannot
/// tell for certain where such a script can be split.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_script_that_cannot_be_split_runs_inside_the_open_transaction() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;

    run(&provider, "BEGIN").await;
    run(
        &provider,
        &format!(
            r"INSERT INTO {table} VALUES (3, 'C:\temp'); INSERT INTO {table} VALUES (4, 'C:\')"
        ),
    )
    .await;
    run(
        &provider,
        &format!(r"INSERT INTO {table} VALUES (5, 'C:\temp')"),
    )
    .await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(2));
    run(&provider, "COMMIT").await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(5));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

async fn session_pid(provider: &PostgresProvider) -> i64 {
    match run(provider, "SELECT pg_backend_pid()").await.rows[0][0] {
        CellValue::Int(pid) => pid,
        ref other => panic!("expected a process id, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_lost_transaction_is_reported_and_holds_back_writes() {
    let (Some(provider), Some(admin)) = (connect(false).await, connect(false).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let lose_connection = async || {
        let pid = session_pid(&provider).await;
        run(&admin, &format!("SELECT pg_terminate_backend({pid})")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    let insert = |id: i32| QueryRequest::new(format!("INSERT INTO {table} VALUES ({id}, 'new')"));
    let is_lost = |outcome: &Result<TabularResult, CoreError>| matches!(outcome, Err(CoreError::Query(message)) if message.contains("connection was lost while"));

    // Without a transaction nothing is lost, so Infradeck just connects again.
    lose_connection().await;
    provider.execute(insert(3)).await.expect("reconnect");

    for (ending, succeeds) in [("ROLLBACK", true), ("COMMIT", false)] {
        run(&provider, "BEGIN").await;
        provider.execute(insert(10)).await.expect("insert");
        lose_connection().await;

        let read = QueryRequest::new(format!("SELECT count(*) FROM {table}"));
        let first = provider.execute(read.clone()).await;
        assert!(is_lost(&first), "{first:?}");
        for id in [20, 21] {
            let write = provider.execute(insert(id)).await;
            assert!(is_lost(&write), "{write:?}");
        }
        // Tables can be looked at meanwhile.
        let seen = provider.execute(read).await.expect("read");
        assert_eq!(seen.rows[0][0], CellValue::Int(3));
        // A setting would not last, because reads run in a transaction that is rolled back.
        let set = "SELECT set_config('search_path', 'elsewhere', false)";
        let set = provider.execute(QueryRequest::new(set)).await;
        assert!(is_lost(&set), "{set:?}");

        let outcome = provider.execute(QueryRequest::new(ending)).await;
        assert_eq!(outcome.is_ok(), succeeds, "{ending}: {outcome:?}");
        run(&provider, &format!("UPDATE {table} SET value = 'x'")).await;
    }
    assert_eq!(committed(&table, "true").await, CellValue::Int(3));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// A statement can ignore the cancel request for longer than Infradeck waits for it.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_write_that_does_not_stop_is_not_called_cancelled() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let stubborn = format!("{table}_stubborn");
    run(
        &provider,
        &format!(
            "CREATE FUNCTION {stubborn}() RETURNS int LANGUAGE plpgsql AS $$
             DECLARE finish timestamptz := clock_timestamp() + interval '7 seconds';
             BEGIN
                 WHILE clock_timestamp() < finish LOOP
                     BEGIN
                         PERFORM pg_sleep(0.1);
                     EXCEPTION WHEN query_canceled THEN
                         NULL;
                     END;
                 END LOOP;
                 RETURN 3;
             END $$"
        ),
    )
    .await;
    let write = || {
        QueryRequest::new(format!("INSERT INTO {table} VALUES ({stubborn}(), 'new')"))
            .with_timeout(Duration::from_millis(200))
    };

    let outcome = provider.execute(write()).await;
    assert!(
        matches!(outcome, Err(CoreError::CommitUnknown(_))),
        "{outcome:?}"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(committed(&table, "id = 3").await, CellValue::Int(1));
    run(&provider, &format!("DELETE FROM {table} WHERE id = 3")).await;

    // Inside a transaction nothing can be saved, but the transaction goes with the connection.
    run(&provider, "BEGIN").await;
    let outcome = provider.execute(write()).await;
    assert!(matches!(outcome, Err(CoreError::Timeout)), "{outcome:?}");
    let next = provider
        .execute(QueryRequest::new(format!("DELETE FROM {table}")))
        .await;
    assert!(
        matches!(&next, Err(CoreError::Query(message)) if message.contains("connection was lost")),
        "{next:?}"
    );
    run(&provider, "ROLLBACK").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(2));

    run(&provider, &format!("DROP FUNCTION {stubborn}")).await;
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_stopped_procedure_may_have_saved_some_of_its_steps() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    run(
        &provider,
        &format!(
            "CREATE PROCEDURE {table}_steps() LANGUAGE plpgsql AS $$
             BEGIN
                 FOR id IN 10..1000 LOOP
                     INSERT INTO {table} VALUES (id, 'step');
                     COMMIT;
                     PERFORM pg_sleep(0.05);
                 END LOOP;
             END $$"
        ),
    )
    .await;
    let outcome = provider
        .execute(
            QueryRequest::new(format!("CALL {table}_steps()"))
                .with_timeout(Duration::from_millis(500)),
        )
        .await;
    assert!(
        matches!(outcome, Err(CoreError::CommitUnknown(_))),
        "{outcome:?}"
    );
    assert_ne!(committed(&table, "id >= 10").await, CellValue::Int(0));
    run(&provider, &format!("DROP PROCEDURE {table}_steps")).await;
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Stops short statements at many different moments. The cancel request must never hit Infradeck's
/// own messages or the statement after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn stopping_a_read_never_affects_the_statement_after_it() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let (mut finished, mut stopped) = (0, 0);
    for in_transaction in [false, true] {
        if in_transaction {
            run(&provider, "BEGIN").await;
            run(&provider, &format!("INSERT INTO {table} VALUES (3, 'new')")).await;
        }
        for attempt in 0..1_500u64 {
            let token = CancellationToken::new();
            let request = QueryRequest::new("SELECT count(*) FROM generate_series(1, 3000)")
                .with_read_only(attempt % 2 == 0)
                .with_cancel(token.clone());
            let canceller = cancel_after(&token, Duration::from_micros(attempt % 300 * 20));
            match provider.execute(request).await {
                Ok(_) => finished += 1,
                Err(CoreError::Cancelled) => stopped += 1,
                Err(err) => panic!("attempt {attempt}: {err}"),
            }
            run(&provider, &format!("UPDATE {table} SET value = 'x'")).await;
            canceller.join().expect("canceller");
        }
        if in_transaction {
            assert_eq!(committed(&table, "true").await, CellValue::Int(2));
            run(&provider, "COMMIT").await;
            assert_eq!(committed(&table, "true").await, CellValue::Int(3));
        }
    }
    eprintln!("{finished} finished, {stopped} stopped");
    assert!(stopped > 0, "no attempt was stopped, so nothing was tested");
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn the_server_stops_at_the_row_limit() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let endless = "SELECT a.n + $1::int4 AS n FROM generate_series(1, 1000) AS a(n), \
                   generate_series(1, 200000) AS b(n) WHERE b.n > $2::int8";
    let without_parameters = endless.replace("$1", "5").replace("$2", "0");
    let requests = [
        QueryRequest::new(endless).with_params(vec![CellValue::Int(5), CellValue::Int(0)]),
        QueryRequest::new(format!("({without_parameters})")),
    ];
    // Outside a transaction this also works for text Infradeck cannot be sure about.
    let uncertain = QueryRequest::new(format!(r"{without_parameters} AND 'C:\temp' <> ''"));

    for request in requests.iter().chain([&uncertain]) {
        run_limited(&provider, request).await;
    }
    run(&provider, "BEGIN").await;
    for request in &requests {
        run_limited(&provider, request).await;
        run_limited(&provider, &request.clone().with_read_only(true)).await;
    }
    run(&provider, "COMMIT").await;
}

async fn run_limited(provider: &PostgresProvider, request: &QueryRequest) {
    let started = Instant::now();
    let result = provider
        .execute(request.clone().with_max_rows(10))
        .await
        .unwrap_or_else(|err| panic!("`{}`: {err}", request.sql));
    assert_eq!(result.rows.len(), 10);
    assert!(result.truncated);
    assert_eq!(result.columns[0].type_name.as_deref(), Some("int4"));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "`{}` took {:?}",
        request.sql,
        started.elapsed()
    );
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_write_over_the_row_limit_reports_a_failed_commit() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    run(
        &provider,
        &format!(
            "ALTER TABLE {table} DROP CONSTRAINT {table}_pkey, \
             ADD UNIQUE (id) DEFERRABLE INITIALLY DEFERRED"
        ),
    )
    .await;
    let outcome = provider
        .execute(
            QueryRequest::new(format!(
                "INSERT INTO {table} SELECT 7, 'same' FROM generate_series(1, 50) RETURNING id"
            ))
            .with_max_rows(5),
        )
        .await;
    assert!(
        matches!(&outcome, Err(CoreError::Query(message)) if message.contains("23505")),
        "{outcome:?}"
    );
    assert_eq!(committed(&table, "id = 7").await, CellValue::Int(0));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_read_follows_the_read_only_default_of_the_session() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let sequence = format!("infradeck_seq_{}", unique_suffix());
    run(&provider, &format!("CREATE SEQUENCE {sequence}")).await;
    run(&provider, "SET default_transaction_read_only = on").await;
    let write = provider
        .execute(QueryRequest::new(format!("SELECT nextval('{sequence}')")))
        .await;
    assert!(
        matches!(write, Err(CoreError::ReadOnlyViolation(_))),
        "{write:?}"
    );
    run(&provider, "SET default_transaction_read_only = off").await;
    run(&provider, &format!("DROP SEQUENCE {sequence}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_read_only_request_leaves_the_open_transaction_as_it_was() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let sequence = format!("{table}_seq");
    run(&provider, &format!("CREATE SEQUENCE {sequence}")).await;
    let read_only = |sql: String| {
        QueryRequest::new(sql)
            .with_read_only(true)
            .with_timeout(Duration::from_secs(5))
    };

    run(&provider, "BEGIN").await;
    run(&provider, &format!("UPDATE {table} SET value = 'new'")).await;
    for sql in [
        format!("SELECT count(*) FROM {table} WHERE value = 'new'"),
        format!("SELECT 1; SELECT count(*) FROM {table} WHERE value = 'new'"),
    ] {
        let seen = provider.execute(read_only(sql)).await.expect("read");
        assert_eq!(seen.rows[0][0], CellValue::Int(2));
    }
    // Only the server can tell that this is a write.
    let write = provider
        .execute(read_only(format!("SELECT nextval('{sequence}')")))
        .await;
    assert!(
        matches!(write, Err(CoreError::ReadOnlyViolation(_))),
        "{write:?}"
    );

    // The transaction is still open, healthy, writable and without a statement timeout.
    run(&provider, &format!("DELETE FROM {table} WHERE id = 2")).await;
    let timeout = run(&provider, "SHOW statement_timeout").await;
    assert_eq!(text(&timeout.rows[0][0]), "0");
    assert_eq!(committed(&table, "value = 'new'").await, CellValue::Int(0));
    run(&provider, "COMMIT").await;
    assert_eq!(committed(&table, "value = 'new'").await, CellValue::Int(1));

    run(
        &provider,
        &format!("DROP SEQUENCE {sequence}; DROP TABLE {table}"),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn scripts_run_inside_the_open_transaction() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;

    run(&provider, "BEGIN").await;
    run(
        &provider,
        &format!("INSERT INTO {table} VALUES (3, 'a'); INSERT INTO {table} VALUES (4, 'b')"),
    )
    .await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(2));
    run(&provider, "COMMIT").await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(4));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn read_only_mode_rejects_statements_hidden_behind_a_dollar() {
    let (Some(writable), Some(read_only)) = (connect(false).await, connect(true).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&writable).await;

    for name in ["a", "_", "€", "é", "😀", "\u{a0}"] {
        let sql = format!("SELECT 1 AS {name}$$; COMMIT; DELETE FROM {table}; --$$");
        for outcome in [
            read_only.execute(QueryRequest::new(sql.clone())).await,
            writable
                .execute(QueryRequest::new(sql.clone()).with_read_only(true))
                .await,
        ] {
            assert!(
                matches!(outcome, Err(CoreError::ReadOnlyViolation(_))),
                "`{sql}` gave {outcome:?}"
            );
        }
    }
    assert_eq!(committed(&table, "true").await, CellValue::Int(2));

    // Below the guard, every statement runs in a read-only transaction. The session itself keeps
    // its settings: a connection pool may hand it to another application afterwards.
    let transaction = run(&read_only, "SHOW transaction_read_only").await;
    assert_eq!(text(&transaction.rows[0][0]), "on");
    let session = run(&read_only, "SHOW default_transaction_read_only").await;
    assert_eq!(text(&session.rows[0][0]), "off");
    // A tag with a non-ASCII character is still one string.
    let body = run(&read_only, "SELECT $€$; DELETE FROM t; $€$ AS body").await;
    assert_eq!(text(&body.rows[0][0]), "; DELETE FROM t; ");

    run(&writable, &format!("DROP TABLE {table}")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_statement_stopped_while_it_waits_never_runs() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let provider = Arc::new(provider);
    let table = create_transaction_table(&provider).await;

    let running = {
        let provider = provider.clone();
        tokio::spawn(async move {
            provider
                .execute(QueryRequest::new("SELECT pg_sleep(2)"))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;

    let token = CancellationToken::new();
    let queued = {
        let provider = provider.clone();
        let request = QueryRequest::new(format!("DELETE FROM {table}")).with_cancel(token.clone());
        tokio::spawn(async move { provider.execute(request).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stopped_at = Instant::now();
    token.cancel();
    let outcome = queued.await.expect("queued task");
    assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");
    assert!(
        stopped_at.elapsed() < Duration::from_secs(1),
        "stopping must not wait for the other statement"
    );

    running
        .await
        .expect("running task")
        .expect("the other statement is not affected");
    assert_eq!(committed(&table, "true").await, CellValue::Int(2));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Stops writes at many different moments. "Cancelled" must always mean that nothing was written,
/// and success that everything was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn cancelled_always_means_nothing_was_written() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let observer = connect(false).await.expect("observer connection");

    let (mut finished, mut stopped) = (0, 0);
    for attempt in 0..200u64 {
        run(
            &observer,
            &format!("INSERT INTO {table} VALUES (1000, 'x') ON CONFLICT DO NOTHING"),
        )
        .await;
        let token = CancellationToken::new();
        let canceller = cancel_after(&token, Duration::from_micros(attempt * 10));
        let outcome = provider
            .execute(
                QueryRequest::new(format!("DELETE FROM {table} WHERE id = 1000"))
                    .with_cancel(token),
            )
            .await;
        canceller.join().expect("canceller");

        let left = run(
            &observer,
            &format!("SELECT count(*) FROM {table} WHERE id = 1000"),
        )
        .await;
        match outcome {
            Ok(result) => {
                finished += 1;
                assert_eq!(result.rows_affected, Some(1));
                assert_eq!(left.rows[0][0], CellValue::Int(0), "attempt {attempt}");
            }
            Err(CoreError::Cancelled) => {
                stopped += 1;
                assert_eq!(left.rows[0][0], CellValue::Int(1), "attempt {attempt}");
            }
            Err(err) => panic!("attempt {attempt}: {err}"),
        }
    }
    eprintln!("{finished} finished, {stopped} stopped");
    assert!(stopped > 0, "no attempt was stopped, so nothing was tested");
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Hides a `DELETE` in random text and lets the server decide whether it runs.
///
/// Whatever the read-only guard accepts is sent as one raw script, without any of the provider's
/// other layers. If the server deletes a row, the guard and the server disagree about where a
/// string, a comment or an identifier ends.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn the_read_only_guard_reads_text_like_the_server() {
    // The same quote is placed before and after the `DELETE`. If the guard sees a string where the
    // server sees something else, the statement between them is hidden from the guard only.
    const QUOTES: &[&str] = &["$$", "$a$", "$_1$", "$é$", "$€$", "'", "\"", "*/"];
    const PREFIXES: &[&str] = &[
        "AS ",
        ", ",
        "+ ",
        "::text AS ",
        "",
        "/*",
        "--\n",
        ", E",
        ", U&",
    ];
    const WORDS: &[&str] = &[
        "a", "b", "_", "é", "€", "😀", "\u{a0}", "\u{2028}", "1", "1.", ".5", "0x1", "1e5", "1_0",
        "$1", "$", "''", "'x'", "\"\"", "\"x\"", "\\", " ", "\n", "\r", "-", "/", "*", ",", "||",
    ];
    const TAILS: &[&str] = &[
        "",
        "--",
        "-- \r",
        "--\n",
        "/*",
        "SELECT 2 ",
        "SELECT 2 --",
        "SELECT ",
    ];
    const SCRIPTS: usize = 6_000;

    let Some(config) = base_config() else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    // This connection skips the provider, and with it the TLS support.
    let mut config = config;
    config.ssl_mode(tokio_postgres::config::SslMode::Prefer);
    let (client, connection) = config
        .connect(tokio_postgres::NoTls)
        .await
        .expect("raw connection");
    let driver = tokio::spawn(connection);
    client
        .batch_execute("CREATE TEMP TABLE guarded (id int); INSERT INTO guarded VALUES (1)")
        .await
        .expect("create table");

    // A fixed seed keeps failures reproducible.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % limit
    };
    let mut accepted = 0;
    let mut executed = 0;
    for _ in 0..SCRIPTS {
        let quote = QUOTES[random(QUOTES.len())];
        let mut script = String::from("SELECT 1 ");
        script.push_str(PREFIXES[random(PREFIXES.len())]);
        for _ in 0..random(4) {
            script.push_str(WORDS[random(WORDS.len())]);
        }
        script.push_str(quote);
        if random(3) == 0 {
            script.push_str(WORDS[random(WORDS.len())]);
            script.push_str(QUOTES[random(QUOTES.len())]);
        }
        script.push_str("; DELETE FROM guarded; ");
        script.push_str(TAILS[random(TAILS.len())]);
        if random(4) == 0 {
            script.push_str(WORDS[random(WORDS.len())]);
        }
        script.push_str(quote);
        if infradeck_core::ensure_read_only_dialect(&script, infradeck_core::Dialect::Postgres)
            .is_err()
        {
            continue;
        }
        accepted += 1;
        // A script is one implicit transaction, so an error undoes everything in it.
        if client.batch_execute(&script).await.is_err() {
            continue;
        }
        executed += 1;
        let left = client
            .query_one("SELECT count(*) FROM guarded", &[])
            .await
            .expect("count");
        assert_eq!(
            left.get::<_, i64>(0),
            1,
            "the guard accepted {script:?}, but the server deleted a row"
        );
    }
    eprintln!("{accepted} of {SCRIPTS} scripts accepted, {executed} of them valid");
    assert!(
        executed > 0,
        "no valid script was accepted, so nothing was tested"
    );
    driver.abort();
}

fn is_query_error(outcome: &Result<TabularResult, CoreError>, part: &str) -> bool {
    matches!(outcome, Err(CoreError::Query(message)) if message.contains(part))
}

/// Reads work again after a lost transaction was reported, but a function they call must not save
/// anything on its own that the user believes to be part of the transaction.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn functions_save_nothing_after_a_lost_transaction() {
    let (Some(provider), Some(admin)) = (connect(false).await, connect(false).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    run(
        &provider,
        &format!(
            "CREATE FUNCTION {table}_add(int) RETURNS int LANGUAGE sql
             AS $$ INSERT INTO {table} VALUES ($1, 'new') RETURNING id $$"
        ),
    )
    .await;

    run(&provider, "BEGIN").await;
    run(&provider, &format!("SELECT {table}_add(3)")).await;
    let pid = session_pid(&provider).await;
    run(&admin, &format!("SELECT pg_terminate_backend({pid})")).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for sql in [
        format!("SELECT {table}_add(4)"),
        format!("SELECT {table}_add(5)"),
        format!("SELECT 1; SELECT {table}_add(6)"),
        format!("SELECT * FROM {table} FOR UPDATE"),
    ] {
        let outcome = provider.execute(QueryRequest::new(sql.clone())).await;
        assert!(
            is_query_error(&outcome, "connection was lost while"),
            "`{sql}`: {outcome:?}"
        );
    }
    run(&provider, &format!("SELECT * FROM {table}")).await;
    assert_eq!(committed(&table, "id > 2").await, CellValue::Int(0));

    run(&provider, "ROLLBACK").await;
    run(&provider, &format!("SELECT {table}_add(7)")).await;
    assert_eq!(committed(&table, "id > 2").await, CellValue::Int(1));
    run(&provider, &format!("DROP FUNCTION {table}_add")).await;
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// The server would wait for data that never comes, and ending that costs the transaction.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn copy_over_the_connection_leaves_the_open_transaction_alone() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    run(&provider, "BEGIN").await;
    run(&provider, &format!("INSERT INTO {table} VALUES (3, 'new')")).await;
    for sql in [
        format!("COPY {table} FROM STDIN"),
        format!("COPY (SELECT * FROM {table}) TO STDOUT WITH (FORMAT csv)"),
        format!("SELECT 1; COPY {table} TO STDOUT"),
    ] {
        let outcome = provider.execute(QueryRequest::new(sql.clone())).await;
        assert!(
            matches!(outcome, Err(CoreError::Unsupported(_))),
            "`{sql}`: {outcome:?}"
        );
    }
    run(&provider, "COMMIT").await;
    assert_eq!(committed(&table, "id = 3").await, CellValue::Int(1));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Deferred work runs when the transaction is committed, so a `COMMIT` can take long enough to be
/// stopped. It takes the whole transaction with it.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_stopped_commit_says_that_the_transaction_is_gone() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    slow_down_commits(&provider, &table).await;
    for commit in ["COMMIT", "COMMIT AND CHAIN"] {
        run(&provider, "BEGIN").await;
        run(&provider, &format!("INSERT INTO {table} VALUES (3, 'new')")).await;
        let outcome = provider
            .execute(QueryRequest::new(commit).with_timeout(Duration::from_millis(300)))
            .await;
        assert!(
            is_query_error(&outcome, "nothing was committed"),
            "{commit}: {outcome:?}"
        );
        // No transaction is open any more.
        run(&provider, &format!("DELETE FROM {table} WHERE id = 1")).await;
        assert_eq!(committed(&table, "id = 1").await, CellValue::Int(0));
        run(
            &provider,
            &format!("INSERT INTO {table} SELECT 1 WHERE false"),
        )
        .await;
    }
    assert_eq!(committed(&table, "id = 3").await, CellValue::Int(0));
    drop_slow_table(&provider, &table).await;
}

/// Creates a trigger that makes every commit of new rows in `table` wait.
async fn slow_down_commits(provider: &PostgresProvider, table: &str) {
    run(
        provider,
        &format!(
            "CREATE FUNCTION {table}_wait() RETURNS trigger LANGUAGE plpgsql
             AS $$ BEGIN PERFORM pg_sleep(30); RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER wait AFTER INSERT OR UPDATE ON {table}
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {table}_wait()"
        ),
    )
    .await;
}

async fn drop_slow_table(provider: &PostgresProvider, table: &str) {
    run(provider, &format!("DROP TABLE {table}")).await;
    run(provider, &format!("DROP FUNCTION {table}_wait")).await;
}

/// Ends the session of `application` from outside while it commits.
async fn terminate_during_commit(admin: &PostgresProvider, application: &str) {
    let terminate = format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE application_name = '{application}' AND state = 'active' AND query ILIKE 'COMMIT%'"
    );
    for _ in 0..100 {
        if !run(admin, &terminate).await.rows.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no commit was running");
}

/// A server that shuts down finishes a commit it has begun, and answers with the same error as one
/// that did not. So the outcome is unknown, and nothing may claim that the changes are gone.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_commit_cut_off_by_the_server_has_an_unknown_outcome() {
    let (Some(mut config), Some(admin)) = (base_config(), connect(false).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&admin).await;
    slow_down_commits(&admin, &table).await;
    config.application_name(&table);
    let provider = PostgresProvider::connect_with_config(config, false)
        .await
        .expect("connect");
    let insert = format!("INSERT INTO {table} VALUES (3, 'new')");
    let is_unknown = |outcome: &Result<TabularResult, CoreError>| {
        matches!(outcome, Err(CoreError::CommitUnknown(_)))
    };

    for commit in ["COMMIT", "COMMIT AND CHAIN"] {
        run(&provider, "BEGIN").await;
        run(&provider, &insert).await;
        let (outcome, ()) = tokio::join!(
            provider.execute(QueryRequest::new(commit)),
            terminate_during_commit(&admin, &table)
        );
        assert!(is_unknown(&outcome), "{commit}: {outcome:?}");
    }
    // The second one would have left a transaction open. What follows must not contradict it.
    let select = QueryRequest::new(format!("SELECT count(*) FROM {table}"));
    let next = provider.execute(select.clone()).await;
    assert!(is_query_error(&next, "may or may not be saved"), "{next:?}");
    let write = provider.execute(QueryRequest::new(insert.clone())).await;
    assert!(
        is_query_error(&write, "may or may not be saved"),
        "{write:?}"
    );
    provider.execute(select).await.expect("look at the data");
    let commit = provider.execute(QueryRequest::new("COMMIT")).await;
    assert!(is_unknown(&commit), "{commit:?}");

    // Inline edits commit over a connection of their own.
    let rows = provider
        .execute(
            QueryRequest::new(format!("SELECT id, value FROM {table} WHERE id = 1"))
                .with_resolve_edit_target(true),
        )
        .await
        .expect("select with edit target");
    let batch = EditBatch {
        target: editable_target(&rows),
        rows: vec![RowEdit {
            key: vec![rows.rows[0][0].clone()],
            cells: vec![CellEdit {
                col: 1,
                old: rows.rows[0][1].clone(),
                new: EditValue::Text(Arc::from("edited")),
            }],
        }],
        read_only: false,
    };
    let (edited, ()) = tokio::join!(
        provider.apply_edits(batch),
        terminate_during_commit(&admin, &table)
    );
    assert!(
        matches!(edited, Err(CoreError::CommitUnknown(_))),
        "{edited:?}"
    );
    drop_slow_table(&admin, &table).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn commit_and_chain_of_a_failed_transaction_leaves_a_new_one_open() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    for (commit, is_open) in [("COMMIT", false), ("COMMIT AND CHAIN", true)] {
        run(&provider, "BEGIN").await;
        let broken = format!("INSERT INTO {table} VALUES (1, 'twice')");
        let broken = provider.execute(QueryRequest::new(broken)).await;
        assert!(broken.is_err(), "{broken:?}");
        let outcome = provider.execute(QueryRequest::new(commit)).await;
        assert!(
            is_query_error(&outcome, "nothing was committed"),
            "{outcome:?}"
        );
        assert_eq!(
            is_query_error(&outcome, "a new transaction is open"),
            is_open,
            "{outcome:?}"
        );
        run(&provider, &format!("DELETE FROM {table} WHERE id = 1")).await;
        run(&provider, "ROLLBACK").await;
        let left = CellValue::Int(i64::from(is_open));
        assert_eq!(committed(&table, "id = 1").await, left, "{commit}");
        run(
            &provider,
            &format!("INSERT INTO {table} VALUES (1, 'back') ON CONFLICT DO NOTHING"),
        )
        .await;
    }
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Without its `search_path` a statement can reach another table of the same name.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_write_waits_when_a_new_connection_has_lost_the_settings() {
    let (Some(provider), Some(admin)) = (connect(false).await, connect(false).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&admin).await;
    let schema = format!("{table}_schema");
    run(
        &admin,
        &format!("CREATE SCHEMA {schema}; CREATE TABLE {schema}.{table} (id int)"),
    )
    .await;
    let delete = format!("DELETE FROM {table}");

    for setting in [
        format!("SET search_path = {schema}"),
        format!("SELECT set_config('search_path', '{schema}', false)"),
    ] {
        run(&provider, &setting).await;
        let pid = session_pid(&provider).await;
        run(&admin, &format!("SELECT pg_terminate_backend({pid})")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        // A read of another tab does not use up the warning.
        run(&provider, "SELECT 1").await;
        let outcome = provider.execute(QueryRequest::new(delete.clone())).await;
        assert!(
            is_query_error(&outcome, "settings"),
            "{setting}: {outcome:?}"
        );
        assert_eq!(committed(&table, "true").await, CellValue::Int(2));
        run(&provider, &setting).await;
        run(&provider, &delete).await;
        assert_eq!(committed(&table, "true").await, CellValue::Int(2));
    }

    // The settings end with `DISCARD ALL`, so there is nothing left to lose.
    run(&provider, "DISCARD ALL").await;
    let pid = session_pid(&provider).await;
    run(&admin, &format!("SELECT pg_terminate_backend({pid})")).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    run(&provider, &delete).await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(0));

    run(&admin, &format!("DROP SCHEMA {schema} CASCADE")).await;
    run(&admin, &format!("DROP TABLE {table}")).await;
}

/// `DEALLOCATE ALL` would also remove the statements the client library uses to look up types.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn the_session_works_after_deallocate_all() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let name = format!("infradeck_enum_{}", unique_suffix());
    let types = ["a", "b", "c"].map(|suffix| format!("{name}_{suffix}"));
    for name in &types {
        run(&provider, &format!("CREATE TYPE {name} AS ENUM ('x')")).await;
    }
    run(&provider, &format!("SELECT 'x'::{}", types[0])).await;
    for (sql, name) in [
        ("DEALLOCATE ALL", &types[1]),
        ("DEALLOCATE PREPARE ALL", &types[2]),
    ] {
        for prepared in ["all1", "\"All\"", "\"we\"\"ird; %I\""] {
            run(&provider, &format!("PREPARE {prepared} AS SELECT 1")).await;
        }
        // Only one of them, although its name starts with `ALL`.
        run(&provider, "DEALLOCATE all1").await;
        run(&provider, "EXECUTE \"All\"").await;
        run(&provider, sql).await;
        let own = run(
            &provider,
            "SELECT count(*) FROM pg_prepared_statements WHERE from_sql",
        )
        .await;
        assert_eq!(own.rows[0][0], CellValue::Int(0), "{sql}");
        run(&provider, &format!("SELECT 'x'::{name}")).await;
    }
    run(&provider, &format!("DROP TYPE {}", types.join(", "))).await;
}

/// The backslash makes it uncertain where the statements end, so the text is sent as it is.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_script_that_starts_with_deallocate_all_runs_completely() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let insert = |id: i64| format!(r"DEALLOCATE ALL; INSERT INTO {table} VALUES ({id}, 'C:\x')");
    run(&provider, &insert(3)).await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(3));

    run(&provider, "BEGIN").await;
    run(&provider, &insert(4)).await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(3));
    run(&provider, r"DEALLOCATE ALL; COMMIT; SELECT 'C:\x'").await;
    assert_eq!(committed(&table, "true").await, CellValue::Int(4));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Sequences do not follow transactions, so a read-only transaction that is switched off halfway
/// cannot undo what happens to them.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_read_only_connection_cannot_switch_its_transaction_to_writable() {
    let (Some(writable), Some(read_only)) = (connect(false).await, connect(true).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let sequence = format!("infradeck_sequence_{}", unique_suffix());
    run(&writable, &format!("CREATE SEQUENCE {sequence}")).await;
    for function in ["set_config", "\"set_config\"", "U&\"\\0073et_config\""] {
        let sql = format!(
            "SELECT {function}('transaction_read_only', NULL, true), setval('{sequence}', 500)"
        );
        let outcome = read_only.execute(QueryRequest::new(sql.clone())).await;
        assert!(
            matches!(outcome, Err(CoreError::ReadOnlyViolation(_))),
            "`{sql}` gave {outcome:?}"
        );
    }
    // The function runs its text as SQL.
    for text in [
        "'SELECT set_config(''transaction_read_only'', NULL, true)'",
        "$$SELECT U&\"\\0073et_config\"('transaction_read_only', NULL, true)$$",
        "U&'SELECT !0073et_config(''transaction_read_only'', NULL, true)' UESCAPE '!'",
    ] {
        let sql = format!(
            "SELECT query_to_xml({text}, true, false, '')::text, setval('{sequence}', 500)"
        );
        let outcome = read_only.execute(QueryRequest::new(sql.clone())).await;
        assert!(
            matches!(outcome, Err(CoreError::ReadOnlyViolation(_))),
            "`{sql}` gave {outcome:?}"
        );
    }
    let last = run(&writable, &format!("SELECT last_value FROM {sequence}")).await;
    assert_eq!(last.rows[0][0], CellValue::Int(1));
    run(&writable, &format!("DROP SEQUENCE {sequence}")).await;
}

/// Inside a transaction a procedure cannot commit, so a stopped one has certainly saved nothing.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_stopped_block_inside_a_transaction_has_saved_nothing() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let block = "DO $$ BEGIN PERFORM pg_sleep(30); END $$";
    let stopped = |sql: &str| QueryRequest::new(sql).with_timeout(Duration::from_millis(300));
    run(&provider, "BEGIN").await;
    let outcome = provider.execute(stopped(block)).await;
    assert!(matches!(outcome, Err(CoreError::Timeout)), "{outcome:?}");
    run(&provider, "ROLLBACK").await;

    // On its own it could have. The same goes for a script that ends the open transaction.
    let script = "ROLLBACK; SELECT pg_sleep(30)";
    for (sql, in_transaction) in [(block, false), (script, true)] {
        if in_transaction {
            run(&provider, "BEGIN").await;
        }
        let outcome = provider.execute(stopped(sql)).await;
        assert!(
            matches!(outcome, Err(CoreError::CommitUnknown(_))),
            "`{sql}`: {outcome:?}"
        );
    }
}

/// Nobody pressed Stop, so "cancelled" would leave the user without an explanation.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_timeout_set_on_the_server_is_explained() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    run(&provider, "SET statement_timeout = '200ms'").await;
    let slow = QueryRequest::new("SELECT pg_sleep(30)");
    let outcome = provider.execute(slow.clone()).await;
    assert!(is_query_error(&outcome, "57014"), "{outcome:?}");

    // Infradeck's own time limit is still a timeout, also where the server knows about it.
    run(&provider, "RESET statement_timeout").await;
    for read_only in [false, true] {
        let limited = slow
            .clone()
            .with_read_only(read_only)
            .with_timeout(Duration::from_millis(200));
        let outcome = provider.execute(limited).await;
        assert!(matches!(outcome, Err(CoreError::Timeout)), "{outcome:?}");
    }
}

/// Reading only the first rows through a cursor would lock only those.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn locking_rows_in_a_transaction_ignores_the_row_limit() {
    let (Some(provider), Some(other)) = (connect(false).await, connect(false).await) else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let fill = format!("INSERT INTO {table} SELECT n, 'more' FROM generate_series(3, 50) n");
    run(&provider, &fill).await;
    let free = format!("SELECT count(*) FROM (SELECT FROM {table} FOR UPDATE SKIP LOCKED) t");

    run(&provider, "BEGIN").await;
    let lock = QueryRequest::new(format!("SELECT * FROM {table} FOR UPDATE")).with_max_rows(5);
    let locked = provider.execute(lock).await.expect("lock");
    assert_eq!((locked.rows.len(), locked.truncated), (5, true));
    assert_eq!(run(&other, &free).await.rows[0][0], CellValue::Int(0));
    // A failed read must not give the locks back.
    let failed = provider.execute(QueryRequest::new("SELECT 1/0")).await;
    assert!(is_query_error(&failed, "division by zero"), "{failed:?}");
    assert_eq!(run(&other, &free).await.rows[0][0], CellValue::Int(0));
    run(&provider, "ROLLBACK").await;
    assert_eq!(run(&other, &free).await.rows[0][0], CellValue::Int(50));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn the_session_works_after_discard_all() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let name = format!("infradeck_enum_{}", unique_suffix());
    for name in [format!("{name}_a"), format!("{name}_b")] {
        run(&provider, &format!("CREATE TYPE {name} AS ENUM ('x')")).await;
    }
    run(&provider, &format!("SELECT 'x'::{name}_a")).await;
    run(&provider, "DISCARD ALL").await;
    // The client library looks up types it does not know with statements of its own.
    run(&provider, &format!("SELECT 'x'::{name}_b")).await;
    run(&provider, &format!("DROP TYPE {name}_a, {name}_b")).await;
}

/// What the proxy of [`through_proxy`] does with new connections.
#[derive(Debug, Clone, Copy, PartialEq)]
enum NewConnections {
    Forwarded,
    /// Forwarded, but the client is never told that the server has closed the connection.
    KeptOpen,
    /// Accepted and never answered.
    Ignored,
    /// The same, and nothing passes through older connections either. They end with this state.
    Stalled,
    /// Forwarded until a `COMMIT` has succeeded. Its answer is lost: the client gets the error that
    /// PgBouncer sends when the connection to the server breaks.
    CutOffAtCommit,
}

/// Forwards for [`NewConnections::CutOffAtCommit`].
async fn cut_off_at_commit(mut client: TcpStream, mut server: impl AsyncRead + AsyncWrite + Unpin) {
    let (mut from_client, mut from_server) = (vec![0; 65536], vec![0; 65536]);
    loop {
        tokio::select! {
            read = client.read(&mut from_client) => match read {
                Ok(len @ 1..) => server.write_all(&from_client[..len]).await.expect("server"),
                _ => return,
            },
            read = server.read(&mut from_server) => match read {
                Ok(len @ 1..) => {
                    let answer = &from_server[..len];
                    if answer.windows(7).any(|tag| tag == b"COMMIT\0") {
                        // There is no `V` field with the severity, unlike in a server's error.
                        let fields = b"SFATAL\0C08P01\0Mserver conn crashed?\0\0";
                        let len = u32::try_from(fields.len() + 4).expect("length");
                        let mut error = vec![b'E'];
                        error.extend(len.to_be_bytes());
                        error.extend(fields);
                        let _ = client.write_all(&error).await;
                        return;
                    }
                    if client.write_all(answer).await.is_err() {
                        return;
                    }
                }
                _ => return,
            },
        }
    }
}

/// Starts a proxy in front of the test server and returns the configuration that uses it.
async fn through_proxy() -> Option<(Config, watch::Sender<NewConnections>)> {
    async fn forward(
        mut client: TcpStream,
        mut server: impl AsyncRead + AsyncWrite + Unpin,
        mut mode: watch::Receiver<NewConnections>,
    ) {
        let how = *mode.borrow();
        if how == NewConnections::CutOffAtCommit {
            return cut_off_at_commit(client, server).await;
        }
        if how == NewConnections::Forwarded {
            let stalled = async {
                let stalled = mode.wait_for(|mode| *mode == NewConnections::Stalled);
                if stalled.await.is_err() {
                    // The test no longer controls the proxy.
                    std::future::pending::<()>().await;
                }
            };
            let is_stalled = tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client, &mut server) => false,
                () = stalled => true,
            };
            if is_stalled {
                let _ = mode.wait_for(|mode| *mode != NewConnections::Stalled).await;
            }
            return;
        }
        let (mut from_client, mut to_client) = client.split();
        let (mut from_server, mut to_server) = tokio::io::split(server);
        let _ = tokio::join!(
            tokio::io::copy(&mut from_client, &mut to_server),
            tokio::io::copy(&mut from_server, &mut to_client),
        );
        std::future::pending::<()>().await;
    }

    let direct = base_config()?;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
    let mut config = Config::new();
    config
        .host("127.0.0.1")
        .port(listener.local_addr().expect("proxy address").port())
        .user(direct.get_user().expect("user"))
        .ssl_mode(direct.get_ssl_mode());
    if let Some(database) = direct.get_dbname() {
        config.dbname(database);
    }
    if let Some(password) = direct.get_password() {
        config.password(password);
    }

    let port = direct.get_ports().first().copied().unwrap_or(5432);
    let host = direct.get_hosts()[0].clone();
    let (sender, mode) = watch::channel(NewConnections::Forwarded);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let (mode, host) = (mode.clone(), host.clone());
            tokio::spawn(async move {
                let how = *mode.borrow();
                if matches!(how, NewConnections::Ignored | NewConnections::Stalled) {
                    let _open = client;
                    return std::future::pending().await;
                }
                match host {
                    Host::Tcp(name) => {
                        let server = TcpStream::connect((name, port)).await.expect("server");
                        forward(client, server, mode).await;
                    }
                    #[cfg(unix)]
                    Host::Unix(directory) => {
                        let path = directory.join(format!(".s.PGSQL.{port}"));
                        let server = tokio::net::UnixStream::connect(path).await;
                        forward(client, server.expect("server"), mode).await;
                    }
                }
            });
        }
    });
    Some((config, sender))
}

/// A connection pooler can lose the server after a commit. Its error looks like any other one, but
/// says nothing about the changes.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_commit_lost_behind_a_pooler_has_an_unknown_outcome() {
    let (Some((config, new_connections)), Some(admin)) =
        (through_proxy().await, connect(false).await)
    else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    if config.get_ssl_mode() == SslMode::Require {
        eprintln!("skipping: the proxy cannot read an encrypted connection");
        return;
    }
    new_connections.send_replace(NewConnections::CutOffAtCommit);
    let provider = PostgresProvider::connect_with_config_mode(config, false, TlsMode::Disable)
        .await
        .expect("connect");
    let table = create_transaction_table(&admin).await;
    run(&provider, "BEGIN").await;
    run(&provider, &format!("INSERT INTO {table} VALUES (3, 'new')")).await;
    let commit = provider.execute(QueryRequest::new("COMMIT")).await;
    assert!(
        matches!(commit, Err(CoreError::CommitUnknown(_))),
        "{commit:?}"
    );
    assert_eq!(committed(&table, "id = 3").await, CellValue::Int(1));

    let name = format!("{table}_role");
    let change = RoleChange {
        original: None,
        desired: RoleSpec {
            name: name.clone(),
            comment: None,
            attributes: RoleAttributes::default(),
            grants: Default::default(),
        },
        password: None,
    };
    let changed = provider.apply_role_change(change).await;
    assert!(
        matches!(changed, Err(CoreError::CommitUnknown(_))),
        "{changed:?}"
    );
    run(&admin, &format!("DROP ROLE {name}")).await;
    run(&admin, &format!("DROP TABLE {table}")).await;
}

/// Infradeck waits for the server to close the connection of a cancel request. Some proxies keep it
/// open, and that must neither block the console nor cost the user their session.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn stopping_works_behind_a_proxy_that_keeps_connections_open() {
    let Some((config, new_connections)) = through_proxy().await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let provider = PostgresProvider::connect_with_config(config, false)
        .await
        .expect("connect through the proxy");
    let table = create_transaction_table(&provider).await;
    let slow = QueryRequest::new("SELECT pg_sleep(30)").with_timeout(Duration::from_millis(200));

    run(&provider, &format!("SET search_path = {table}, public")).await;
    new_connections.send_replace(NewConnections::KeptOpen);
    let started = Instant::now();
    let outcome = provider.execute(slow.clone()).await;
    assert!(matches!(outcome, Err(CoreError::Timeout)), "{outcome:?}");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(4), "took {took:?}");
    let search_path = run(&provider, "SHOW search_path").await;
    assert_eq!(text(&search_path.rows[0][0]), format!("{table}, public"));

    run(&provider, "BEGIN").await;
    run(&provider, &format!("INSERT INTO {table} VALUES (3, 'new')")).await;
    let outcome = provider.execute(slow).await;
    assert!(matches!(outcome, Err(CoreError::Timeout)), "{outcome:?}");
    run(&provider, "COMMIT").await;
    assert_eq!(committed(&table, "id = 3").await, CellValue::Int(1));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// Infradeck gives up a connection that no longer answers, and the transaction goes with it. Whoever
/// only reads "cancelled" would go on as if it were still open.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn ending_a_transaction_over_a_dead_connection_is_not_just_cancelled() {
    let Some((config, new_connections)) = through_proxy().await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let provider = PostgresProvider::connect_with_config(config, false)
        .await
        .expect("connect through the proxy");
    let table = create_transaction_table(&provider).await;
    let insert = |id: i32| format!("INSERT INTO {table} VALUES ({id}, 'new')");
    let end_over_dead_connection = async |end: &str| {
        run(&provider, "BEGIN").await;
        run(&provider, &insert(3)).await;
        new_connections.send_replace(NewConnections::Stalled);
        let end = QueryRequest::new(end).with_timeout(Duration::from_millis(200));
        let outcome = provider.execute(end).await;
        new_connections.send_replace(NewConnections::Forwarded);
        outcome
    };

    let outcome = end_over_dead_connection("COMMIT").await;
    assert!(
        is_query_error(&outcome, "nothing was committed"),
        "{outcome:?}"
    );
    run(&provider, &insert(4)).await;

    let outcome = end_over_dead_connection("ROLLBACK").await;
    assert!(matches!(outcome, Err(CoreError::Timeout)), "{outcome:?}");
    let write = provider.execute(QueryRequest::new(insert(5))).await;
    assert!(is_query_error(&write, "connection was lost"), "{write:?}");
    run(&provider, "ROLLBACK").await;
    run(&provider, &insert(6)).await;

    assert_eq!(committed(&table, "id IN (3, 5)").await, CellValue::Int(0));
    assert_eq!(committed(&table, "id IN (4, 6)").await, CellValue::Int(2));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// The statement ends by itself while the cancel request hangs in the network. What it did counts,
/// and so does the transaction around it.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_statement_that_ends_before_a_lost_stop_still_counts() {
    let Some((config, new_connections)) = through_proxy().await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let provider = PostgresProvider::connect_with_config(config, false)
        .await
        .expect("connect through the proxy");
    let table = create_transaction_table(&provider).await;
    new_connections.send_replace(NewConnections::Ignored);
    // The end comes late, but before Infradeck gives up on the connection.
    let slow_insert = |id: i32| {
        QueryRequest::new(format!(
            "INSERT INTO {table} SELECT {id}, 'new' FROM pg_sleep(3.2)"
        ))
        .with_timeout(Duration::from_millis(200))
    };
    provider.execute(slow_insert(3)).await.expect("alone");
    run(&provider, "BEGIN").await;
    run(&provider, &format!("INSERT INTO {table} VALUES (4, 'new')")).await;
    provider.execute(slow_insert(5)).await.expect("transaction");
    run(&provider, "COMMIT").await;
    assert_eq!(committed(&table, "id > 2").await, CellValue::Int(3));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

/// A column called `key` right before `UPDATE` looks like the end of `FOR NO KEY UPDATE`.
#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn an_update_after_a_common_table_expression_is_a_write() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let table = create_transaction_table(&provider).await;
    let update = format!(
        "WITH s AS (SELECT id AS key FROM {table} GROUP BY key)
         UPDATE {table} SET value = 'new' FROM s WHERE id = s.key"
    );
    for in_transaction in [false, true] {
        if in_transaction {
            run(&provider, "BEGIN").await;
        }
        assert_eq!(run(&provider, &update).await.rows_affected, Some(2));
        if in_transaction {
            run(&provider, "COMMIT").await;
        }
    }
    assert_eq!(committed(&table, "value = 'new'").await, CellValue::Int(2));
    run(&provider, &format!("DROP TABLE {table}")).await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn the_time_limit_includes_a_new_connection() {
    let (Some((config, new_connections)), Some(admin)) =
        (through_proxy().await, connect(false).await)
    else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    let provider = PostgresProvider::connect_with_config(config, false)
        .await
        .expect("connect through the proxy");
    let pid = session_pid(&provider).await;
    new_connections.send_replace(NewConnections::Ignored);
    run(&admin, &format!("SELECT pg_terminate_backend({pid})")).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let query = QueryRequest::new("SELECT 1").with_timeout(Duration::from_millis(300));
    let outcome = tokio::time::timeout(Duration::from_secs(10), provider.execute(query)).await;
    let outcome = outcome.expect("the time limit applies");
    assert!(matches!(outcome, Err(CoreError::Timeout)), "{outcome:?}");

    new_connections.send_replace(NewConnections::Forwarded);
    run(&provider, "SELECT 1").await;
}

/// The proxy without its host, so that a test can name the host in its own way. Dropping the sender
/// is harmless: the proxy goes on as it is.
async fn proxy_without_host() -> Option<Config> {
    let (proxy, _) = through_proxy().await?;
    let mut config = Config::new();
    config
        .user(proxy.get_user().expect("user"))
        .ssl_mode(proxy.get_ssl_mode())
        .port(proxy.get_ports()[0]);
    if let Some(database) = proxy.get_dbname() {
        config.dbname(database);
    }
    if let Some(password) = proxy.get_password() {
        config.password(password);
    }
    Some(config)
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn an_unknown_host_does_not_hide_the_next_one() {
    let Some(mut config) = proxy_without_host().await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    config.host("infradeck-test.invalid").host("127.0.0.1");
    let provider = PostgresProvider::connect_with_config(config, false).await;
    run(&provider.expect("second host"), "SELECT 1").await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn a_host_address_is_used_instead_of_the_name() {
    let Some(mut config) = proxy_without_host().await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    config
        .host("infradeck-test.invalid")
        .hostaddr("127.0.0.1".parse().expect("address"));
    let provider = PostgresProvider::connect_with_config(config, false).await;
    run(&provider.expect("address"), "SELECT 1").await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_TEST_POSTGRES_URL"]
async fn the_server_has_to_offer_the_wanted_kind_of_session() {
    let Some(mut config) = proxy_without_host().await else {
        eprintln!("skipping: INFRADECK_TEST_POSTGRES_URL is not set");
        return;
    };
    config.host("127.0.0.1");
    for (wanted, fits) in [
        (TargetSessionAttrs::ReadWrite, true),
        (TargetSessionAttrs::ReadOnly, false),
    ] {
        config.target_session_attrs(wanted);
        let outcome = PostgresProvider::connect_with_config(config.clone(), false).await;
        assert_eq!(outcome.is_ok(), fits, "{wanted:?}: {:?}", outcome.err());
    }
}
