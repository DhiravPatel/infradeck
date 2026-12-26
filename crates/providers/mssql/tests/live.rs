//! Live SQL Server integration tests.
//!
//! These tests are ignored by default. Run them against a disposable database with an ADO.NET
//! connection string:
//!
//! ```text
//! INFRADECK_MSSQL_URL='server=tcp:localhost,1433;user=sa;password=...;TrustServerCertificate=true' \
//!   cargo test -p infradeck-provider-mssql --test live -- --ignored
//! ```

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use infradeck_core::{
    CancellationToken, CellEdit, CellValue, ConnectionProvider, CoreError, DiagramScope, EditBatch,
    EditTarget, EditValue, Editability, ExplainMode, ExplainRequest, QueryRequest, RowEdit,
    SqlProvider, TableId, TableRef, TabularResult,
};
use infradeck_provider_mssql::MssqlProvider;

fn base_config() -> Option<tiberius::Config> {
    let url = std::env::var("INFRADECK_MSSQL_URL").ok()?;
    Some(
        tiberius::Config::from_ado_string(&url)
            .expect("INFRADECK_MSSQL_URL must be a valid ADO.NET connection string"),
    )
}

async fn connect(read_only: bool) -> Option<MssqlProvider> {
    let config = base_config()?;
    Some(
        MssqlProvider::connect_with_config(config, read_only)
            .await
            .expect("failed to connect to INFRADECK_MSSQL_URL"),
    )
}

fn text(cell: &CellValue) -> &str {
    match cell {
        CellValue::Text(value) => value,
        other => panic!("expected text, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn connects_and_runs_a_query() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    provider.test_connection().await.expect("ping");

    let result = provider
        .execute(QueryRequest::new("SELECT 1 AS one, 'Ayşe' AS name"))
        .await
        .expect("select");
    assert_eq!(result.columns.len(), 2);
    assert_eq!(result.columns[0].name, "one");
    assert_eq!(result.rows[0][0], CellValue::Int(1));
    assert_eq!(text(&result.rows[0][1]), "Ayşe");

    provider.disconnect().await.expect("disconnect");
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn lists_catalogs() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let databases = provider.list_databases().await.expect("list databases");
    assert!(!databases.is_empty());

    let tables = provider.list_tables(None).await.expect("list tables");
    assert!(tables.iter().all(|table| !table.kind.is_empty()));
    assert!(
        tables
            .iter()
            .all(|table| table.kind == "table" || table.kind == "view")
    );

    if let Some(table) = tables.iter().find(|table| table.kind == "table") {
        let columns = provider
            .describe_table(table)
            .await
            .expect("describe table");
        assert!(!columns.is_empty());
        assert!(columns.iter().all(|column| !column.name.is_empty()));
    }

    let preview = provider.preview_sql(
        &TableRef {
            schema: Some("sys".to_string()),
            name: "objects".to_string(),
            kind: "view".to_string(),

            row_estimate: None,
        },
        5,
    );
    assert_eq!(preview, "SELECT TOP (5) * FROM [sys].[objects]");
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn applies_max_rows_and_blocks_writes_in_read_only_mode() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let result = provider
        .execute(QueryRequest::new("SELECT TOP (50) object_id FROM sys.objects").with_max_rows(10))
        .await
        .expect("limited select");
    assert_eq!(result.row_count(), 10);
    assert!(result.truncated);

    let Some(read_only) = connect(true).await else {
        return;
    };
    assert!(matches!(
        read_only
            .execute(QueryRequest::new("DELETE FROM [sys].[objects]"))
            .await,
        Err(CoreError::ReadOnlyViolation(_))
    ));
}

async fn create_object_inspection_schema(provider: &MssqlProvider, schema: &str) {
    provider
        .execute(QueryRequest::new(format!("CREATE SCHEMA [{schema}]")))
        .await
        .expect("create schema");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE [{schema}].[parents] (\
                 org_id int NOT NULL, \
                 id int NOT NULL, \
                 name nvarchar(50) NOT NULL CONSTRAINT [df_parents_name] DEFAULT (N'x'), \
                 CONSTRAINT [pk_parents] PRIMARY KEY (org_id, id)\
             )"
        )))
        .await
        .expect("create parents");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE [{schema}].[children] (\
                 org_id int NOT NULL, \
                 parent_id int NOT NULL, \
                 seq int NOT NULL, \
                 note nvarchar(max) NULL, \
                 amount decimal(18,2) NULL, \
                 CONSTRAINT [pk_children] PRIMARY KEY (org_id, parent_id, seq), \
                 CONSTRAINT [fk_children_parent] FOREIGN KEY (org_id, parent_id) \
                     REFERENCES [{schema}].[parents] (org_id, id)\
             )"
        )))
        .await
        .expect("create children");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE INDEX [ix_children_note] ON [{schema}].[children] (parent_id) INCLUDE (note)"
        )))
        .await
        .expect("create index");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO [{schema}].[parents] (org_id, id, name) VALUES (1, 10, N'root')"
        )))
        .await
        .expect("insert parent");
}

async fn drop_object_inspection_schema(provider: &MssqlProvider, schema: &str) {
    let _ = provider
        .execute(QueryRequest::new(format!(
            "DROP TABLE [{schema}].[children]"
        )))
        .await;
    let _ = provider
        .execute(QueryRequest::new(format!(
            "DROP TABLE [{schema}].[parents]"
        )))
        .await;
    let _ = provider
        .execute(QueryRequest::new(format!("DROP SCHEMA [{schema}]")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn describes_objects_with_composite_keys_indexes_and_defaults() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };
    let schema = format!("infradeck_obj_{}", unique_suffix());
    create_object_inspection_schema(&provider, &schema).await;

    let parents = provider
        .describe_object(&format!("[{schema}].[parents]"))
        .await
        .expect("describe parents");
    assert_eq!(parents.schema, schema);
    assert_eq!(parents.name, "parents");
    assert_eq!(parents.kind, "table");
    assert!(parents.row_estimate.is_some());
    assert!(
        parents
            .columns
            .iter()
            .any(|column| column.name == "name" && column.default.is_some())
    );
    assert!(
        parents
            .columns
            .iter()
            .any(|column| { column.name == "id" && column.is_pk && column.sql_type == "int" })
    );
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
    assert!(
        children
            .columns
            .iter()
            .any(|column| column.name == "note" && column.sql_type == "nvarchar(max)")
    );
    assert!(
        children
            .columns
            .iter()
            .any(|column| column.name == "amount" && column.sql_type == "decimal(18,2)")
    );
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
        .find(|index| index.name == "ix_children_note")
        .expect("include index");
    assert_eq!(index.columns, vec!["parent_id"]);
    assert_eq!(index.included, vec!["note"]);
    assert!(!index.primary);
    let primary = children
        .indexes
        .iter()
        .find(|index| index.name == "pk_children")
        .expect("primary key index");
    assert!(primary.primary);
    assert_eq!(primary.columns, vec!["org_id", "parent_id", "seq"]);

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
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn loads_diagrams_for_schema_and_table_scopes() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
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

fn unique_suffix() -> String {
    format!(
        "{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    )
}

fn editable_target(result: &TabularResult) -> Arc<EditTarget> {
    match &result.editability {
        Editability::Editable(target) => target.clone(),
        other => panic!("expected editable target, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn inline_edit_happy_path_and_alias_swap() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let table = format!("infradeck_edit_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE dbo.{table} (id int PRIMARY KEY, name nvarchar(100) NOT NULL, \
             score int NULL, note nvarchar(200) NULL, day date NULL, moment datetime2(7) NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO dbo.{table} (id, name, score, note, day, moment) VALUES \
             (1, N'alpha', 10, NULL, '2026-01-01', '2026-01-01 00:00:00'), \
             (2, N'beta', 20, N'keep', '2026-02-02', '2026-02-02 00:00:00')"
        )))
        .await
        .expect("insert rows");

    let result = provider
        .execute(
            QueryRequest::new(format!(
                "SELECT id, name, score, note, day, moment FROM dbo.{table} WHERE id = 1"
            ))
            .with_resolve_edit_target(true),
        )
        .await
        .expect("select with edit target");
    let target = editable_target(&result);
    assert_eq!(target.key, vec![0]);
    assert_eq!(target.columns.len(), 6);
    assert!(target.columns[0].as_ref().expect("id").editable.is_err());
    assert_eq!(target.columns[1].as_ref().expect("name").name, "name");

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
                CellEdit {
                    col: 4,
                    old: result.rows[0][4].clone(),
                    new: EditValue::Text(Arc::from("2026-12-17")),
                },
                CellEdit {
                    col: 5,
                    old: result.rows[0][5].clone(),
                    new: EditValue::Text(Arc::from("2026-12-17 12:34:56.1234567")),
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
    assert_eq!(outcome.rows[0][3], CellValue::text("2026-12-17"));
    assert_eq!(
        outcome.rows[0][4],
        CellValue::text("2026-12-17 12:34:56.1234567")
    );

    let aliased = provider
        .execute(
            QueryRequest::new(format!(
                "SELECT t.name AS display_name, t.id AS ident, t.score AS points \
                 FROM dbo.{table} AS t WHERE t.id = 2"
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
        .execute(QueryRequest::new(format!("DROP TABLE dbo.{table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn inline_edit_rejects_views_and_handles_triggers() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let suffix = unique_suffix();
    let table = format!("infradeck_edit_{suffix}");
    let view = format!("infradeck_edit_view_{suffix}");
    let trigger = format!("infradeck_edit_trg_{suffix}");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE dbo.{table} (id int PRIMARY KEY, name nvarchar(100) NOT NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO dbo.{table} (id, name) VALUES (1, N'alpha')"
        )))
        .await
        .expect("insert row");
    provider
        .execute(QueryRequest::new(format!(
            "CREATE VIEW dbo.{view} AS SELECT id, name FROM dbo.{table}"
        )))
        .await
        .expect("create view");

    let view_result = provider
        .execute(
            QueryRequest::new(format!("SELECT id, name FROM dbo.{view}"))
                .with_resolve_edit_target(true),
        )
        .await
        .expect("select view");
    assert!(
        matches!(view_result.editability, Editability::Unavailable(_)),
        "views must not be editable: {:?}",
        view_result.editability
    );

    provider
        .execute(QueryRequest::new(format!(
            "CREATE TRIGGER dbo.{trigger} ON dbo.{table} AFTER UPDATE AS BEGIN \
             SET NOCOUNT ON; \
             IF EXISTS (SELECT 1 FROM inserted WHERE name = N'blocked') BEGIN \
                 RAISERROR(N'blocked by trigger', 16, 1); \
                 ROLLBACK TRANSACTION; \
                 RETURN; \
             END; \
             SELECT 1 AS noise; \
             END"
        )))
        .await
        .expect("create trigger");

    let result = provider
        .execute(
            QueryRequest::new(format!("SELECT id, name FROM dbo.{table}"))
                .with_resolve_edit_target(true),
        )
        .await
        .expect("select for trigger");
    let target = editable_target(&result);
    let outcome = provider
        .apply_edits(EditBatch {
            target: target.clone(),
            rows: vec![RowEdit {
                key: vec![CellValue::Int(1)],
                cells: vec![CellEdit {
                    col: 1,
                    old: result.rows[0][1].clone(),
                    new: EditValue::Text(Arc::from("ok")),
                }],
            }],
            read_only: false,
        })
        .await
        .expect("trigger emitting a result set must not hide @@ROWCOUNT");
    assert_eq!(outcome.rows[0][0], CellValue::text("ok"));

    let error = provider
        .apply_edits(EditBatch {
            target,
            rows: vec![RowEdit {
                key: vec![CellValue::Int(1)],
                cells: vec![CellEdit {
                    col: 1,
                    old: CellValue::text("ok"),
                    new: EditValue::Text(Arc::from("blocked")),
                }],
            }],
            read_only: false,
        })
        .await
        .expect_err("trigger must reject the edit");
    assert!(
        matches!(error, CoreError::Query(_) | CoreError::Connection(_)),
        "{error:?}"
    );
    let check = provider
        .execute(QueryRequest::new(format!(
            "SELECT name FROM dbo.{table} WHERE id = 1"
        )))
        .await
        .expect("check row");
    assert_eq!(check.rows[0][0], CellValue::text("ok"));

    let _ = provider
        .execute(QueryRequest::new(format!("DROP VIEW dbo.{view}")))
        .await;
    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE dbo.{table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn inline_edit_conflict_rolls_back_batch() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let table = format!("infradeck_edit_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE dbo.{table} (id int PRIMARY KEY, name nvarchar(100) NOT NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO dbo.{table} (id, name) VALUES (1, N'alpha'), (2, N'beta')"
        )))
        .await
        .expect("insert rows");
    let result = provider
        .execute(
            QueryRequest::new(format!("SELECT id, name FROM dbo.{table} ORDER BY id"))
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
            "SELECT id, name FROM dbo.{table} ORDER BY id"
        )))
        .await
        .expect("check rows");
    assert_eq!(check.rows[0][1], CellValue::text("alpha"));
    assert_eq!(check.rows[1][1], CellValue::text("beta"));

    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE dbo.{table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn explain_dml_rolls_back_and_keeps_connection_clean() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let table = format!("infradeck_explain_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE dbo.{table} (id int PRIMARY KEY, name nvarchar(100) NOT NULL)"
        )))
        .await
        .expect("create table");
    provider
        .execute(QueryRequest::new(format!(
            "INSERT INTO dbo.{table} (id, name) VALUES (1, N'alpha')"
        )))
        .await
        .expect("insert row");

    for mode in [ExplainMode::Estimated, ExplainMode::Actual] {
        let plan = provider
            .explain(ExplainRequest::new(
                format!("INSERT INTO dbo.{table} (id, name) VALUES (2, N'ghost')"),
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
            format!("UPDATE dbo.{table} SET name = N'changed' WHERE id = 1"),
            ExplainMode::Actual,
        ))
        .await
        .expect("explain update");
    assert_eq!(plan.mode, ExplainMode::Actual);

    let check = provider
        .execute(QueryRequest::new(format!(
            "SELECT id, name FROM dbo.{table} ORDER BY id"
        )))
        .await
        .expect("check table contents");
    assert_eq!(check.row_count(), 1);
    assert_eq!(check.rows[0][0], CellValue::Int(1));
    assert_eq!(text(&check.rows[0][1]), "alpha");

    let after = provider
        .execute(QueryRequest::new("SELECT 42 AS answer"))
        .await
        .expect("execute after explain");
    assert_eq!(after.columns.len(), 1);
    assert_eq!(after.columns[0].name, "answer");
    assert_eq!(after.rows[0][0], CellValue::Int(42));

    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE dbo.{table}")))
        .await;
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn explain_multi_statement_script_leaves_table_intact() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let table = format!("infradeck_explain_drop_{}", unique_suffix());
    provider
        .execute(QueryRequest::new(format!(
            "CREATE TABLE dbo.{table} (id int PRIMARY KEY)"
        )))
        .await
        .expect("create table");

    for mode in [ExplainMode::Estimated, ExplainMode::Actual] {
        let outcome = provider
            .explain(ExplainRequest::new(
                format!("SELECT 1; DROP TABLE dbo.{table}"),
                mode,
            ))
            .await;
        if let Ok(plan) = outcome {
            assert_eq!(plan.mode, mode);
        }
    }

    provider
        .execute(QueryRequest::new(format!(
            "SELECT COUNT(*) AS n FROM dbo.{table}"
        )))
        .await
        .expect("table must still exist");

    let _ = provider
        .execute(QueryRequest::new(format!("DROP TABLE dbo.{table}")))
        .await;
}

/// Runs a statement of the test itself, which must succeed.
async fn run(provider: &MssqlProvider, sql: &str) -> TabularResult {
    provider
        .execute(QueryRequest::new(sql))
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"))
}

/// First value of the first row of `sql`.
async fn value(provider: &MssqlProvider, sql: &str) -> CellValue {
    run(provider, sql).await.rows[0][0].clone()
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn returns_every_result_set_in_order_with_its_own_row_limit() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let script = "DECLARE @n int = 7;\n\
                  SELECT @n AS first;\n\
                  SELECT TOP (5) object_id AS second FROM sys.all_objects;\n\
                  GO\n\
                  SELECT 'x' AS third WHERE 1 = 0;";
    let first = provider
        .execute(
            QueryRequest::new(script)
                .with_max_rows(3)
                .with_resolve_edit_target(true),
        )
        .await
        .expect("script");
    assert_eq!(first.columns[0].name, "first");
    assert_eq!(first.rows, [[CellValue::Int(7)]]);
    assert!(!first.truncated);
    assert!(matches!(first.editability, Editability::Unavailable(_)));

    let [second, third] = first.more_results.as_slice() else {
        panic!("expected two more results: {:?}", first.more_results);
    };
    assert_eq!(second.columns[0].name, "second");
    assert_eq!(second.rows.len(), 3);
    assert!(second.truncated);
    assert_eq!(third.columns[0].name, "third");
    assert!(third.rows.is_empty());
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn module_definitions_run_as_one_batch() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    let procedure = format!("[dbo].[infradeck_two_sets_{}]", unique_suffix());
    run(
        &provider,
        &format!(
            "CREATE PROCEDURE {procedure} AS\nBEGIN\n  SELECT 1 AS a;\n  SELECT 2 AS b;\nEND;\nGO"
        ),
    )
    .await;
    let result = provider
        .execute(QueryRequest::new(format!("EXEC {procedure}")))
        .await;
    run(&provider, &format!("DROP PROCEDURE {procedure}")).await;

    let first = result.expect("execute the procedure");
    assert_eq!(first.rows, [[CellValue::Int(1)]]);
    assert_eq!(first.more_results.len(), 1);
    assert_eq!(first.more_results[0].rows, [[CellValue::Int(2)]]);
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn read_only_requests_keep_an_open_user_transaction() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    run(&provider, "USE tempdb").await;
    run(
        &provider,
        "CREATE TABLE #infradeck_tran (id int NOT NULL);\n\
         BEGIN TRAN;\n\
         INSERT INTO #infradeck_tran (id) VALUES (1);",
    )
    .await;

    let read_only = |sql: &str| QueryRequest::new(sql).with_read_only(true);
    let result = provider
        .execute(read_only("SELECT DB_NAME() AS name"))
        .await
        .expect("read-only select");
    assert_eq!(text(&result.rows[0][0]), "tempdb");
    provider
        .execute(read_only("SELECT 1 / 0 AS broken"))
        .await
        .expect_err("a failing read-only request");

    assert_eq!(
        value(&provider, "SELECT @@TRANCOUNT AS n").await,
        CellValue::Int(1)
    );
    run(&provider, "COMMIT").await;
    assert_eq!(
        value(&provider, "SELECT COUNT(*) AS n FROM #infradeck_tran").await,
        CellValue::Int(1)
    );
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn read_only_requests_restore_the_session_settings() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };

    const XACT_ABORT: &str = "SELECT CASE WHEN @@OPTIONS & 16384 <> 0 THEN 1 ELSE 0 END AS n";
    for (setting, expected) in [("ON", 1), ("OFF", 0)] {
        run(&provider, &format!("SET XACT_ABORT {setting}")).await;
        for sql in ["SELECT 1 AS n", "SELECT 1 / 0 AS n"] {
            let request = QueryRequest::new(sql).with_read_only(true);
            let _ = provider.execute(request).await;
            assert_eq!(
                value(&provider, XACT_ABORT).await,
                CellValue::Int(expected),
                "XACT_ABORT {setting} after {sql}"
            );
        }
    }

    // The limit of the user is lower than Infradeck's, and it must still apply afterwards.
    run(&provider, "SET ROWCOUNT 2").await;
    for _ in 0..2 {
        let rows = provider
            .execute(
                QueryRequest::new("SELECT object_id FROM sys.all_objects")
                    .with_read_only(true)
                    .with_max_rows(10),
            )
            .await
            .expect("select")
            .rows;
        assert_eq!(rows.len(), 2);
    }
    let databases = provider.list_databases().await.expect("databases");
    assert!(databases.len() > 2, "the catalog is cut: {databases:?}");
}

#[tokio::test]
#[ignore = "requires INFRADECK_MSSQL_URL"]
async fn a_request_cancelled_while_it_waits_never_runs() {
    let Some(provider) = connect(false).await else {
        eprintln!("skipping: INFRADECK_MSSQL_URL is not set");
        return;
    };
    let provider = Arc::new(provider);
    let table = format!("[dbo].[infradeck_cancel_{}]", unique_suffix());
    run(
        &provider,
        &format!("CREATE TABLE {table} (id int NOT NULL)"),
    )
    .await;

    let busy = tokio::spawn({
        let provider = provider.clone();
        async move {
            let request = QueryRequest::new("WAITFOR DELAY '00:00:03'");
            provider.execute(request).await
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let token = CancellationToken::new();
    let waiting = tokio::spawn({
        let provider = provider.clone();
        let insert = QueryRequest::new(format!("INSERT INTO {table} (id) VALUES (1)"))
            .with_cancel(token.clone());
        async move { provider.execute(insert).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    token.cancel();
    let outcome = tokio::time::timeout(Duration::from_secs(1), waiting).await;
    busy.await.expect("join").expect("the first request");

    let count = value(&provider, &format!("SELECT COUNT(*) AS n FROM {table}")).await;
    run(&provider, &format!("DROP TABLE {table}")).await;
    let outcome = outcome
        .expect("cancelling must not wait for the other request")
        .expect("join");
    assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");
    assert_eq!(count, CellValue::Int(0));
}
