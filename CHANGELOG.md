# Changelog

All notable changes to Infradeck are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- PostgreSQL read-only mode can no longer be bypassed with text such as `a$$`. The guard now reads names and dollar quotes the way the server does, and read-only scripts are sent one statement at a time. `set_config()` is blocked there, also inside a string, because it can switch a transaction to writable.
- The SQL Server read-only check and the Production confirmation now split a script at the same `GO` lines as the code that runs it. They also see a keyword directly behind a number, as in `SELECT 1DROP TABLE t`.
- A password inside a pasted address (`postgres://app:secret@db/orders`) is no longer saved in `profiles.json`. The dialog moves it to the Password field. A password in an existing profile moves to the OS keyring when Infradeck can read the address and the keyring accepts it. Otherwise it stays until you edit the connection, and the log has a warning.
- **Analyze** in the log panel redacts log lines before they are sent. On Production it first shows the exact text and the AI service, and asks.
- AI redaction also covers AWS keys, GitHub and other known tokens, `Authorization` headers, cookies, passwords in URLs and environment variables, private keys, and string literals of sensitive columns in SQL. `SELECT password AS x` no longer hides a sensitive column from the filter. Copilot uses the same rules for the SQL in the open console, and it cannot propose SQL that still contains a `[REDACTED]` placeholder.
- Saving a Redis value, publishing a RabbitMQ message and uploading to S3 now ask for confirmation on Production. Deleting something, or starting a Jenkins build, already asked. After every such confirmation, Infradeck checks the target again.

### Added

- SQL Server scripts show their result sets in separate tabs, up to the newest 12. `GO 5` runs a batch five times.
- The console shows "Cancelling..." until a statement has really ended. PostgreSQL confirms this. On SQL Server, Stop closes the connection.
- After a script, a notice says how many statements or batches did not run because of an error or Stop. It also says how many result sets were left out because one SQL Server batch returned more than 50. Result sets that no longer fit in the 12 tabs are listed in the output log without their rows.
- Infradeck tells you when it moved a second login out of an old connection's address, and where it kept the password.
- The connection dialog splits a pasted address into host, port, user, password, database and TLS mode.
- S3 uploads ask before they replace an object and offer to rename the file instead.
- A Format button in the Redis editor switches between the stored text and a formatted view.

### Changed

- SQL Server console scripts have no fixed time limit any more. They run until they finish or are stopped.
- Enter in a dialog presses the button that has the focus. In delete questions that is Cancel. It used to confirm the deletion.
- In an open PostgreSQL transaction, a `SELECT` that fails or is stopped no longer aborts the transaction. A failed write still does, as PostgreSQL defines it.
- `COPY ... FROM STDIN` and `COPY ... TO STDOUT` are refused with an explanation. `FROM STDIN` used to break the session, and `TO STDOUT` failed with an unclear error.
- Rows in the results grid cannot be edited while a transaction is open in the console. Edits use their own connection, so they were never part of that transaction. Commit or roll back first.
- Uploading or deleting an S3 object is refused if its name starts with `/` or has a `.` or `..` part, because the wrong object could be changed.

### Fixed

- A `SELECT` no longer commits an open PostgreSQL transaction. Table previews and filters in other tabs did the same.
- When the connection is lost during a PostgreSQL transaction, Infradeck says so and holds back writes until you end the transaction. They used to run on a new connection and were saved at once.
- `COMMIT` of a failed PostgreSQL transaction is reported as an error, because the server rolls it back.
- A stopped statement never runs later, also if it was still waiting for the connection.
- Stop reports what really happened. On PostgreSQL, a statement that finished anyway shows its result. On PostgreSQL and SQL Server, a write without a confirmed outcome is marked as unknown.
- A PostgreSQL `COMMIT` that is cut off by a server shutdown or a connection pooler is reported as "outcome unknown". It could be reported as not saved although it was.
- After a lost connection on PostgreSQL or SQL Server, the next write is refused once if session settings or temporary tables went with it. On PostgreSQL this includes advisory locks.
- When a SQL Server connection is lost during a transaction, Infradeck says so and holds back writes until you end the transaction. A stopped script that may have written something is reported as "outcome unknown".
- The row limit no longer changes what a SQL Server `SELECT @total += amount FROM ...` calculates.
- Queries with custom types keep working after `DEALLOCATE ALL`.
- PostgreSQL's own `statement_timeout` is no longer shown as "Cancelled".
- PostgreSQL connections over a Unix socket work with every TLS mode, and a server that never answers no longer blocks the login for ever.
- SQL Server: a whole script or a selection is no longer cut at every semicolon. `DECLARE`, `IF ... ELSE`, `TRY ... CATCH`, `MERGE` and procedure definitions work.
- Saving a Redis value that you did not edit, for example to change only its expiry, keeps the stored text exactly. After an edit, the text is saved as shown, including the line breaks of the formatted view. Large numbers are no longer changed. The expiry stays unless you change it, and a key that expired or changed meanwhile is not overwritten without asking. A save that has started finishes even if you open another key.
- Peeking at a RabbitMQ quorum queue asks first on Production, because it can move or drop messages. On read-only connections it stays blocked. A queue is handled the same way while the queue list, and so its type, is not loaded.
- The Jenkins panel no longer shows jobs of the previous server after you edit the connection, and a started build is always reported.
- Errors in the connection dialog are shown next to the Host field or above the buttons.

## [0.1.0] - 2026-12-24

### Added

- Native GPU-accelerated desktop client built with Rust and GPUI.
- Built-in themes (Infradeck Dark, Infradeck Midnight, Infradeck Light, Tokyo Night, Catppuccin Mocha) plus custom user themes loaded from `themes/*.json` with import/export support.
- PostgreSQL support: SQL console, multi-result tabs, WHERE filter, foreign-key navigation, ER diagrams, row counts, roles/grants DDL, and tablespaces.
- SQL Server / MSSQL support: SQL console, Windows Auth and SQL Auth, ER diagrams, row counts, server/database principals, and linked servers.
- MongoDB support: find and aggregation pipelines, table and Extended JSON views, document CRUD, Atlas SRV, and replica sets.
- Redis support: key browser, scanner, inspector, and command runner.
- RabbitMQ support: queues, exchanges, bindings, and message peek/publish.
- Kubernetes support: resource browser, live pod logs, embedded ConPTY/PTY terminal with isolated `KUBECONFIG`, and external terminal launcher.
- MinIO / S3 support: bucket/prefix browser, instant filter, structured CSV/TSV table preview with Table/Raw toggle, PDF/image/text preview with zoom/pan, and upload/download.
- Jenkins support: jobs, build history, and live build console logs.
- Safety controls: OS keyring secret storage, hard Read-Only mode, and Production write confirmation guardrails.
- Local connection import from DataGrip (`dataSources.xml` / clipboard) and DBeaver (`.dbp` / local workspace).
- Optional Infradeck Copilot: read-only, metadata-only by default (`never_send_row_values: true`) cross-datasource AI assistant with automatic secret and PII redaction plus Production approval gates.
- Pure `rustls` + `ring` TLS stack with automated dependency guard (`scripts/check-tls-deps.sh`) and CI enforcement.
- Multi-OS release builds for Windows (x86_64), macOS (Apple Silicon and Intel), and Linux (x86_64 and ARM64) with `SHA256SUMS.txt`.
- Offline demo mode (`--demo` and `INFRADECK_DEMO_VIEW`) with sample data for every supported service.
