# Infradeck roadmap: gaps, improvements and new features

This document explains how Infradeck works today, what is broken or missing, and what to build next. It covers the whole repository at version 0.1.0.

> **Status, 26 December 2026.** The eight serious problems in [section 4](#4-fixed-eight-serious-problems), and AI-1, are fixed in the source and listed under "Unreleased" in `CHANGELOG.md`. Everything else in this document is still open.

**Contents**

1. [Summary](#1-summary)
2. [How to read this document](#2-how-to-read-this-document)
3. [How Infradeck works today](#3-how-infradeck-works-today)
4. [Fixed: eight serious problems](#4-fixed-eight-serious-problems)
5. [Quick wins](#5-quick-wins)
6. [Improvements to existing features](#6-improvements-to-existing-features)
7. [UI and UX improvements](#7-ui-and-ux-improvements)
8. [New features](#8-new-features)
9. [New tools and connectors](#9-new-tools-and-connectors)
10. [Engineering and release work](#10-engineering-and-release-work)
11. [Build order](#11-build-order)
12. [Production-ready checklist](#12-production-ready-checklist)
13. [Decisions needed from the maintainers](#13-decisions-needed-from-the-maintainers)
14. [Public claims to correct](#14-public-claims-to-correct)
15. [What was not checked](#15-what-was-not-checked)

---

## 1. Summary

Infradeck has a strong base. The provider design is clean, secrets normally live in the OS keyring, read-only mode is checked in several layers, and inline editing is careful. Eight services already work in one native app.

Three things hold it back:

1. **Some safety gaps are left.** Eight serious problems, which could lose data, leak secrets or skip a Production check, are now fixed ([section 4](#4-fixed-eight-serious-problems)). What remains is smaller: Copilot approvals and its API key (AI-2 to AI-4), SQL functions with side effects (SQL-7), a queue check in the provider (MQ-2), and a CI that does not run every test (ENG-1).
2. **Many real servers cannot be reached.** There is no SSH tunnel, no Redis TLS, no custom CA file for most services, no S3 region field, and no way to save a Redis server that has no password.
3. **Daily work stops too early.** There is no query history, no next page or sorting in SQL results, no row insert or delete, and few actions for queues, clusters and builds.

### What to do, in order

| Step | Goal | Main items |
| --- | --- | --- |
| 1 | Restore trust | **Done:** FIX-1 to FIX-8, AI-1. **Open:** AI-2 to AI-4, SQL-7, MQ-2, ENG-1, ENG-2, and the [quick wins](#5-quick-wins) |
| 2 | Prepare the foundations | One SQL lexer (SQL-1), profile format with migration (CON-1), one session per console (SQL-2) |
| 3 | Reach real servers | SSH tunnel (CON-2), TLS options (CON-3), no-password servers (CON-4), signed builds (ENG-4) |
| 4 | Make daily work complete | Query history (NEW-1), grid paging, sorting and editing (GRID-3 to GRID-7), service panels |
| 5 | Add more services | MySQL/MariaDB, SQLite, S3-compatible storage, GitHub Actions, GitLab CI |
| 6 | Stand out from other tools | Incident board (NEW-2), port-forward and connect (NEW-3), MCP server (NEW-4) |

---

## 2. How to read this document

**IDs.** Every item has an ID, such as `SQL-2`, that you can use in issues and pull requests. Each item appears once; other sections refer to it by ID.

**Priority**

| Level | Meaning |
| --- | --- |
| P0 | Data loss, secret leak or a broken safety promise |
| P1 | Blocks common use, or gives wrong results |
| P2 | Clear improvement |
| P3 | Good to have |

**Size** is relative scope, not a time estimate: **S** is about one file, **M** a few files, **L** a new module, **XL** a new subsystem.

**File paths** are relative to `crates/` unless they start with another folder. Line numbers match version 0.1.0, before the fixes in section 4. In the files those fixes changed, search for the function instead.

**How the findings were made.** 22 agents each read one part of the code, and 2 researched competitors and libraries on the web. Five more agents then tried to disprove the 264 code findings: 239 were confirmed, 25 were confirmed with a correction, and none were disproved. Another agent looked for missed topics and added 12 more findings. Duplicates are merged here. Finally, nine new agents compared this finished text with the code, and sections 8 and 9 with public sources. They asked for 118 corrections to wording, references or advice, and those are included.

**Current health of the repository**

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Pass |
| `./scripts/check-tls-deps.sh` | Pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | **Pass on Rust 1.101.0.** Fails on Rust 1.95.0 (see ENG-2) |
| `cargo test --workspace` | **Pass on Rust 1.101.0:** 1,928 passed, 0 failed, 76 skipped because they need a live server, plus 1 skipped documentation example. (Version 0.1.0 had 1,597 and 30.) The 57 PostgreSQL live tests and the Redis one were then run on real servers and pass. **Does not compile on Rust 1.95.0** (see ENG-2) |
| Website `npm run check` and `npm run build` | Pass on Node 24. Fail on Node 22.21.1, because Astro needs 22.23.4 or newer |

---

## 3. How Infradeck works today

### 3.1 Structure

```mermaid
flowchart TD
    App["infradeck (app)<br/>start-up, provider registration, demo mode"] --> UI
    UI["infradeck-ui<br/>explorer, tabs, panels, dialogs, Copilot panel"] --> Core
    App --> AI["infradeck-ai<br/>Copilot agent, policy, redaction"]
    App --> Term["infradeck-terminal<br/>PTY, private session folders"]
    AI --> Core["infradeck-core<br/>profiles, secrets, SQL guard, capability traits"]
    AI --> Http["infradeck-provider-http<br/>shared HTTP client"]
    P --> Http
    Http --> Core
    Term --> Core
    UI --> Term
    P["Provider crates<br/>postgres, mssql, mongodb, redis,<br/>rabbitmq, minio, kubernetes, jenkins"] --> Core
    App --> P
    P --> Svc[("Real servers")]
```

The UI never calls a database driver directly. It asks a provider for a capability, such as `as_sql()` or `as_queue()`, and uses the trait that comes back. This is the best part of the design and should stay.

### 3.2 Main flows

**Start-up.** `app/src/main.rs` sets up logging, starts the Tokio runtime, opens the profile file and keyring, registers eight provider factories and opens one window. Saved tabs come back. The active tab connects at once; the others connect when you open them. No saved SQL runs.

**Connecting.** The connection dialog builds a `ConnectionProfile`. The password goes to the OS keyring and everything else goes to `profiles.json`. `ConnectionManager` (`ui/src/connections.rs`) then holds one session per profile, plus one per extra SQL database. Execution plans and cell edits open their own short connection.

**Running SQL.**

1. The console decides what to run: the selection, the subquery or statement at the caret (the default), or the whole script.
2. The read-only guard and the Production confirmation run.
3. PostgreSQL text is split into statements, and each one is sent on its own. SQL Server text is split only at `GO` lines, and each batch is sent whole.
4. The provider checks read-only again and runs the statement.
5. Rows return in one block and fill a result tab. A SQL Server batch can fill several tabs.

**Editing a cell.** Edits stay in a buffer until you submit. On Production, Infradeck first shows the `UPDATE` statements and asks you to confirm; elsewhere a Preview button shows them. It runs them in one transaction, checks that exactly one row matched each time, and reads the values back.

**Kubernetes logs and terminal.** Logs stream through a bounded channel into a 50,000-line buffer. A terminal opens a real shell with its own private kubeconfig that contains only the chosen context.

**Copilot.** The agent sees each connection's alias and display name, but not its host, port or user name. Addresses can still appear in tool output, such as queue consumers, pod details and logs. It opens its own read-only sessions, calls read-only tools, removes secrets from the output, and asks before Production probes. It never runs its proposed SQL; you insert or run that in a console.

### 3.3 What each service can do today

| Service | Works today | Main gaps |
| --- | --- | --- |
| PostgreSQL | Console, plans, ER diagrams, cell edit, roles and grants | Transactions, full export, view and table DDL, sessions, many data types |
| SQL Server | Console with `GO` batches and several result sets, plans, ER diagrams, cell edit, view principals | Affected row counts, messages, Entra ID sign-in |
| MongoDB | Find, aggregate, single-document edits | Schema view, explain, import and export, index and collection management |
| Redis | Scan, view all basic types, edit and delete strings, set TTL on strings | TLS, no-password servers, editing hashes and lists, commands |
| RabbitMQ | List queues and exchanges, peek, publish | Bindings and consumers view, purge, dead-letter replay |
| Kubernetes | 4 resource kinds, YAML, logs, terminal | Other kinds, exec, previous logs, live updates, actions |
| MinIO / S3 | Browse, good previews, files up to 64 MiB | Region, large files, share links, bulk actions |
| Jenkins | Jobs, 20 builds, trigger, console log | Parameters, abort, stages, tests, artifacts |

### 3.4 What to protect while changing things

- Provider traits in `infradeck-core`, with `Unsupported` as the default for optional methods.
- Read-only checks inside providers, before any network call.
- Cell editing: bound values, conflict detection and a separate "commit result unknown" error.
- Confirmation dialogs that check the target again after you confirm.
- Restored tabs that never run SQL by themselves. Only the active tab connects at start-up.
- Copilot sessions that are separate from yours and always read-only.

---

## 4. Fixed: eight serious problems

These were all P0. Each was confirmed in the source of version 0.1.0 and is now fixed. This section records what was wrong, how it works now, and what is still open.

### FIX-1. A SELECT committed your open PostgreSQL transaction

- **Was:** In `BEGIN; UPDATE ...; SELECT ...; ROLLBACK;` the `UPDATE` stayed in the database, because every `SELECT` ran in its own transaction and committed yours. Table previews in other tabs did the same.
- **Now:** Infradeck tracks the transaction state of the connection. Inside your transaction, a `SELECT` runs under a savepoint, so an error or Stop in it does not abort the transaction. A failed write still does, as PostgreSQL defines it.
- **Also:** If the connection is lost during a transaction, Infradeck says so and refuses writes until you end the transaction with `ROLLBACK` or `COMMIT`. A failed `COMMIT` is no longer shown as success, and one that was cut off by a server shutdown or a pooler is shown as "outcome unknown". If `SET` values or temporary tables went with a lost connection, the next write is refused once, and the message says why.
- **Code:** `providers/postgres/src/provider.rs`, `statement.rs`, `wire.rs`

### FIX-2. PostgreSQL read-only mode could be bypassed

- **Was:** `SELECT 1 AS a$$; COMMIT; DELETE FROM t; --$$` passed the read-only check and deleted the rows, because the check and the server read `$$` differently.
- **Now:** One module decides what a name and a dollar quote are, and every scanner that checks, splits or redacts SQL uses it. Read-only scripts are sent one statement at a time inside read-only transactions, so the server refuses a write even if the check misses it. The check also sees a keyword directly behind a number (`SELECT 1DROP TABLE t` on SQL Server) and `set_config()`, which could switch a transaction to writable.
- **Still open:** functions with side effects (SQL-7), and one shared lexer instead of several loops (SQL-1).
- **Code:** `core/src/sql_lex.rs`, `core/src/sql_guard.rs`

### FIX-3. SQL Server scripts were cut at every semicolon

- **Was:** `DECLARE @id int = 5; SELECT @id;` failed. A script that created a procedure without `BEGIN...END` created a cut-off procedure and then ran the rest of its body on live data.
- **Now:** A whole script or a selection is split only at `GO` lines, and each batch is sent whole. `GO 5` works. The newest 12 result sets are shown in tabs, older ones are only listed in the output log, and a notice says how many batches did not run after an error.
- **Still open:** affected row counts and `PRINT` text (SQL-4). "At caret", the default way to run, still cuts at semicolons and blank lines outside a block, so a `DECLARE` before the statement is not sent. Select the text or choose "Whole script" for that.
- **Code:** `ui/src/panels/sql_execution.rs`, `providers/mssql/src/`

### FIX-4. Stop did not stop a waiting statement

- **Was:** A stopped `DELETE` that was still waiting for the shared connection could run later, although Infradeck had shown "Cancelled".
- **Now:** The wait itself can be stopped, and nothing is sent after that. On PostgreSQL the console shows "Cancelling..." until the server has answered, and then says what really happened: stopped, finished anyway, or unknown. On SQL Server a stopped batch that may have written something is shown as "outcome unknown".
- **Still open:** On SQL Server, stopping a running batch closes the connection (MS-7). Infradeck now says what was lost and holds back writes until you end the lost transaction.
- **Code:** `providers/postgres/src/provider.rs`, `providers/mssql/src/provider.rs`

### FIX-5. A password pasted into Host was saved as plain text

- **Was:** Pasting `postgres://app:secret@db/orders` into Host wrote the password to `profiles.json` and showed it on screen.
- **Now:** The dialog splits the address into its fields. No service accepts a login inside Host, and an address that can be read in two ways is refused. When Infradeck loads an old profile with such a password, it moves the password to the keyring first and then cleans the file. A second, different password is kept in the keyring too, and a dialog says where.
- **Still open:** If Infradeck cannot read the old address, or the keyring refuses the password, the password stays in `profiles.json` until you edit the connection. Only the log says so.
- **Code:** `core/src/address.rs`, `core/src/storage.rs`, `ui/src/dialogs/connection_dialog.rs`

### FIX-6. Saving a Redis value could change it

- **Was:** Changing only the TTL of a JSON value also stored it with new line breaks and changed very large numbers. The expiry started again, and a key that had expired meanwhile was created again.
- **Now:** The stored text is kept exactly, and formatting is only a view. The expiry stays unless you change it. Infradeck asks before it overwrites a value that expired or changed after you opened it.
- **Also:** A save that has started finishes even if you open another key or close the tab.
- **Still open:** text you have not saved is lost when you switch keys (RD-8).
- **Code:** `ui/src/panels/kv_panel.rs`, `providers/redis/src/provider.rs`

### FIX-7. Redis, RabbitMQ and S3 writes skipped the Production confirmation

- **Was:** On Production, one click overwrote a Redis key, published a message or replaced an object.
- **Now:** Redis, RabbitMQ, S3 and Jenkins use one shared confirmation. It shows the connection, the environment and the exact change, and checks the target again after you confirm. Uploads ask before they replace a file, in every environment. In all dialogs, Enter now presses the button that has the focus. It used to close the Production dialog, or to confirm a deletion while Cancel had the focus.
- **Code:** `ui/src/panels/write_confirm.rs` and the four panels

### FIX-8. Log "Analyze" sent raw logs to the AI service

- **Was:** One click sent up to 80 log lines exactly as they were, also from Production.
- **Now:** The message builders redact everything themselves, so no caller can skip it. On Production, a dialog first shows the exact text and the AI service. Copilot uses the same rules for the SQL in the open console.
- **Still open:** some rarer secret formats (AI-1). Later, open Copilot with the log as context, so there is only one path.
- **Code:** `core/src/redact.rs`, `ai/src/lib.rs`, `ui/src/panels/log_panel/`

**Tests.** Each fix has tests that fail on the old code. The PostgreSQL work was tested on real PostgreSQL 14 and 18 servers and the Redis work on a real Redis 8.6 server. SQL Server, RabbitMQ and S3 were tested only against stand-ins inside the tests, so run their live tests before the next release (ENG-1).

---

## 5. Quick wins

These are P1, small, and mostly independent. They are good first pull requests.

| ID | Fix |
| --- | --- |
| SQL-3, SQL-10 | Stop cutting a query at a blank line (on SQL Server only when you run the statement at the caret), and let the user change the 5-minute limit of PostgreSQL for a run (the per-connection setting waits for CON-1) |
| VIS-1, VIS-2 | Show SQL Server join warnings and remove false "Critical" plan warnings |
| PG-1 | Drop a dead connection after a timeout |
| EXP-1 | Show the contents of a schema that matches the filter |
| CON-6, CON-7, CON-8, CON-9, CON-11 | Reconnect after a password change, use the right port for `https` addresses, show the real connection error, clear old test results, keep verified TLS on DBeaver import |
| MG-1, MG-2 | Page through the query that was run; make copy and Escape work |
| RD-2 | Keep scanning until keys are found |
| MQ-1 | Peek messages that have no properties |
| S3-2 | Read and change objects whose name starts with `/` |
| K8-1 | Show the correct pod health |
| LOG-1 | Keep healthy logs running when one container fails |
| UI-3 | Show the active tab's connection in the status bar |
| ENG-2 | Pin the Rust and Node versions |

---

## 6. Improvements to existing features

### 6.1 Connections

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| CON-1 | One unknown value in `profiles.json` hides every connection. An older version can also delete fields it does not know. | Versioned file with migrations. Read each profile separately, keep unknown data, and write a backup first. **Do this before adding any new field.** | `core/src/storage.rs:133-161` | P1 / M |
| CON-2 | No SSH tunnel, jump host or proxy. Imports drop these settings. A profile can hold only one secret. | Several secrets per profile, plus a tunnel opened before the provider connects. Keep the original host name for TLS checks and enforce `known_hosts`. | `core/src/profile.rs`, `core/src/provider.rs`, new tunnel crate | P1 / XL |
| CON-3 | No custom CA file or client certificate for most services. Redis has no TLS at all. | One TLS settings block (mode, CA file, client certificate, server name) and one shared TLS builder. | `core/src/profile.rs:154`, `providers/redis/src/config.rs:103`, `providers/postgres/src/tls.rs` | P1 / L |
| CON-4 | A Redis server without a password cannot be saved. MongoDB needs a fake password. | A "No authentication" option in the profile, dialog, providers and importers. | `ui/src/dialogs/connection_dialog.rs:344-353`, `providers/redis/src/config.rs:226` | P1 / M |
| CON-5 | The explorer may show the wrong database. If the login's default is `sales`, Infradeck still labels it `master`. | Ask the server for its current database after connecting. | `ui/src/connections.rs:2137-2165` | P1 / M |
| CON-6 | Changing only the password does not reconnect. The old error stays. | Reconnect when a new secret is saved. | `ui/src/workspace_view.rs:311-320` | P1 / S |
| CON-7 | Pasting `https://ci.example.com` connects to port 8080, 9000 or 15672. | When a pasted address has a scheme but no port, set the Port field to 443 or 80. Keep any port the user typed or already saved. Show a "Will connect to" line. | `providers/http/src/lib.rs:133` | P1 / S |
| CON-8 | For services that use HTTP, TLS, DNS and refused-connection errors all show the same text. PostgreSQL now names the cause, but not for TLS errors. | Show the innermost cause in plain words. | `providers/http/src/lib.rs:179-203`, `providers/postgres/src/provider.rs` (`map_pg_error`) | P1 / S |
| CON-9 | An old "test succeeded" message stays after you edit, and a running test cannot be cancelled. (Save errors are now shown.) | Clear the test result on any change, and allow cancel. | `ui/src/dialogs/connection_dialog.rs` | P1 / S |
| CON-10 | "Ready" can appear for a server that was never contacted (6 of 8 services). It stays green after a VPN drop. | Test before showing Ready. Add a "Lost" state and one-click reconnect. | `ui/src/connections.rs:2046-2083` | P1 / M |
| CON-11 | DBeaver import changes "verify-full" TLS to a mode that accepts any certificate, with no warning. | Keep full verification and warn about CA files that were not imported. | `core/src/import/dbeaver.rs:1059` | P1 / S |
| CON-12 | After a DataGrip import, passwords are missing, and the first connect does not say so clearly. Redis and MongoDB show an internal ID, PostgreSQL says "invalid configuration", and SQL Server tries an empty password (`providers/mssql/src/config.rs:115`). | Ask for the password, with "Save" or "Only this session". | `core/src/error.rs:27` | P1 / M |
| CON-13 | An imported Production database can arrive as writable Dev. | Let users set the environment, read-only flag and login for many rows in the import preview. Mark unclear ones read-only. | `core/src/import/datagrip.rs:1212` | P1 / M |
| CON-14 | Log and resource tabs keep using the old server after a connection is edited. | Look up the current provider on each refresh, and mark the tab as changed. | `ui/src/workspace_view.rs:2120`, `:4421` | P1 / M |
| CON-15 | Editing a Redis, RabbitMQ, MinIO or Jenkins profile erases its default database, virtual host, bucket or folder. | Add these fields to the dialog and keep them on save. | `ui/src/dialogs/connection_dialog.rs:384-395` | P2 / M |
| CON-16 | New Production profiles accept any certificate or even plain text, with no warning. | Default Production to full verification. Show an "Unencrypted" badge. | `ui/src/dialogs/connection_dialog.rs:155` and `:258`, `core/src/profile.rs:408` | P2 / L |
| CON-17 | No duplicate, reconnect, export, folders or tag editing. | Duplicate first, then folders and tags, then export without secrets. | `ui/src/explorer/row.rs:2155` | P2 / L |
| CON-18 | S3, RabbitMQ and Jenkins must be typed by hand. Kubernetes contexts can be picked from a list, but only one connection at a time. | Import kubeconfig contexts, AWS and MinIO profiles, and `pg_service.conf`. | `core/src/import/` | P2 / M |
| CON-19 | The DataGrip and DBeaver imports still split addresses with their own code. When a password with a raw `/` or `?` is part of the address, a piece of it can end up as the host or database name. | Use `address::parse`, as the connection dialog does. | `core/src/import/dbeaver.rs:1607-1768` | P2 / S |

### 6.2 SQL console

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| SQL-1 | Several separate SQL scanners can disagree with each other. FIX-2 and FIX-3 both came from that. The ones that check, split or redact SQL now share the rules for names, dollar quotes and `GO` lines, but each still has its own loop. Completion, cell editing and object lookup (`sql_snippets.rs`, `sql_edit.rs`, `sql_util.rs`) do not use the shared rules yet. | Grow `sql_lex.rs` into one lexer per dialect, used by the guard, splitter, editor and Copilot. Test it with random input. | `core/src/sql_lex.rs`, `core/src/sql_guard.rs` | P1 / L |
| SQL-2 | All consoles on one database share one connection. `BEGIN`, `SET`, `USE` and temp tables leak between tabs, and one slow query blocks the rest. | One session per console. Add Auto/Manual commit, Commit and Rollback buttons, and an "open transaction" badge. | `ui/src/connections.rs:676`, `core/src/provider.rs` | P1 / XL |
| SQL-3 | A blank line between a `WITH` part and its `SELECT` breaks the query. | Split on a blank line only when the first part is complete. | `ui/src/panels/sql_execution.rs:404-422` | P1 / S |
| SQL-4 | SQL Server never shows the affected row count, and `PRINT` and `NOTICE` text is lost on both engines. (Several result sets now work.) | Return messages next to the results, and show a Messages view. For SQL Server, messages and row counts need a change in `tiberius`, because its query stream drops them (see MS-4 for the fork). | `providers/mssql/src/provider.rs`, `core/src/provider.rs` | P1 / L |
| SQL-5 | Errors lose the line, position, detail and hint. | A structured error type. Underline the error in the editor and make the line clickable. | `providers/postgres/src/provider.rs`, `providers/mssql/src/conn.rs:80` | P1 / M |
| SQL-6 | The results of a script appear only when the whole script has ended, and you cannot see which statement is running. (After Stop, the finished statements are now shown.) | Report each statement as it finishes. Show "Statement 4 of 10". | `ui/src/panels/sql_panel.rs` | P1 / M |
| SQL-7 | Functions with side effects count as reads. `pg_terminate_backend()` runs on a read-only connection. On a writable one, a `SELECT` that calls a function which writes can also be cut short by the row limit, so not every row is handled. SQL that a function builds from pieces and then runs, as with `query_to_xml()`, is not checked either. | A list of unsafe functions per engine. Block them in read-only mode and confirm them on Production. | `core/src/sql_guard.rs` | P1 / M |
| SQL-8 | On read-only connections, some normal queries are blocked as "write statements", and on Production they ask for a write confirmation. Examples: `OFFSET ... FETCH NEXT` on SQL Server or `\d` in a pattern. | Allow these safely, and show which word was blocked. | `core/src/sql_guard.rs:128`, `:778-790` | P1 / M |
| SQL-9 | Completion decides what to offer from the current line only. A column name on its own line, for example under `SELECT`, gets no column suggestions. | Use the whole statement. Add CTEs, trigger on `.`, and suggest join conditions from foreign keys. | `ui/src/panels/sql_snippets.rs:541`, `:1076`, `:1566` | P1 / M |
| SQL-10 | PostgreSQL queries always stop after 5 minutes, which can break index builds and maintenance. SQL Server scripts have no limit, so a connection that dies silently shows as running until you press Stop. | A timeout setting per connection and run, including "no limit". | `ui/src/panels/sql_panel.rs:87` | P1 / S |
| SQL-11 | Completion can insert wrong SQL. `user` is not quoted, and SQL Server is offered `LIMIT`. | Reserved-word lists, keywords and snippets for each engine. | `ui/src/panels/sql_snippets.rs:33`, `:581` | P2 / S |
| SQL-12 | The missing-`WHERE` warning is fooled by a subquery, and it appears only on Production. | Check only the outer `WHERE`. Add a lighter warning elsewhere, with an off switch. | `ui/src/dialogs/prod_query_confirm_dialog.rs:94` | P2 / S |
| SQL-13 | No query parameters, SQL formatter or comment shortcut. | A parameter bar for `$1` and `@name`, a Format action, and Toggle Comment. | `core/src/provider.rs:224`, `ui/src/lib.rs:46` | P2 / L |

### 6.3 Results grid and export

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| GRID-1 | If you switch tabs while an edit is submitting, the result is never shown, even when the commit failed. | Tie the submit to its own tab and always report the outcome. | `ui/src/panels/sql_panel.rs:4084` | P1 / M |
| GRID-2 | "All" returns only 5,000 rows on PostgreSQL and 100,000 on SQL Server. | One shared meaning and an honest label. | `providers/postgres/src/provider.rs:47`, `:578` | P1 / M |
| GRID-3 | Export saves only the loaded rows and still says "Exported". | Ask "Loaded rows" or "Full result". Stream the full result to disk with progress and cancel. | `ui/src/panels/sql_panel.rs:3599-3659` | P1 / L |
| GRID-4 | No next page and no sorting by column. | Paging and sorting built on the existing WHERE filter code, which supports only single-table queries. Joins and CTEs need another way, such as sorting the loaded rows. | `ui/src/panels/result_table.rs:224`, `core/src/sql_edit.rs` | P1 / L |
| GRID-5 | Long text, JSON, binary and multi-line values cannot be read fully in the grid. You must copy them into another program. | A cell viewer with Text, JSON, Hex and Image modes, plus a full-row view. | `ui/src/panels/result_table.rs:123` | P1 / L |
| GRID-6 | Only one cell or row can be selected, and most cells have no right-click menu. | Range selection. Copy with headers, as CSV, JSON, Markdown or `INSERT`. Filter by value. | `ui/src/panels/result_table.rs:964`, `:1259` | P1 / L |
| GRID-7 | Rows cannot be added, copied or deleted. | Insert and delete in the same safe edit flow, with per-cell undo. | `core/src/sql_edit.rs:106`, `:1097` | P1 / L |
| GRID-8 | Some values are wrong: a `real` value of `0.1` shows as `0.10000000149011612`. On PostgreSQL, ranges, money and PostGIS values show as raw hex, and hex longer than 256 bytes is cut off. | Correct decoding, and server text for unknown types. Never cut stored values. | `providers/postgres/src/decode.rs:51-127`, `providers/mssql/src/decode.rs:87` | P1 / M |
| GRID-9 | The grid copies the whole value of every visible cell on each repaint, and results have no memory limit. | Read only the first 200 characters, and add a memory budget. | `ui/src/panels/result_table.rs:123-150`, `:699` | P2 / M |
| GRID-10 | Export formats are fixed. NULL and empty text look the same in CSV. | An export dialog with separator, NULL text and headers. Add TSV, Markdown and `INSERT`. | `core/src/export.rs:19` | P2 / M |

### 6.4 PostgreSQL and SQL Server

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| PG-1 | After sleep or a VPN change, each explorer request waits 15 seconds and fails on the same dead connection. | Drop the connection after a timeout, shorten keepalive, and test idle connections before use. | `providers/postgres/src/provider.rs:209-232`, `config.rs:57` | P1 / S |
| PG-2 | Partitions appear as separate tables. Extensions, custom types, row-level security and empty schemas are missing. | Nest partitions under the parent, and add these object types. | `providers/postgres/src/metadata.rs:14-37` | P2 / L |
| PG-3 | A server that requires SCRAM channel binding cannot be reached over TLS. `tokio-postgres-rustls` 0.13.0 reads the certificate in the wrong way, so it never offers channel binding. | Report it to that project, and update when it is fixed. | `providers/postgres/src/tls.rs` | P3 / S |
| MS-1 | A `sql_variant`, spatial or `hierarchyid` column crashes the query and loses the session. | The app already survives the crash but shows only "I/O worker stopped". Catch it in the provider and show a clear error first, then cast these types in table previews. | `providers/mssql/src/provider.rs` (tiberius 0.12.3 limit) | P1 / M |
| MS-2 | `USE other_db` in a console makes the explorer list the wrong database. | A separate connection for the explorer. | `providers/mssql/src/provider.rs:143-203` | P1 / M |
| MS-3 | No Microsoft Entra ID sign-in. Windows sign-in is offered on macOS and Linux, where it always fails. | Entra device-code sign-in. Hide options that cannot work on the current system. | `providers/mssql/src/config.rs:101-136` | P1 / L |
| MS-4 | SQL Server uses an old TLS library (rustls 0.21) that no longer gets security fixes. | Ask the tiberius project for a `ring` option, and use a pinned fork until then. Make the TLS script reject old versions. | `Cargo.lock`, `scripts/check-tls-deps.sh` | P1 / M |
| MS-5 | TLS "Prefer" never falls back to plain text. If the server refuses encryption, the driver panics and the user sees only a generic error. Read-only profiles do not ask for a read replica. | Handle the refusal clearly, and send read intent for read-only profiles. | `providers/mssql/src/config.rs:37` | P2 / M |
| MS-6 | A named instance with a port other than 1433 cannot connect. | Let any port other than 1433 win and skip the SQL Browser lookup. Port 1433 is filled in by default, so keep the lookup for it. Also accept `host,port`. | `providers/mssql/src/config.rs:78-88` | P2 / S |
| MS-7 | Stopping a running SQL Server batch closes its connection, because `tiberius` cannot send the cancel signal (TDS Attention). An open transaction is rolled back, and temporary tables and `SET` values are lost. Infradeck now says so with the next statement. A slow catalog query on the same connection can still time out and have the same effect. | Add the signal to the `tiberius` fork (MS-4). Run catalog queries on a connection of their own. | `providers/mssql/src/provider.rs` | P2 / M |
| DDL-1 | You cannot see the SQL of a view, table or trigger, only of routines. | "Show definition" for all of them on both engines. | `ui/src/explorer/row.rs:2321`, `core/src/object_info.rs` | P2 / L |

### 6.5 Query plans and ER diagrams

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| VIS-1 | On real SQL Server plans, the "no join predicate" warning never appears, and the memory grant warning shows no numbers. | Read the warning attributes. Replace the made-up fixtures with real plans. | `core/src/plan/mssql.rs:593-735` | P1 / S |
| VIS-2 | False "Critical" warnings push the real slow step out of the list. | Compare rows per loop, and always keep the top steps by time. | `core/src/plan/analyze.rs:144-151`, `analyze.rs:179-197` | P1 / S |
| VIS-3 | Estimated PostgreSQL plans blame the join, not the repeated inner scan. | Multiply the inner cost by the number of outer rows, but not through a Materialize or Memoize node, and never above the join's own cost. | `core/src/plan/postgres.rs:301-326` | P2 / S |
| VIS-4 | Useful details are dropped: join type, sort method and JIT times on PostgreSQL; memory grant and waits on SQL Server. | Parse and show them, with extra tuning hints. | `core/src/plan/postgres.rs:598`, `core/src/plan/mssql.rs:185` | P2 / M |
| VIS-5 | Explain ignores the console's settings and temp tables. | Run estimated plans in the console session, without rolling back the user's open transaction. Depends on SQL-2. | `providers/postgres/src/provider.rs:690` | P2 / M |
| VIS-6 | The plan graph hides row counts and has no pinch zoom. | Row badges on cards and edges, and shared zoom handling. | `ui/src/panels/plan_view.rs:1301-1431` | P2 / S |
| VIS-7 | Tables in an ER diagram cannot be opened. Apart from the search box, the diagram needs a mouse. | Double-click to open, a right-click menu, "add related tables", and arrow keys. | `ui/src/panels/diagram_panel.rs:64` | P2 / M |
| VIS-8 | Large schemas do not fit on screen, and relation lines overlap. | Wrap long columns, separate the lines, hide the columns and show just the table names when zoomed out, and add a minimap. | `ui/src/graph/er_layout.rs:259`, `viewport.rs:4` | P2 / M |
| VIS-9 | Your layout is lost on refresh. No export. | Keep and save positions. Export SVG, Mermaid and DBML. | `ui/src/panels/diagram_panel.rs:448` | P2 / M |
| VIS-10 | Every relation looks the same: required and many-to-one. | Show one-to-one, optional relations and delete rules. | `core/src/diagram.rs:53` | P2 / M |

### 6.6 Roles and permissions

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| ADM-1 | PostgreSQL roles cannot be dropped, and memberships cannot be edited. | Edit memberships, list members, and drop a role after a dependency check. | `core/src/sql_admin.rs:398` | P2 / L |
| ADM-2 | SQL Server security is view-only, and a role does not show its members. | Show members first. Then create logins and users, and edit membership and grants. | `providers/mssql/src/sql_admin.rs` | P2 / L |
| ADM-3 | Granting SUPERUSER shows no special warning, even on Production. | Warn for SUPERUSER, BYPASSRLS, REPLICATION and CREATEROLE. | `ui/src/dialogs/role_dialog.rs:470` | P2 / S |
| ADM-4 | Grants are made one object at a time. | Multi-select, templates such as "Read only", whole-schema and default privileges. | `core/src/sql_admin.rs:187` | P2 / L |
| ADM-5 | The New Role dialog assumes PostgreSQL 17 and can fail on older servers. | Read the server version first. | `core/src/role_ddl.rs:17`, `ui/src/dialogs/role_dialog.rs:41` | P2 / M |
| ADM-6 | Rights that a role does not really have can show as held and locked. | Follow PostgreSQL's inherit rules, and allow a direct grant too. | `providers/postgres/src/metadata.rs:143` | P2 / M |
| ADM-7 | After a failed database switch, the old database's grants stay clickable. | Clear or disable the list until a retry works (the Retry button already exists), and add search and "changed only". | `ui/src/dialogs/role_dialog.rs:951` | P2 / M |

### 6.7 MongoDB

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| MG-1 | Next and Previous run whatever is typed now, not the query on screen. | Remember the query that ran, and page through that. | `ui/src/panels/mongo_panel.rs:716-827`, `mongo_panel.rs:1042-1073` | P1 / S |
| MG-2 | Copy does nothing in the table, Escape clears the filter instead of stopping, and opening a collection loads nothing. | Fix copy and Escape. Load the first page on open. | `ui/src/panels/mongo_panel.rs:213`, `:2194` | P1 / S |
| MG-3 | Saving a document can silently overwrite someone else's change. | Send only the changed fields, detect conflicts, and show a diff. | `providers/mongodb/src/query.rs:211-250` | P1 / M |
| MG-4 | `ObjectId("...")` and other shell syntax fail. | Accept common shell syntax and convert it. | `ui/src/panels/mongo_panel.rs:2581`, `providers/mongodb/src/ejson.rs:115` | P1 / M |
| MG-5 | The document editor opens as one long line. | Format it, and use the real code editor with highlighting. | `ui/src/panels/mongo_panel.rs:1213` | P1 / M |
| MG-6 | There is no list of fields for a collection. | Sample documents to show field names, types and how often each appears. Use it for completion and Copilot. | `core/src/document.rs` | P1 / L |
| MG-7 | No import or full export, and no bulk update or delete. | JSON Lines and CSV export, import with preview, and bulk actions that show the count first. | `core/src/document.rs` | P1 / L |
| MG-8 | Indexes hide TTL and partial rules. No explain. | Show the details already loaded, then add explain using the plan view. | `ui/src/connections.rs:1475` | P2 / L |
| MG-9 | Every page waits for a count. The JSON view rebuilds everything on each repaint. | Show rows first and the count later. Cache the formatted text. | `providers/mongodb/src/query.rs:322`, `ui/src/panels/mongo_panel.rs:2010` | P2 / M |
| MG-10 | `$out` and `$merge` pipelines stop at 30 seconds. Single writes have no time limit and cannot be stopped. | Separate time limits for reads and writes, and a working Stop button. | `ui/src/panels/mongo_panel.rs:50` | P2 / M |

### 6.8 Redis

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| RD-1 | With a wrong password, the explorer still lists 16 databases as if connected. | Show login and network errors. Fall back to 16 only when the server refuses or does not know the `CONFIG` command. | `providers/redis/src/provider.rs:225-261` | P1 / M |
| RD-2 | "No keys match" appears after checking about 200 keys. | Keep scanning in the background, with progress and Stop. | `ui/src/panels/kv_panel.rs:417`, `:765` | P1 / S |
| RD-3 | Hashes, lists, sets and streams cannot be deleted or given a TTL. | Allow delete for every type first (small, panel only). Then add "Apply TTL", which needs a new method on the key-value trait. | `ui/src/panels/kv_panel.rs:861`, `:974`, `core/src/provider.rs:633` | P1 / M |
| RD-4 | Only the first page of a hash or list is shown, and it is read-only. | Paged tables with add, edit and delete. Show the newest stream entries first. | `providers/redis/src/provider.rs:334-453` | P1 / L |
| RD-5 | No Cluster or Sentinel support. | Add both after TLS (CON-3). | `providers/redis/src/config.rs` | P1 / L |
| RD-6 | The key list shows only names. No new, rename or bulk delete. | Type and TTL badges, a tree by `:`, multi-select, and key actions. | `ui/src/panels/kv_panel.rs:763-835` | P2 / L |
| RD-7 | "Load more" can leave an endless spinner while a value loads, or hide the result of a delete. (Save results are now always shown.) | Track each task separately, and always report delete results. | `ui/src/panels/kv_panel.rs:401`, `:473`, `:608` | P2 / S |
| RD-8 | Scanning again, switching keys or reconnecting drops unsaved text in the value editor without asking. | Ask first, or keep the draft per key. | `ui/src/panels/kv_panel.rs` | P1 / S |

### 6.9 RabbitMQ

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| MQ-1 | Peek fails completely if one message has no properties. | Accept an empty list as empty properties. | `providers/rabbitmq/src/model.rs:347` | P1 / S |
| MQ-2 | Peek on a quorum queue can move or drop messages. The panel now blocks it on read-only connections and treats an unknown queue type the same way, but the provider has no check of its own. | Check the queue type inside the provider. Treat an unknown type as blocked. | `providers/rabbitmq/src/provider.rs:157-178` | P1 / M |
| MQ-3 | Bindings, consumers and dead-letter settings are loaded, but only Copilot can see them. Policy-based dead-lettering shows as missing. | A details pane with Overview, Consumers and Bindings. Read the policy too. | `providers/rabbitmq/src/provider.rs:217`, `model.rs:214` | P1 / M |
| MQ-4 | The publish form stays hidden until a queue is selected. Fanout and headers exchanges cannot be used properly. | Always show the form, make the routing key optional, and add headers and content type. | `ui/src/panels/queue_panel.rs:905` | P2 / M |
| MQ-5 | No search, sorting or automatic refresh. | A filter, sortable columns, timed refresh and small rate charts. | `ui/src/panels/queue_panel.rs:81`, `:703` | P2 / M |

### 6.10 MinIO and S3

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| S3-1 | The region cannot be set in the app, only by adding a `region:` tag to `profiles.json` by hand. Without it, AWS buckets outside `us-east-1` should fail. Temporary keys and single-bucket keys do not work. | Region, default bucket, session token and address style fields. | `providers/minio/src/config.rs:66`, `:105` | P1 / M |
| S3-2 | An object named `/foo` is read as `foo`, so preview and download can show the wrong object. Upload and delete refuse such names for now, and names with a `.` or `..` part. | Keep the leading slash in the provider, then allow these names again. | `providers/minio/src/provider.rs:185-279` | P1 / S |
| S3-3 | Files are limited to 64 MiB and 60 seconds, with no progress. The file type is lost on upload. | Stream to disk with progress, cancel and retry. Set the content type. | `providers/minio/src/provider.rs:25`, `ui/src/panels/bucket_panel.rs:51` | P1 / L |
| S3-4 | A cut-off preview looks complete, and so does its copy. RabbitMQ peek has the same problem. | Show "First 1 MiB of 5 MiB" and Load more. | `ui/src/panels/bucket_panel.rs:3145` | P2 / M |

### 6.11 Kubernetes and terminal

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| K8-1 | A pod with 0 of 1 containers ready shows as healthy. Deleting and failing-init pods are wrong too. | Follow the same rules as `kubectl get pods`. | `providers/kubernetes/src/resources.rs:201-256`, `:384` | P1 / S |
| K8-2 | The installed macOS app cannot find `kubectl` or cloud login tools. In zsh, `.zshrc` is loaded, but `.zshenv` and `.zprofile` are not, and your history is missing. | Read the user's shell `PATH` once at start-up, and fix the zsh start files. | `terminal/src/shell.rs:138`, `:302`, `:459-472` | P1 / M |
| K8-3 | Token logins have no field for a private cluster CA, so they fail unless the operating system already trusts it. A hidden setting can turn off certificate checks. | A CA field and a clear "skip verification" option. Reset TLS when the service type changes. | `providers/kubernetes/src/config.rs:237`, `ui/src/dialogs/connection_dialog.rs:229` | P1 / M |
| K8-4 | Users who may not list all namespaces see only an error. | Fall back to the configured namespace, and add "Open namespace". | `ui/src/connections.rs:1659`, `ui/src/explorer/model.rs:1604` | P1 / M |
| K8-5 | Only Namespaces, Pods, Deployments and Services are listed. The kinds are fixed in the UI. | Read the kinds from the provider. Add StatefulSet, DaemonSet, Job, ConfigMap, Secret (masked), Ingress, Node and custom resources. | `ui/src/explorer/model.rs:449`, `providers/kubernetes/src/resources.rs:20-25` | P1 / L |
| K8-6 | No container choice and no shell into a pod. Logs from before a crash can be read only by Copilot, not in the log panel. | A container menu, a "Previous" switch and an "Exec shell" action. | `ui/src/explorer/mod.rs:1677`, `core/src/provider.rs:370` | P1 / M |
| K8-7 | On macOS, Cmd+C and Cmd+V do nothing in the terminal, and Option characters break. | Fix the keys, scroll down while typing, pass mouse events, and add search. | `ui/src/panels/k8s_terminal_panel/mod.rs:819` | P1 / M |
| K8-8 | Lists do not update and stop silently at 500 items. | Load all pages, or show "500+". Then add live watch and a sortable table with CPU and memory. | `providers/kubernetes/src/resources.rs:18` | P2 / L |
| K8-9 | The YAML view has no search or selection. Missing permission to read events shows as "no events". | A read-only code editor, an Events tab, and links to logs and pods. | `ui/src/panels/resource_panel.rs:400`, `providers/kubernetes/src/inspect.rs:113` | P2 / M |
| K8-10 | Opening a cluster shows a page saying features will come later. | An overview page with namespaces, unhealthy pods and actions. | `ui/src/panels/connection_panel.rs:270` | P2 / L |

### 6.12 Jenkins and logs

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| JK-1 | A job with parameters runs with default values, and you are never told. | A parameter form, with the chosen values shown in the Production confirmation. | `providers/jenkins/src/provider.rs:304`, `core/src/provider.rs:1041` | P1 / M |
| JK-2 | A new build does not appear until you refresh, and a build cannot be stopped. | Follow the queued build, refresh while it runs, and add Stop. | `ui/src/panels/cicd_panel.rs:478` | P1 / M |
| JK-3 | The start time is loaded but not shown. Cause, commits and parameters can be read only by Copilot. | A build details pane and more than 20 builds. | `providers/jenkins/src/provider.rs:276` | P2 / M |
| LOG-1 | If one container is still starting, logs from all healthy pods stop. | Show a small warning for that container and keep the rest running. As a later, larger step, add new pods as they start. | `providers/kubernetes/src/logs.rs:152`, `ui/src/panels/log_panel/mod.rs:331-364` | P1 / S |
| LOG-2 | A build log shows and exports only its last 500 lines, with no notice. | "Load earlier", "Load full log", and a full download. | `ui/src/workspace_view.rs:2130`, `providers/jenkins/src/logs.rs:28` | P1 / M |
| LOG-3 | Lines that start with `e` or `f` and a digit are marked as errors, such as a commit ID like `e3b0c44` or the word `E2E`. | Stricter level rules, plus common CI failure messages. | `core/src/log_level.rs:72-83` | P2 / S |
| LOG-4 | There is a filter, but no find bar, match highlight, line wrap or ANSI colours. While Follow is on, new lines pull you back to the bottom even after you scroll up. | A find bar with regex, wrap, colours, line details and "Jump to latest". | `ui/src/panels/log_panel/mod.rs:1335` | P2 / L |

### 6.13 Infradeck Copilot

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| AI-1 | **Done** for AWS keys, GitHub and other known tokens, `Authorization` headers, cookies, URLs, environment variables, private keys and renamed SQL columns. Not recognised yet: XML elements, name/value pairs such as `{"name":"DB_PASSWORD","value":"x"}`, a secret inside an object such as `"db_password": {"value": "x"}`, a YAML value on the next line, `mysql -pX` and `curl -u user:pass`, secrets that SQL passes only by position, and views that rename a column. | Add these formats with a test for each. | `core/src/redact.rs` | P2 / M |
| AI-2 | Your API key is sent to any new endpoint you type, even over plain HTTP. It cannot be deleted. | Tie the key to its endpoint, warn about HTTP, and add "Remove key". | `ai/src/lib.rs:204-228` | P1 / M |
| AI-3 | "Allow this chat" for one Production database also allows the same kind of read (SQL, logs or data) on every other Production connection in the chat. | Store each approval with its connection and database. Show active approvals with Revoke. | `ui/src/copilot/mod.rs:651-658` | P1 / M |
| AI-4 | Text inside logs or messages could give the model instructions. | Mark all tool output as untrusted data, as the automatic queue evidence already is (`ai/src/agent.rs:1080`). In approval cards, show text written by the model apart from Infradeck's own text. | `ai/src/agent.rs:936-960` | P1 / M |
| AI-5 | Copilot cannot offer a `CREATE INDEX` card on PostgreSQL, although a button asks for index ideas. It checks every proposal with `EXPLAIN`, which does not accept DDL. | A separate path for DDL suggestions, marked as unverified. | `ai/src/tools/sql.rs` | P1 / M |
| AI-6 | Long answers stop after 120 seconds, and one rate-limit error ends the run. | Use an idle timeout and retries. Also review the 300-second limit for a whole run (`core/src/agent.rs:249`). Say when an answer was cut. | `ai/src/client.rs:19-37` | P1 / M |
| AI-7 | Follow-up questions forget the SQL and evidence from the last answer. | Send earlier proposals and short evidence, limit history size, and save proposals. | `ui/src/copilot/mod.rs:93-160`, `:663` | P1 / M |
| AI-8 | Clicking a tab from another environment stops the run and clears the chat. | One conversation per environment, saved when stopped. | `ui/src/copilot/mod.rs:315-354` | P1 / M |
| AI-9 | New text and approval requests appear off screen, so a run can wait forever. | Follow the newest text, pin approvals, and show a badge. | `ui/src/copilot/mod.rs:1511` | P1 / M |
| AI-10 | The Test button ignores the values you just typed. | Test the form values, and report sign-in, model and tool support separately. | `ui/src/dialogs/ai_settings_dialog.rs:230` | P1 / M |
| AI-11 | A SQL card does not name its server, and Insert can switch an open console to another database. | Show connection, environment and read/write. Insert only into a console that is already on that database, or open a new one (same fix as EXP-2). | `ui/src/copilot/sql_card.rs:36` | P1 / M |
| AI-12 | The panel does not say that your whole editor text is sent. | Removable context labels, a preview, and a "Metadata only" label. | `ui/src/copilot/scope_bar.rs:392` | P1 / M |
| AI-13 | About 350 lines of "Fix" and "Explain" UI can never be opened. | Remove that bar. Add "Fix with Copilot" beside the query error. | `ui/src/panels/sql_panel.rs:848`, `:5153` | P2 / M |
| AI-14 | "Explain slow query" sends the SQL but not the plan on screen. | Attach a plan summary without values. | `core/src/agent.rs:114` | P2 / M |
| AI-15 | Some suggested prompts cannot work in the default mode. | Tools for Redis key info and MongoDB fields. Show only prompts that can work. | `ui/src/copilot/mod.rs:1074` | P2 / M |
| AI-16 | The message box is one line and flattens pasted SQL. No retry. | A growing text box, saved drafts, Retry and Edit. | `ui/src/copilot/mod.rs:208` | P2 / M |
| AI-17 | Copilot has no tool for routines, triggers, access rights or slow queries. In the default metadata-only mode it cannot read them at all. | New read-only tools over the existing traits. | `ai/src/tools/` | P2 / L |
| AI-18 | No token or cost display, and only one endpoint and model. | Usage per answer, several saved models, and a model picker. | `ai/src/client.rs:450` | P2 / L |
| AI-19 | Only SQL gets action cards. Models without tool support get plain text. | Buttons on SQL code blocks, MongoDB query cards, and "Ask Copilot" in more panels. | `core/src/agent.rs` | P2 / L |

### 6.14 Explorer

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| EXP-1 | If you filter for a schema and open it, it looks empty. | Show all children of a matched item once it is opened. Tables already do this (`ui/src/explorer/model.rs:2490-2496`); do the same for connections, databases and schemas. | `ui/src/explorer/model.rs:2936-2953` | P1 / S |
| EXP-2 | Double-clicking a database can switch an existing console to it, even a table preview. | Open a new console, or reuse only one that is already on that database. | `ui/src/workspace_view.rs:2939`, `:3803` | P1 / M |
| EXP-3 | Table menus have three actions. | Add object info, copy qualified name, generate SQL, and drag into the editor. | `ui/src/explorer/row.rs:2300`, `:2589` | P1 / L |
| EXP-4 | Search covers only what is already loaded, but says "No objects match". | Say what is not loaded, and offer "Load and search". | `ui/src/explorer/mod.rs:1719` | P2 / L |
| EXP-5 | Refresh clears the list, and a failed refresh loses it. | Keep the old rows until new ones arrive. Show their age. | `ui/src/connections.rs:1794` | P2 / M |
| EXP-6 | Double-clicking a folder opens and closes it. | React to the first click only. | `ui/src/explorer/mod.rs:1067-1240` | P2 / S |
| EXP-7 | The keyboard supports only arrows and Enter. | Home, End, Page keys, type to find, refresh, copy, and the menu key. | `ui/src/explorer/mod.rs:1410` | P2 / M |
| EXP-8 | No "show current tab in tree", no Collapse All, and the tree resets on restart. | Add all three. | `ui/src/explorer/mod.rs:332` | P2 / M |
| EXP-9 | On a selected row, icons cover the read-only badge. Long errors are cut off. Columns are sorted by name, not in table order (`ui/src/explorer/model.rs:2643`). | One "more" button, tooltips, and "Copy error". Keep columns in table order. | `ui/src/explorer/row.rs:1324` | P2 / M |
| EXP-10 | The whole tree is rebuilt on every repaint. | Cache the rows and rebuild only on change. | `ui/src/explorer/mod.rs:1717` | P2 / M |

---

## 7. UI and UX improvements

### 7.1 Direction

The dark theme and the panel layout already look good, so no redesign is needed. The work is about four rules:

1. **Always show where you are.** Every tab and the status bar show the connection, environment and read-only state.
2. **Never lose work.** Closing, switching or restarting must not drop SQL, edits or results.
3. **Every state has a next step.** Loading, empty, disconnected and failed views look different, and each offers an action.
4. **Everything works from the keyboard**, with the right keys for each operating system.

### 7.2 Backlog

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| UI-1 | Closing a tab, or a middle-click by mistake, deletes its SQL and unsaved edits. | Ask only when there are unsaved edits or a running query. Add "Reopen closed tab". | `ui/src/workspace_view.rs:3943-4075`, `ui/src/panels/sql_panel.rs:1986` | P1 / M |
| UI-2 | With two consoles side by side, the second one's results never show, so rows can look as if they came from the other database. | Give each console its own result pane in a split view. | `ui/src/workspace_view.rs:1566`, `:3426` | P1 / M |
| UI-3 | The status bar shows the connection selected in the tree, not the active tab. It can say DEV while you are on PROD. | Follow the active tab. | `ui/src/status_bar.rs:101-131` | P1 / S |
| UI-4 | Redis, RabbitMQ, S3, Jenkins, log and resource tabs have no PROD label. Read-only is often shown in the same red as PROD. | The same environment tag in every toolbar, and a calm colour for read-only. | `ui/src/env_style.rs` | P1 / M |
| UI-5 | macOS has no menu bar, no Cmd+Q, and closing the window leaves the app running with no window. | App menus, Cmd shortcuts, and reopen from the Dock. | `app/src/main.rs`, `ui/src/lib.rs:46-73` | P1 / M |
| UI-6 | Shortcuts are Ctrl-only, and labels are fixed text. No shortcut closes or switches tabs. | One keymap that suits each system, labels read from it, and tab shortcuts. | `ui/src/lib.rs:46-73` | P1 / M |
| UI-7 | A failed connection can show "No keys match", and Refresh is disabled. | One shared component for loading, empty, disconnected and error, with Retry. | new `ui/src/panels/panel_chrome.rs` | P1 / M |
| UI-8 | Most feedback is one short line. The status bar and most service panels cut long errors, and no panel has a way to copy an error. | Notifications for errors and finished jobs, plus a history with Copy and "Go to tab". | `ui/src/status_bar.rs:155`, `ui/src/state.rs:53` | P2 / M |
| UI-9 | There is no command palette. | One search box for commands, open tabs, connections and loaded objects. | new `ui/src/command_palette.rs` | P2 / L |
| UI-10 | There is no settings window, font-size control or "follow system theme". | Settings pages for General, Appearance, Editor, Safety, AI and Keyboard. | `ui/src/theme.rs:101` | P2 / L |
| UI-11 | Warning text in the light theme is nearly unreadable (contrast 1.9:1). | Darker status colours, and a test that requires 4.5:1 in all five themes. | `ui/src/theme.rs:327-355` | P2 / M |
| UI-12 | Rows in the Redis, queue, bucket and job lists can be selected only with a mouse. Only the bucket list has screen reader labels. | One shared list with arrow keys and screen reader labels. | `ui/src/panels/` | P2 / L |
| UI-13 | Tabs cannot be renamed or closed in groups, and long titles are cut. | A tab menu, tooltips and a list of open tabs. | `ui/src/dock_skin.rs` | P2 / M |
| UI-14 | Restart loses split layouts and all log, resource, terminal and diagram tabs. | Save the split layout, and log, resource and diagram tabs. | `ui/src/workspace_view.rs:900-919`, `:1287` | P2 / L |
| UI-15 | The Output tab shows UTC as if it were local time. | One time zone setting for results, logs and builds, with the offset shown. | `ui/src/panels/sql_panel.rs:343`, `:383` | P2 / M |
| UI-16 | Two open copies of Infradeck overwrite each other's saved tabs. | Detect the second copy. Later, support two windows in one app. | `ui/src/session.rs`, `app/src/main.rs` | P2 / M |
| UI-17 | There is no Help menu, About window or user guide. | Help and About, links from errors to docs, and "Copy diagnostics". | `docs/`, `website/` | P2 / M |
| UI-18 | Theme files are read from disk on every repaint. | Load once, and refresh when the menu opens. | `ui/src/workspace_view.rs:5102`, `ui/src/theme.rs:443` | P2 / S |
| UI-19 | Closed Redis, RabbitMQ, S3, Jenkins, Kubernetes resource and diagram tabs keep their requests running in the background. SQL, MongoDB and log tabs already cancel theirs. | Cancel reads when a tab closes. Let writes finish. | `ui/src/runtime.rs:85-92` | P2 / M |

`gpui-component` 1.0, already a dependency, includes command, setting, notification, chart and shortcut-label modules. UI-6, UI-8, UI-9 and UI-10 therefore need no new library.

---

## 8. New features

### 8.1 Main features

**NEW-1. Query history and saved queries (P1 / L).** Save every executed statement with its connection, environment, duration, row count and whether it succeeded. Add search, insert and re-run, named queries, and opening and saving `.sql` files. Store it locally with private file permissions, remove credentials, never store result rows, and offer an off switch. Tell users that saved SQL can contain data values, for example in an `INSERT`. Re-run must use the same guards.

**NEW-2. Incident board (P2 / XL).** This is the clearest chance to stand out, because Infradeck already connects to every service involved. One screen would show: this queue is growing, its consumer is this pod, that pod runs this build, and its database session is blocked by this other session. It works without AI.
- Match consumer, pod and database session by IP address, and match an image tag to a build or commit.
- Label each link "Confirmed" (the address belongs to exactly one pod) or "Likely" (name match, or an address that is only a node's IP). A server outside the cluster often sees the node's IP, not the pod's.
- Most of the data is fetched already but is dropped or turned into text. The client address of a database session is not fetched yet, so NEW-5 must add it. `ai/src/investigate.rs` is a starting point: it collects queue, pod and build data for Copilot, and matches by name only.
- Depends on MQ-3, JK-3, K8-5 and NEW-5.

**NEW-3. Port-forward and connect (P2 / XL).** Forward a port from a Kubernetes service, then click "Connect with Infradeck" to open the database, cache or queue behind it. The forward goes to one pod and stops when that pod ends, so choose a ready pod and reconnect when needed. DBeaver's paid editions already do this for databases only. It can share its design with the SSH tunnel (CON-2), so build that first.

**NEW-4. MCP server (P2 / L).** Let tools such as Claude Code or Cursor use Infradeck's read-only tools through a local MCP server. Keep it off by default and limited to one environment and chosen connections. Keep the existing redaction and Production approval inside Infradeck. DataGrip and DBeaver already offer MCP servers, mainly for databases. Do this after AI-1, AI-3 and AI-4.

**NEW-5. Sessions and locks (P2 / L).** Show active sessions, waits and who blocks whom, with Cancel (PostgreSQL only) and Terminate (both engines). SQL Server's `KILL` always ends the whole session. Block both actions on read-only connections, and put them behind the Production confirmation. Basic queries already exist, but only Copilot can use them (`ai/src/tools/sql.rs:607-653`). The SQL Server query lists only running requests, so it misses an idle session that holds a lock. Start from `sys.dm_exec_sessions` instead.

**NEW-6. Short-lived credentials (P1 / L).** Get a password, or a user name and password, from a command such as 1Password, Vault, `aws` or `az`, or ask every time. Vault can create a new user name each time. Run the command again when a new connection is opened after the old password has expired. Show the command before its first run, and never import one from a shared file without asking.

**NEW-7. Temporary Production write access (P2 / M).** "Allow writes for 15 minutes" with a visible countdown, then read-only again. Today, write access stays on until someone turns it off. Copilot stays read-only throughout.

**NEW-8. Write journal (P2 / L).** A local record of every write Infradeck makes: when, where, what and the result. It answers "what did I change in Production yesterday?". It holds no row values by default.

### 8.2 SQL features

| ID | Feature | What it includes | P / Size |
| --- | --- | --- | --- |
| NEW-9 | CSV import | Column mapping, preview, error report, and `COPY` or bulk insert | P1 / L |
| NEW-10 | Table designer | Create, change and drop tables and indexes, with a SQL preview. Start with DDL-1. | P2 / XL |
| NEW-11 | Backup and restore | Run the user's own `pg_dump` and `pg_restore`, or SQL Server `BACKUP`, with progress. SQL Server saves the file on the server or a network share, not on the user's computer, so ask for a server path. Never put passwords in arguments. | P2 / XL |
| NEW-12 | Database health | Table and index sizes, unused, duplicate or invalid indexes, last vacuum, and maintenance actions | P2 / L |
| NEW-13 | Plan history and compare | Keep recent plans, compare two side by side, and open or save plan files | P2 / L |
| NEW-14 | SQL Server Agent jobs | List, history and start, reusing the Jenkins panel. Hide it on SQL Server Express and Azure SQL Database, which have no Agent. | P2 / L |
| NEW-15 | Charts and result compare | Turn a result into a chart. Compare two results row by row. | P3 / XL |

### 8.3 Features for other services

| ID | Service | Feature | P / Size |
| --- | --- | --- | --- |
| NEW-16 | Redis | Command console with history. Read-only mode allows only known read commands. The README already promises this. | P1 / L |
| NEW-17 | Redis | Server dashboard, slow log, client list, big-key search and pub/sub viewer | P2 / XL |
| NEW-18 | RabbitMQ | Purge, and create, delete or bind queues. Dead-letter replay and moving messages, using the server's Shovel plugin. Do not build these on the HTTP "get" call, because it can lose messages. | P2 / L |
| NEW-19 | Kubernetes | Restart, scale, delete and apply YAML, with a dry-run diff first | P2 / L |
| NEW-20 | S3 | Share links, copy and rename, folders, bulk delete, details and versions | P2 / XL |
| NEW-21 | MongoDB | Create, rename and drop collections. Create and drop indexes (MongoDB cannot rename an index). Validation rules. | P2 / L |
| NEW-22 | Jenkins | Pipeline stages, failed tests and artifact download. Stages need the "Pipeline: REST API" plugin and tests need the JUnit plugin, so hide each part when its plugin is missing. | P2 / L |
| NEW-23 | Copilot | Automatic checks for crash-looping pods, failed builds, slow SQL and Redis memory, plus team runbooks | P2 / L |

---

## 9. New tools and connectors

### 9.1 Do this first

Adding a service today touches about ten UI files, and an unknown SQL engine is silently treated as PostgreSQL. That is unsafe. Finish these before the first new connector:

- **CON-1:** profile file with migrations. Ship it one release before the first new service type.
- **SQL-1:** one SQL lexer per dialect, with no PostgreSQL fallback.
- **CON-4:** a "No authentication" option.
- **ENG-6:** one table that describes each service (label, icon, port, sign-in types, panel).

### 9.2 Recommended order

"Clean" means the library builds a dependency tree without any banned TLS crate. Each was tested alone, not inside Infradeck.

| Order | Connector | Why | Library | Notes |
| --- | --- | --- | --- | --- |
| 1 | **MySQL and MariaDB** | Widely used and missing today: used by 35.1% and 20.3% in the [2026 Stack Overflow survey](https://survey.stackoverflow.co/2026/technology) | `mysql_async` 0.37 with `default-rustls-ring`: clean | Needs its own guard. MySQL runs code inside `/*! */` comments. |
| 2 | **Redis TLS and Valkey** | Many managed Redis services require TLS | `redis` 1.8 with `tokio-rustls-comp`: clean | Part of CON-3 |
| 3 | **SQLite** | Used by 42.1% in the same survey | `rusqlite` 0.44: no TLS needed | Needs a file picker instead of a host |
| 4 | **S3-compatible storage** | The [MinIO repository](https://github.com/minio/minio) was archived in April 2026, but the provider works with other S3 servers | Existing `rust-s3` | Rename only the label, because saved profiles store the type as `Minio`. Add presets for AWS, Cloudflare R2 and Ceph. Part of S3-1. |
| 5 | **GitHub Actions and GitLab CI** | Jenkins is the only CI service today | Shared HTTP crate | Needs bearer tokens, branch and inputs, cancel and retry |
| 6 | **DuckDB** | Open Parquet and CSV files | `duckdb` 1.20001 with `parquet` and without default features: clean. Reading S3 directly needs the `httpfs` extension, which uses OpenSSL, so download the file with the S3 provider first. | In read-only mode, turn off external access and list only the chosen files in `allowed_paths`. DuckDB can still write to those files, so the guard must also block `COPY ... TO`. Check the app size first. |
| 7 | **Kafka, then NATS** | RabbitMQ is the only message broker today. Kafka adds partitions, offsets and consumer groups. | `rskafka` 0.6 and `async-nats` 0.53: clean | Needs a new streaming trait. `rskafka` has no consumer groups. |
| 8 | **ClickHouse, Elasticsearch, OpenSearch** | Work over plain HTTP | Shared HTTP crate | Use the server's own read-only setting for ClickHouse |
| 9 | **Argo CD, Prometheus, Loki** | Complete the Kubernetes and incident views | Shared HTTP crate, existing Kubernetes client | Argo CD needs custom resources (K8-5) |
| 10 | **Azure Blob, Google Cloud Storage** | Fit the current object storage trait | `object_store` 0.14 with `azure-base`, `gcp-base` and `ring`: clean. The normal `azure` and `gcp` features bring in `aws-lc-rs`. | It cannot list buckets, so call the service directly for that. Its built-in HTTP client needs `reqwest` 0.13, which `AGENTS.md` bans, so connect it to the shared HTTP crate. |
| 11 | **SFTP and Docker** | Reuse the SSH and terminal work | `russh` 0.67 with `ring` and without default features, `russh-sftp` 4.0, `bollard` 0.22: clean | After CON-2 |
| 12 | **DynamoDB, SQS, etcd, Memcached, Cassandra, BigQuery, Snowflake** | Useful for some teams | Mixed | SQS has no true peek, so block reads on read-only profiles |

### 9.3 Blocked by the TLS rules today

| Library | Problem | What to do |
| --- | --- | --- |
| Oracle (`oracle-rs`) | Brings in `aws-lc-rs` | Wait, or send a fix to the project |
| Cassandra (`scylla` with TLS) | Brings in `aws-lc-rs` | Use `cdrs-tokio`, which is clean |
| Snowflake (`snowflake-connector-rs`) | Brings in `aws-lc-rs` | Use Snowflake's HTTP API |
| Kafka (`rdkafka`) | Its TLS support needs OpenSSL | Use `rskafka` |
| `tiberius` 0.13 | Its `rustls` feature brings in `aws-lc-rs` | Ask the project for a `ring` option. See MS-4. |
| `mongodb` 3.11 | The project removed `ring` on purpose, so the pinned 3.10.2 may miss future security fixes | Ask for `ring` back. If the answer is no, choose between a small fork and a change to the TLS rule. |

`reqwest` 0.13 has a `rustls-no-provider` feature that stays within the rules, so the full ban in `AGENTS.md` could become a rule about which feature to use. Infradeck must then install `ring` as the default provider at startup, because without it every `reqwest` client panics when it is created.

---

## 10. Engineering and release work

| ID | Problem today | What to build | Where | P / Size |
| --- | --- | --- | --- | --- |
| ENG-1 | CI runs only `cargo test --workspace --lib`. It skips the 54 app tests, the plan fixture tests and all 76 live-server tests. Windows and macOS code is first built at release time. | Run the full test command. Add Windows and macOS jobs, real service containers for live tests, and a website job. The live tests are marked `#[ignore]`, so run them with `-- --ignored` and set the address variable each one needs. | `.github/workflows/ci.yml` | P1 / M |
| ENG-2 | The Rust version is not fixed. `rust-toolchain.toml` only says "stable", but `gpui-macros` 0.3.0 needs Rust 1.100 or newer, so `cargo run` and `cargo test` stop with error E0658 on an older "stable". Clippy also gives different results on different versions: it passes on 1.101.0 but reports 2 errors on 1.95.0. | Pin an exact version (1.100 or newer) in `rust-toolchain.toml`, set `rust-version` in `Cargo.toml`, and state it in `README.md`. In the same change, make `ci.yml` and `release.yml` install that version with their components and targets, because they install `stable` today. Add the needed Node version to `website/package.json`. | `rust-toolchain.toml` | P1 / S |
| ENG-3 | Release security is weak: actions are not pinned, a downloaded tool is not checked, and a manual run can attach the wrong build to a tag. Releases do not need passing tests. | Pin actions, check hashes, build the exact tag, and require tests and the TLS check first. | `.github/workflows/release.yml` | P1 / M |
| ENG-4 | Downloads are unsigned, so macOS and Windows are likely to warn users. No macOS icon, Windows installer or Linux package. | Sign and notarise. Add an installer, icons and an AppImage or `.deb`. Until then, document the first launch. | `.github/workflows/release.yml` | P1 / L |
| ENG-5 | There is no log file or crash report. Windows builds show nothing when start-up fails. | A size-limited local log, a crash file without secrets, and a start-up error window. Nothing is uploaded. | `app/src/main.rs:31-43` | P1 / M |
| ENG-6 | Service details are spread over many files, and unknown SQL engines use PostgreSQL rules. | One service description table in `infradeck-core`, and a `dialect()` method on the SQL trait. | `core/src/profile.rs:90`, `ui/src/connections.rs:1552` | P1 / L |
| ENG-7 | `deny.toml` covers only TLS bans, and CI never runs it. | Add security advisories, licences and sources. Run it in CI and weekly. | `deny.toml` | P2 / S |
| ENG-8 | `sql_panel.rs` has 13,725 lines and `workspace_view.rs` has 10,492. | Split them into folders in small, move-only pull requests, **before** SQL-2. | `ui/src/panels/sql_panel.rs` | P2 / L |
| ENG-9 | Demo mode shows the same fixed list for 7 of 8 tables, and the `audit_logs` rows do not match that table's columns. Also, Copilot always fails, SQL Server is missing, and passwords go to your real keyring. | Correct demo data, a scripted Copilot, separate storage, and an "Explore demo" button. | `app/src/demo/`, `app/src/main.rs:113` | P2 / L |
| ENG-10 | Users never learn about updates, and the shown version can differ from the release tag. | An opt-in update check. Fail the release if the versions differ. | `ui/src/status_bar.rs:186` | P2 / M |
| ENG-11 | Released files include no third-party licence notices. | Generate the notices during release, and link them from About. | `.github/workflows/release.yml` | P2 / S |
| ENG-12 | The TLS script can fail by mistake for a crate that is only in `Cargo.lock`. | Handle that case on purpose, and add a minimum rustls version. | `scripts/check-tls-deps.sh:28` | P2 / S |
| ENG-13 | Editor text, including passwords in SQL, is saved in a plain local file with no way to turn it off. | A setting per connection (off for Production, with a clear note in the tab that its text is not saved), "Clear saved session", and masked passwords. A restored statement with a masked password must not run until the user types the password again. | `ui/src/session.rs:269-284` | P2 / M |

---

## 11. Build order

Each phase should end with a release. Later phases depend on earlier ones.

### Phase 1: Restore trust

- **Done:** FIX-1 to FIX-8, the "several result sets" part of SQL-4, and AI-1.
- **Open:** AI-2 to AI-4, SQL-7, MQ-2, RD-8, UI-4, ENG-1, ENG-2, ENG-13 (one app-wide setting first; the per-connection setting waits for CON-1), and all [quick wins](#5-quick-wins).
- **Done when:** every P0 has a test that failed before the fix. Live tests run in CI. Every statement in `SECURITY.md` is true in code.

### Phase 2: Prepare the foundations

- **Work:** ENG-8 (split large files), SQL-1 (lexer), CON-1 (profile format), ENG-6 (service table), SQL-5 (errors), SQL-2 (session per console), the rest of SQL-4, SQL-6, MS-1, MS-2, MS-7, EXP-2, UI-1, UI-2, UI-7, ENG-5, ENG-7, ENG-12.
- **Done when:** two consoles on one database no longer affect each other. From this release on, an Infradeck version can open a newer profile file without losing data. Version 0.1.0 cannot be fixed, so Infradeck makes a backup before the first migration.

### Phase 3: Reach real servers

- **Work:** CON-2 to CON-19 (except the quick wins), S3-1, K8-2 to K8-4, MS-3 to MS-6, RD-1, NEW-6, UI-5, UI-6, ENG-3, ENG-4, ENG-10, ENG-11.
- **Done when:** a user can connect to a database behind a bastion, a TLS-only Redis, a private-CA cluster and an S3 bucket in any region. Installers open without a security warning.

### Phase 4: Complete daily work

- **Work:**
  - *New features:* NEW-1, NEW-5, NEW-9, NEW-16.
  - *SQL:* GRID-1 to GRID-10, SQL-8, SQL-9, SQL-11 to SQL-13, PG-2, PG-3, DDL-1, VIS-3 to VIS-10, ADM-1 to ADM-7.
  - *Other services:* MG-3 to MG-10, RD-3 to RD-7, MQ-3 to MQ-5, S3-3, S3-4, K8-5 to K8-10, JK-1 to JK-3, LOG-2 to LOG-4.
  - *Copilot, explorer and UI:* the formats left in AI-1, AI-5 to AI-19, EXP-3 to EXP-10, UI-8 to UI-19, ENG-9.
- **Done when:** a developer can finish a normal day in Infradeck without opening DataGrip, Compass, Redis Insight, the RabbitMQ page or Jenkins.

### Phase 5: Add more services

- **Work:** section 9.2, one connector per release. Redis TLS (CON-3) and the S3 connection fields (S3-1) are already done in phase 3.
- **Done when:** each connector passes the checklist in section 12.

### Phase 6: Stand out

- **Work:** NEW-2, NEW-3, NEW-4, NEW-7, NEW-8, NEW-23, then NEW-10 to NEW-15 and NEW-17 to NEW-22.
- **Done when:** a user can go from "this queue is growing" to the pod, build and blocked query on one screen.

**Key dependencies**

```mermaid
flowchart LR
    SQL1["SQL-1<br/>one lexer"] --> MySQL["MySQL, SQLite"]
    SQL1 --> SQL13["SQL-13<br/>formatter, parameters"]
    CON1["CON-1<br/>profile format"] --> CON2["CON-2<br/>SSH tunnel"]
    CON1 --> CON3["CON-3<br/>TLS options"]
    CON1 --> MySQL
    ENG6["ENG-6<br/>service table"] --> MySQL
    CON1 --> CON4["CON-4<br/>no authentication"]
    CON4 --> MySQL
    ENG8["ENG-8<br/>split files"] --> SQL2["SQL-2<br/>session per console"]
    SQL2 --> VIS5["VIS-5<br/>Explain in session"]
    CON2 --> NEW3["NEW-3<br/>port-forward"]
    MQ3["MQ-3, JK-3, K8-5"] --> NEW2["NEW-2<br/>incident board"]
    NEW5["NEW-5<br/>sessions"] --> NEW2
```

---

## 12. Production-ready checklist

Use this for every new feature or connector.

**Safety**
- [ ] Read-only is checked in the provider before any network call, and again in the UI.
- [ ] Production writes show the connection, environment and exact change, then check the target again after confirmation.
- [ ] No secret appears in `profiles.json`, logs, errors, `Debug` output or command arguments. A temporary file that needs a secret, such as a terminal kubeconfig, is private and is deleted afterwards.
- [ ] Copilot gets read-only access and no row values by default. Redaction, the single-environment limit and Production approval still apply.

**Reliability**
- [ ] Every request has a default time limit and can be cancelled, including while it waits. Only the user can remove the limit (SQL-10).
- [ ] A lost connection shows clearly and can be retried.
- [ ] A write with an unknown result says so.
- [ ] Large data is paged or streamed. Cut-off data is always marked.

**User experience**
- [ ] Loading, empty, disconnected and error states each have a next step.
- [ ] It works with the keyboard on Windows, macOS and Linux.
- [ ] It is readable in all five themes.
- [ ] Unsaved work is never dropped without asking.

**Quality**
- [ ] Unit tests, plus a live test against a real server in CI.
- [ ] It works in demo mode.
- [ ] README, website, changelog and user guide are correct.
- [ ] `cargo fmt`, `clippy`, `cargo test --workspace` and the TLS check pass.

---

## 13. Decisions needed from the maintainers

`AGENTS.md` asks for approval before changing public traits in `infradeck-core` or adding dependencies. These choices affect the most work:

| Decision | Recommendation |
| --- | --- |
| Add `open_session()` to the SQL trait (SQL-2) | Yes. Transactions, safe cancel and correct Explain depend on it. |
| Change the profile format (CON-1 to CON-4) | Yes. Agree on all the new fields together. Ship versioning and migration (CON-1) in phase 2, then add the fields in phase 3. |
| Return several results, messages and detailed errors (SQL-4, SQL-5) | Yes. The result list is done, as a new field (`TabularResult.more_results`) without a trait change. Messages and detailed errors come with `open_session()`. |
| Allow TLS in the Redis library (CON-3) | Yes. It stays on rustls and `ring`. |
| Add an SSH library, `russh` with `ring` (CON-2) | Yes, with default features off, because they bring in `aws-lc-rs`. |
| Keep a fork of `tiberius` (MS-1, MS-4) | Yes, a small pinned one, while asking the project for a fix. |
| MongoDB driver, now pinned to 3.10.2 (section 9.3) | Decide soon. Newer versions use `aws-lc-rs`, so the pinned one may miss security fixes. Ask the project to bring `ring` back, then choose between a small fork and a change to the TLS rule. |
| Buy signing certificates (ENG-4) | Yes. Unsigned downloads hurt trust in an app that holds Production passwords. |
| Add an update check (ENG-10) | Yes, but only when the user turns it on, to keep the "no telemetry" promise. |

---

## 14. Public claims to correct

These statements do not match the code. Correct the text now, or build the feature.

| Claim | Where | Reality |
| --- | --- | --- |
| Redis "command runner" | `README.md:38`, `CHANGELOG.md` (0.1.0), `website/src/components/ServicesBento.astro:6` | It does not exist (NEW-16) |
| RabbitMQ "bindings" | `README.md`, `CHANGELOG.md` | Loaded, but shown on no screen (MQ-3) |
| Demo data for "every supported service" | `CHANGELOG.md` (0.1.0) | SQL Server is missing (ENG-9) |
| Secrets are redacted in AI features | `SECURITY.md` | True for the formats listed in `CHANGELOG.md`. Some rarer ones are missed (AI-1) |
| App screenshot | `docs/screenshots/` | It appears to show the website mock-up, not the app |
| Live browser demo | `website/src/components/InteractiveWorkbench.astro` | 12 buttons do nothing |
| Memory comparison | `README.md`, `website/src/components/PerformanceSection.astro` | Measured in Windows 11 Task Manager, but the app versions, workload and steps are not given, so nobody can repeat it |

---

## 15. What was not checked

- **The app was not opened by hand.** The user interface was tested only with automated tests.
- **Only PostgreSQL (14 and 18) and Redis (8.6) were run as real servers.** The 18 live tests for SQL Server, S3, RabbitMQ and Kubernetes were skipped, and MongoDB and Jenkins have none. For PostgreSQL, a real connection pooler such as PgBouncer, synchronous replication and prepared transactions were not tested.
- **Most open findings come from reading the code**, not from seeing them happen.
- **Tests ran on macOS only.** Nothing was built or tested on Windows or Linux.
- **Not measured:** speed with very large schemas, screen readers, right-to-left text, high-resolution displays, and Windows terminal behaviour.
- **Only partly reviewed:** the DBeaver ZIP reader and password decryption, and Windows-only code.
- **Connectors:** libraries were checked for TLS rules only. None was built into Infradeck or connected to a server.
- **Competitor facts** come from public product pages in December 2026 and can change.
