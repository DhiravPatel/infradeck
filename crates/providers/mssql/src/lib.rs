//! Microsoft SQL Server `SqlProvider` for Infradeck.
//!
//! The crate is split into small, independently tested pieces:
//!
//! - [`config`] turns an [`infradeck_core::ConnectionProfile`] into a `tiberius` configuration.
//! - [`conn`] opens the TCP/TDS connection and maps driver errors to [`infradeck_core::CoreError`].
//! - [`decode`] maps TDS result values to [`infradeck_core::CellValue`]s without panicking.
//! - [`metadata`] holds the catalog queries and T-SQL preview helper.
//! - [`object_info`] maps object-inspection catalog rows and formats types.
//! - [`diagram`] maps and assembles ER diagram rows.
//! - [`provider`] implements the connection and SQL capabilities.
//! - `session` tracks the settings the user made on the shared connection.

pub mod config;
pub mod conn;
pub mod decode;
pub mod diagram;
#[cfg(test)]
mod fake_server;
pub mod metadata;
pub mod object_info;
pub mod provider;
mod session;
pub mod sql_admin;

pub use config::build_config;
pub use conn::{MssqlClient, map_tiberius_error};
pub use provider::{DEFAULT_MAX_ROWS, MAX_ROWS_LIMIT, MssqlProvider, MssqlProviderFactory};
