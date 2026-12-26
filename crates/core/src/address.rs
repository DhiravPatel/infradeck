//! Parser for server addresses pasted into the Host field of a connection.
//!
//! People paste whole connection URLs (`postgres://app:secret@db:5432/orders`). A profile must
//! never store the login inside its host, so this module finds it, takes it out and sorts the
//! other parts into the fields of a profile. Validation, the connection dialog and the clean-up of
//! old profiles share it.
//!
//! No error of this module repeats any part of the address, because that part can be a password.

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv6Addr;

use crate::mongo_uri;
use crate::profile::{ServiceKind, TlsMode};

/// Parts of a pasted address, sorted into the fields of a connection profile.
///
/// Every part except `host` is `None` when the address does not contain it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ServerAddress {
    /// What stays in the Host field. Never contains a login.
    pub host: String,
    /// Port, unless the service keeps it inside the host (Kubernetes, MongoDB URIs).
    pub port: Option<u16>,
    /// Database of a SQL address. The other services keep the path in the host.
    pub database: Option<String>,
    /// Percent-decoded user name.
    pub username: Option<String>,
    /// Percent-decoded password.
    pub password: Option<String>,
    /// TLS mode the address asks for.
    pub tls: Option<TlsMode>,
}

impl fmt::Debug for ServerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerAddress")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("tls", &self.tls)
            .finish()
    }
}

/// Reason a pasted address cannot be used. The messages never repeat the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// The scheme belongs to another service.
    #[error("This is a {owner} address, but this connection is for {kind}.")]
    OtherService {
        /// Service the address belongs to.
        owner: ServiceKind,
        /// Service of the connection.
        kind: ServiceKind,
    },
    /// The scheme is not one the service understands.
    #[error(
        "{kind} addresses start with {}. You can also enter only the host name.",
        scheme_examples(.kind)
    )]
    UnknownScheme {
        /// Service of the connection.
        kind: ServiceKind,
    },
    /// Nothing is left where the server name should be.
    #[error("The address has no server name.")]
    MissingHost,
    /// The port is not a number a server can listen on.
    #[error("The port must be a number between 1 and 65535.")]
    InvalidPort,
    /// It is not clear where the password ends.
    #[error(
        "Infradeck cannot tell where the password in this address ends. Write its special \
         characters as codes (for example %40 for @), or enter the user and password in their \
         own fields."
    )]
    Ambiguous,
    /// The text contains a login in a form this parser does not read.
    #[error(
        "Infradeck cannot read this address. Enter the server, user and password in their own \
         fields."
    )]
    Unreadable,
}

/// Whether `text` contains a login: `user:password@`, `user@` or a password parameter.
///
/// An `@` in the path of a web address or in the value of a parameter is not a login. When the
/// text can be read both ways the answer is `true`, so a password is never taken for a host.
pub fn has_credentials(text: &str, kind: ServiceKind) -> bool {
    match split_userinfo(unquoted(text), kind) {
        Ok(split) => split.userinfo.is_some() || has_password_param(text),
        Err(_) => true,
    }
}

/// Takes only the login out of `text` and leaves every other part in the returned host.
///
/// It works for the address of any service, which lets a password be removed even from an address
/// that [`parse`] rejects.
pub fn strip_credentials(text: &str, kind: ServiceKind) -> Result<ServerAddress, AddressError> {
    let text = unquoted(text);
    let split = split_userinfo(text, kind)?;
    let (user, password) = match split.userinfo {
        // `DATABASE_URL=postgres://app:...` has other text in front of its scheme. Taking that for
        // the user name would put the rest of the address into the password.
        Some(userinfo) if split.prefix.is_empty() && userinfo.contains("://") => {
            return Err(AddressError::Unreadable);
        }
        Some(userinfo) => {
            let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            (decode(user)?, decode(password)?)
        }
        None => (String::new(), String::new()),
    };
    let (tail, params) = take_login_params(split.tail)?;
    if split.userinfo.is_none() && params.is_empty() && has_password_param(text) {
        return Err(AddressError::Unreadable);
    }

    Ok(ServerAddress {
        host: format!("{}{}{tail}", split.prefix, split.server),
        username: non_empty(user).or_else(|| param(&params, USER_KEYS)),
        password: non_empty(password).or_else(|| param(&params, PASSWORD_KEYS)),
        ..ServerAddress::default()
    })
}

/// Sorts a pasted address into the fields of a `kind` profile.
///
/// A plain host name comes back unchanged. The host keeps what the provider of `kind` reads from
/// it: the scheme and path of web addresses, a whole MongoDB URI, and the database number of
/// Redis.
pub fn parse(text: &str, kind: ServiceKind) -> Result<ServerAddress, AddressError> {
    parse_with_port(text, kind, "")
}

/// Like [`parse`], for a profile that has the text `port` in its Port field.
///
/// A MongoDB URI contains its ports itself, and the provider ignores the field next to one. When
/// an address without a scheme becomes such a URI, the port therefore moves into it.
pub fn parse_with_port(
    text: &str,
    kind: ServiceKind,
    port: &str,
) -> Result<ServerAddress, AddressError> {
    let mut address = strip_credentials(text, kind)?;
    let stripped = std::mem::take(&mut address.host);
    let is_jdbc = starts_with_ignore_case(&stripped, JDBC_PREFIX);
    let clean = if is_jdbc {
        &stripped[JDBC_PREFIX.len()..]
    } else {
        &stripped
    };
    let (scheme, rest) = split_scheme(clean);
    let scheme = scheme.map(str::to_ascii_lowercase);
    if let Some(scheme) = &scheme {
        check_scheme(scheme, kind)?;
    }

    let (server, tail) = split_tail(rest);
    if server.is_empty() {
        if scheme.is_some() {
            return Err(AddressError::MissingHost);
        }
        // Without a scheme this is a path, for example a PostgreSQL socket directory.
        address.host = clean.to_string();
        return Ok(address);
    }
    if server.contains('=') {
        // `Server=db;Database=orders` is a list of settings, not an address.
        return Err(AddressError::Unreadable);
    }
    if server.ends_with(':')
        && !is_ipv6(server)
        && (tail.starts_with("//") || (tail.is_empty() && !address.has_login()))
    {
        // In `"postgres://db` and `jdbc:jtds:sqlserver://db` a scheme follows text that does not
        // belong to it. `postgres://app:` is a login that still misses its password, not a server
        // without its port.
        return Err(AddressError::Unreadable);
    }

    match kind {
        // The dialog has no port field for Kubernetes, so its URL stays whole.
        ServiceKind::Kubernetes => address.host = clean.to_string(),
        ServiceKind::RabbitMq | ServiceKind::Minio | ServiceKind::Jenkins => {
            let prefix = &clean[..clean.len() - rest.len()];
            let host = address.take_port(server, split_port)?;
            address.host = format!("{prefix}{host}{tail}");
        }
        ServiceKind::MongoDb if scheme.is_some() => address.fill_mongo_uri(clean.to_string()),
        ServiceKind::MongoDb if tail.is_empty() && !server.contains(',') => {
            address.host = address.take_port(server, split_port)?.to_string();
        }
        // Only a URI can carry several servers, a database or options.
        ServiceKind::MongoDb => {
            let port = last_mongo_port(server, port)?;
            address.fill_mongo_uri(format!("mongodb://{server}{port}{tail}"));
        }
        ServiceKind::Redis => address.fill_redis(scheme.as_deref(), server, tail)?,
        ServiceKind::Postgres => address.fill_postgres(is_jdbc, server, tail)?,
        ServiceKind::Mssql => address.fill_mssql(server, tail)?,
    }
    Ok(address)
}

/// Whether `new` asks for the same TLS mode as `old`, for a server that `old` also names.
///
/// A TLS mode the user chose for `old` then still holds for `new`.
pub fn asks_for_same_tls(old: &str, new: &str, kind: ServiceKind) -> bool {
    let (Ok(old), Ok(new)) = (parse(old, kind), parse(new, kind)) else {
        return false;
    };
    let servers = |address: &ServerAddress| -> HashSet<String> {
        mongo_uri::hosts(&address.host)
            .unwrap_or_else(|_| vec![address.host.clone()])
            .into_iter()
            .collect()
    };
    old.tls == new.tls && !servers(&old).is_disjoint(&servers(&new))
}

/// Cuts a server name from its port. The syntax differs between services.
type SplitPort = fn(&str) -> Result<(&str, Option<u16>), AddressError>;

impl ServerAddress {
    fn has_login(&self) -> bool {
        self.username.is_some() || self.password.is_some()
    }

    /// Cuts `server` with `split`, stores its port and returns its host part.
    fn take_port<'a>(
        &mut self,
        server: &'a str,
        split: SplitPort,
    ) -> Result<&'a str, AddressError> {
        let error = match split(server) {
            Ok((host, port)) if !host.is_empty() => {
                self.port = port;
                return Ok(host);
            }
            Ok(_) => AddressError::MissingHost,
            Err(error) => error,
        };
        // The login matters more than the port: move it out first. The next check of the
        // remaining host reports the problem.
        if self.has_login() {
            Ok(server)
        } else {
            Err(error)
        }
    }

    fn fill_mongo_uri(&mut self, uri: String) {
        self.host = uri;
        let enabled = |keys: &[&str]| {
            keys.iter()
                .find_map(|key| mongo_uri::query_param(&self.host, key))
                .map(|value| is_enabled(&value))
        };
        let asks_for_tls =
            enabled(&["tls", "ssl"]).unwrap_or_else(|| mongo_uri::is_srv_uri(&self.host));
        let accepts_any_certificate =
            enabled(&["tlsInsecure", "tlsAllowInvalidCertificates"]) == Some(true);
        self.tls = asks_for_tls.then_some(if accepts_any_certificate {
            TlsMode::Require
        } else {
            TlsMode::VerifyFull
        });
    }

    fn fill_redis(
        &mut self,
        scheme: Option<&str>,
        server: &str,
        tail: &str,
    ) -> Result<(), AddressError> {
        let host = self.take_port(server, split_port)?;
        let database = first_path_segment(tail);
        // The provider reads the database number from the host. Database 0 is its default.
        let path = match database {
            "" | "0" => String::new(),
            database => format!("/{database}"),
        };
        self.host = if scheme == Some("rediss") {
            self.tls = Some(TlsMode::VerifyFull);
            // The provider has no TLS and refuses this scheme. Without the scheme it would send
            // the password unencrypted.
            format!("rediss://{host}{path}")
        } else {
            format!("{host}{path}")
        };
        Ok(())
    }

    fn fill_postgres(
        &mut self,
        is_jdbc: bool,
        server: &str,
        tail: &str,
    ) -> Result<(), AddressError> {
        let host = self.take_port(server, split_port)?;
        // The driver expects IPv6 addresses without brackets.
        self.host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host)
            .to_string();
        let params = read_params(tail)?;
        self.fill_user(&params);
        self.fill_port(&params)?;
        self.database = match param(&params, DATABASE_KEYS) {
            Some(database) => Some(database),
            None => database_path(tail)?,
        };
        self.tls = postgres_tls(&params, is_jdbc);
        Ok(())
    }

    fn fill_mssql(&mut self, server: &str, tail: &str) -> Result<(), AddressError> {
        // `tcp:host,1433` is how SQL Server tools write a server with its port.
        let server = if starts_with_ignore_case(server, "tcp:") {
            &server[4..]
        } else {
            server
        };
        self.host = self.take_port(server, split_comma_port)?.to_string();
        let params = read_params(tail)?;
        self.fill_user(&params);
        self.fill_port(&params)?;
        let path = database_path(tail)?;
        // With a database parameter, the path of a `sqlserver://` URL names the instance.
        let (instance, database) = match param(&params, DATABASE_KEYS) {
            Some(database) => (path, Some(database)),
            None => (None, path),
        };
        if let Some(instance) = param(&params, &["instancename"]).or(instance)
            && !self.host.contains('\\')
        {
            self.host = format!("{}\\{instance}", self.host);
        }
        self.database = database;
        self.tls = mssql_tls(&params);
        Ok(())
    }

    fn fill_user(&mut self, params: &[Param]) {
        if self.username.is_none() {
            self.username = param(params, USER_KEYS);
        }
    }

    fn fill_port(&mut self, params: &[Param]) -> Result<(), AddressError> {
        if self.port.is_none()
            && let Some(port) = param(params, PORT_KEYS)
        {
            self.port = Some(parse_port(&port)?);
        }
        Ok(())
    }
}

const JDBC_PREFIX: &str = "jdbc:";
const USER_KEYS: &[&str] = &["user", "username", "user id", "uid"];
const PASSWORD_KEYS: &[&str] = &["password", "pwd"];
const PORT_KEYS: &[&str] = &["port", "portnumber"];
const DATABASE_KEYS: &[&str] = &["database", "databasename", "dbname", "initial catalog"];

/// Characters that end the `user:password@server` part of an address.
const TAIL_START: [char; 4] = ['/', '?', '#', ';'];

/// Name and value of one address parameter. The name is lower case.
type Param = (String, String);

/// Schemes the service itself uses. The first one is the usual spelling.
fn schemes(kind: ServiceKind) -> &'static [&'static str] {
    match kind {
        ServiceKind::Postgres => &["postgres", "postgresql"],
        ServiceKind::Mssql => &["sqlserver", "mssql"],
        ServiceKind::Redis => &["redis", "rediss"],
        ServiceKind::MongoDb => &["mongodb", "mongodb+srv"],
        ServiceKind::RabbitMq
        | ServiceKind::Minio
        | ServiceKind::Jenkins
        | ServiceKind::Kubernetes => &["http", "https"],
    }
}

fn scheme_examples(kind: &ServiceKind) -> String {
    let examples: Vec<String> = schemes(*kind)
        .iter()
        .map(|scheme| format!("{scheme}://"))
        .collect();
    examples.join(" or ")
}

/// Whether the service is reached over HTTP, where an `@` in the path is normal.
fn uses_web_address(kind: ServiceKind) -> bool {
    schemes(kind).contains(&"http")
}

fn check_scheme(scheme: &str, kind: ServiceKind) -> Result<(), AddressError> {
    if schemes(kind).contains(&scheme) {
        return Ok(());
    }
    let owner = match scheme {
        // Infradeck reaches RabbitMQ through its HTTP management API, not through AMQP.
        "amqp" | "amqps" => Some(ServiceKind::RabbitMq),
        _ => ServiceKind::ALL
            .into_iter()
            .find(|other| !uses_web_address(*other) && schemes(*other).contains(&scheme)),
    };
    match owner {
        Some(owner) if owner != kind => Err(AddressError::OtherService { owner, kind }),
        _ => Err(AddressError::UnknownScheme { kind }),
    }
}

/// An address cut into pieces that give the original text again when joined.
struct Split<'a> {
    /// Scheme with its `://`, or empty.
    prefix: &'a str,
    /// Text before the `@`, when there is a login.
    userinfo: Option<&'a str>,
    /// One or more servers with their ports.
    server: &'a str,
    /// Path and parameters.
    tail: &'a str,
}

/// Text without the white space and the pair of quotes around it, as in a line of an `.env` file.
fn unquoted(text: &str) -> &str {
    let text = text.trim();
    ['"', '\'']
        .into_iter()
        .find_map(|quote| text.strip_prefix(quote)?.strip_suffix(quote))
        .map_or(text, str::trim)
}

/// Finds the login in front of the server.
///
/// A raw `/`, `?`, `#` or `;` in a password looks like the start of the path. Such a password is
/// still found when the text in front of it cannot be a server. When the password can end at more
/// than one `@`, the address is refused: a guess would store a piece of the password as the host.
fn split_userinfo(text: &str, kind: ServiceKind) -> Result<Split<'_>, AddressError> {
    let (_, rest) = split_scheme(text);
    let prefix = &text[..text.len() - rest.len()];
    let (server, tail) = split_tail(rest);
    let stray_at = stray_ats(tail).next().is_some();

    if let Some((userinfo, server)) = server.rsplit_once('@') {
        if stray_at || has_name_after_last_at(tail) {
            return Err(AddressError::Ambiguous);
        }
        return Ok(Split {
            prefix,
            userinfo: Some(userinfo),
            server,
            tail,
        });
    }
    // `user:7/pass@server` also starts like a server with a port and a path.
    let is_web_path = uses_web_address(kind)
        && tail.starts_with('/')
        && !(server.contains(':') && path_can_end_a_password(tail));
    if server.is_empty() || !tail.contains('@') || (is_server(server) && (!stray_at || is_web_path))
    {
        return Ok(Split {
            prefix,
            userinfo: None,
            server,
            tail,
        });
    }
    match rest.split_once('@') {
        Some((userinfo, rest)) if stray_at && !is_server(server) && !rest.contains('@') => {
            let (server, tail) = split_tail(rest);
            Ok(Split {
                prefix,
                userinfo: Some(userinfo),
                server,
                tail,
            })
        }
        _ => Err(AddressError::Ambiguous),
    }
}

/// Splits `scheme://rest`. Text that merely contains `://`, such as a password, has no scheme.
fn split_scheme(text: &str) -> (Option<&str>, &str) {
    let start = if starts_with_ignore_case(text, JDBC_PREFIX) {
        JDBC_PREFIX.len()
    } else {
        0
    };
    match text[start..].split_once("://") {
        Some((scheme, rest))
            if scheme.starts_with(|first: char| first.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|char| char.is_ascii_alphanumeric() || "+-.".contains(char)) =>
        {
            (Some(scheme), rest)
        }
        _ => (None, text),
    }
}

fn split_tail(rest: &str) -> (&str, &str) {
    rest.split_at(rest.find(TAIL_START).unwrap_or(rest.len()))
}

/// Path segments and parameter names of `tail` with an `@`, which is unusual there. In the value of
/// a parameter (`?user=me@corp`) it is not.
fn stray_ats(tail: &str) -> impl Iterator<Item = &str> {
    let (path, params) = tail.split_at(tail.find(['?', '#', ';']).unwrap_or(tail.len()));
    let names = params
        .split(['?', '#', ';', '&'])
        .filter_map(|part| part.split('=').next());
    path.split('/')
        .chain(names)
        .filter(|part| part.contains('@'))
}

/// Whether the path of a web address can be the rest of a password with the real server behind it.
///
/// `/job/@team` and the route of a web page (`/#/queues/a@b`) are normal paths.
fn path_can_end_a_password(tail: &str) -> bool {
    let path = tail.split("/#/").next().unwrap_or(tail);
    stray_ats(path).any(|part| !part.starts_with('@') || part.contains(['.', ':']))
}

/// Whether a server name can follow the last `@` in `tail`. `appName=@account@` has none.
fn has_name_after_last_at(tail: &str) -> bool {
    tail.rsplit_once('@')
        .is_some_and(|(_, rest)| !rest.is_empty() && !rest.starts_with(['/', '?', '#', ';', '&']))
}

/// Whether `text` can be a server, or a list of servers, with optional ports.
///
/// `app:` counts as a user name in front of a password, not as a server without its port.
fn is_server(text: &str) -> bool {
    text.split(',').all(|entry| {
        !entry.ends_with(':') && matches!(split_port(entry), Ok((host, _)) if !host.is_empty())
    })
}

/// Splits `host:port`. IPv6 addresses keep their brackets, and a list of servers stays whole.
fn split_port(server: &str) -> Result<(&str, Option<u16>), AddressError> {
    let host_end = match server.find(']') {
        Some(end) if server.starts_with('[') => end + 1,
        _ if server.contains(',') || is_ipv6(server) => server.len(),
        _ => server.find(':').unwrap_or(server.len()),
    };
    let (host, port) = server.split_at(host_end);
    match port.strip_prefix(':') {
        None if port.is_empty() => Ok((host, None)),
        Some("") => Ok((host, None)),
        Some(digits) => Ok((host, Some(parse_port(digits)?))),
        None => Err(AddressError::InvalidPort),
    }
}

/// Splits `host,port`, which is how SQL Server tools write a port, or else `host:port`.
fn split_comma_port(server: &str) -> Result<(&str, Option<u16>), AddressError> {
    let Some((host, port)) = server.split_once(',') else {
        return split_port(server);
    };
    match split_port(host)? {
        (host, None) => Ok((host, Some(parse_port(port)?))),
        _ => Err(AddressError::InvalidPort),
    }
}

fn parse_port(digits: &str) -> Result<u16, AddressError> {
    match digits.parse() {
        // `parse` also accepts a sign.
        Ok(port) if port > 0 && !digits.starts_with('+') => Ok(port),
        _ => Err(AddressError::InvalidPort),
    }
}

/// Text that adds `port` to the last server of a MongoDB URI.
///
/// The provider reads the Port field of a plain list (`h1,h2`) the same way, so an old profile
/// still reaches the same servers. The text is empty when the server already has a port.
fn last_mongo_port(servers: &str, port: &str) -> Result<String, AddressError> {
    let last = servers.rsplit(',').next().unwrap_or(servers);
    let port = port.trim();
    if port.is_empty() || mongo_uri::host_entry_has_port(last) {
        return Ok(String::new());
    }
    let port = parse_port(port)?;
    if Some(port) == ServiceKind::MongoDb.default_port() {
        return Ok(String::new());
    }
    Ok(format!(":{port}"))
}

fn is_ipv6(text: &str) -> bool {
    let address = text.split('%').next().unwrap_or(text);
    address.parse::<Ipv6Addr>().is_ok()
}

fn database_path(tail: &str) -> Result<Option<String>, AddressError> {
    decode(first_path_segment(tail)).map(non_empty)
}

fn first_path_segment(tail: &str) -> &str {
    let path = tail.split(['?', '#', ';']).next().unwrap_or_default();
    path.trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default()
}

/// Whether any `name=value` in `text` is a password, however the list is written: URL parameters,
/// `Server=db;Password=...` or `host=db password=...`.
fn has_password_param(text: &str) -> bool {
    text.match_indices('=').any(|(index, _)| {
        // The name also ends at an earlier `=`. Otherwise every `=` would read the text in front
        // of it again, and a long text would block the window for minutes.
        let name = text[..index]
            .trim_end()
            .rsplit(|char: char| char.is_whitespace() || "=?&;#".contains(char))
            .next()
            .unwrap_or_default();
        let value = text[index + 1..].trim_start();
        (ends_with_ignore_case(name, "password") || name.eq_ignore_ascii_case("pwd"))
            && !value.is_empty()
            && !value.starts_with(['&', ';', '#'])
    })
}

/// Start and separator of the parameters in `tail`: `?a=1&b=2`, or `;a=1;b=2` for SQL Server.
fn params_start(tail: &str) -> Option<(usize, char)> {
    let start = tail.find(['?', ';'])?;
    let separator = if tail[start..].starts_with('?') {
        '&'
    } else {
        ';'
    };
    Some((start, separator))
}

fn read_param(part: &str, separator: char) -> Result<Param, AddressError> {
    let (name, value) = part.split_once('=').unwrap_or((part, ""));
    if separator == '&' {
        return Ok((decode(name)?.to_ascii_lowercase(), decode(value)?));
    }
    // A quoted value can contain the separator, so splitting would cut a password in two.
    if value.trim_start().starts_with(['{', '"', '\'']) {
        return Err(AddressError::Unreadable);
    }
    Ok((name.trim().to_ascii_lowercase(), value.trim().to_string()))
}

fn read_params(tail: &str) -> Result<Vec<Param>, AddressError> {
    let Some((start, separator)) = params_start(tail) else {
        return Ok(Vec::new());
    };
    tail[start + 1..]
        .split(separator)
        .map(|part| read_param(part, separator))
        .collect()
}

/// Removes the user and password parameters from `tail` when it contains a password.
fn take_login_params(tail: &str) -> Result<(String, Vec<Param>), AddressError> {
    let unchanged = Ok((tail.to_string(), Vec::new()));
    let Some((start, separator)) = params_start(tail) else {
        return unchanged;
    };
    if !has_password_param(&tail[start..]) {
        return unchanged;
    }
    let mut login = Vec::new();
    let mut kept = Vec::new();
    for part in tail[start + 1..].split(separator) {
        let (name, value) = read_param(part, separator)?;
        if USER_KEYS.contains(&name.as_str()) || PASSWORD_KEYS.contains(&name.as_str()) {
            login.push((name, value));
        } else {
            kept.push(part);
        }
    }
    if param(&login, PASSWORD_KEYS).is_none() {
        return unchanged;
    }
    let mut clean = tail[..start].to_string();
    if kept.iter().any(|part| !part.is_empty()) {
        clean.push_str(&tail[start..=start]);
        clean.push_str(&kept.join(&separator.to_string()));
    }
    Ok((clean, login))
}

fn param(params: &[Param], names: &[&str]) -> Option<String> {
    params
        .iter()
        .find(|(name, value)| names.contains(&name.as_str()) && !value.is_empty())
        .map(|(_, value)| value.clone())
}

fn postgres_tls(params: &[Param], is_jdbc: bool) -> Option<TlsMode> {
    if let Some(mode) = param(params, &["sslmode"]) {
        return match mode.to_ascii_lowercase().as_str() {
            "disable" => Some(TlsMode::Disable),
            "allow" | "prefer" => Some(TlsMode::Prefer),
            "require" => Some(TlsMode::Require),
            "verify-ca" | "verify-full" => Some(TlsMode::VerifyFull),
            _ => None,
        };
    }
    // `ssl=true` checks the certificate in JDBC, but only encrypts in libpq.
    let enabled = param(params, &["ssl"]).is_some_and(|value| is_enabled(&value));
    enabled.then_some(if is_jdbc {
        TlsMode::VerifyFull
    } else {
        TlsMode::Require
    })
}

fn mssql_tls(params: &[Param]) -> Option<TlsMode> {
    let enabled = |name: &str| param(params, &[name]).is_some_and(|value| is_enabled(&value));
    enabled("encrypt").then_some(if enabled("trustservercertificate") {
        TlsMode::Require
    } else {
        TlsMode::VerifyFull
    })
}

fn is_enabled(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on" | "strict" | "mandatory"
    )
}

fn decode(text: &str) -> Result<String, AddressError> {
    mongo_uri::percent_decode(text).map_err(|_| AddressError::Unreadable)
}

fn non_empty(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn ends_with_ignore_case(text: &str, suffix: &str) -> bool {
    text.get(text.len().saturating_sub(suffix.len())..)
        .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "s3cr3t";

    fn parsed(text: &str, kind: ServiceKind) -> ServerAddress {
        parse(text, kind).unwrap_or_else(|error| panic!("{kind} {text}: {error}"))
    }

    /// Host, port, database, username and password of a parsed address.
    type Parts<'a> = (
        &'a str,
        Option<u16>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    );

    fn assert_parts(text: &str, kind: ServiceKind, expected: Parts<'_>) {
        let address = parsed(text, kind);
        assert_eq!(
            (
                address.host.as_str(),
                address.port,
                address.database.as_deref(),
                address.username.as_deref(),
                address.password.as_deref(),
            ),
            expected,
            "{kind} {text}"
        );
        assert!(
            !has_credentials(&address.host, kind),
            "{kind} {text} left a login in the host"
        );
        let again = parsed(&address.host, kind);
        assert_eq!(again.host, address.host, "parsing must be stable: {text}");
    }

    #[test]
    fn finds_a_login_for_every_service_with_and_without_a_scheme() {
        for kind in ServiceKind::ALL {
            for text in [
                "app:s3cr3t@db",
                "app:s3cr3t@db:5432/orders",
                "app@db",
                "postgres://app:s3cr3t@db/x",
                "https://u:s3cr3t@host",
                "HTTPS://u:s3cr3t@host/path?a=1",
                "redis://:s3cr3t@host",
                "mongodb://app:s3cr3t@h1:27017,h2/app",
                "mongodb+srv://app:s3cr3t@cluster.example.net",
                "amqp://guest:s3cr3t@mq:5672/%2F",
                "  app:s3cr3t@db  ",
                "app:s3cr3t@[::1]:5432",
                // Raw special characters in the password.
                "postgres://app:s3/cr3t@db/x",
                "postgres://app:s3?cr3t@db/x",
                "postgres://app:s3#cr3t@db/x",
                "postgres://app:s3;cr3t@db/x",
                "postgres://app:s3@cr3t@db/x",
                "postgres://app:s3://cr3t@db/x",
                "postgres://app:12#cr3t@db",
                "postgres://app:s3?x=cr3t@db/x",
                // The password looks like a port with a path, or like a server with parameters.
                "https://app:12/s3cr3t@host/base",
                "https://app:12/s3/@host.internal",
                "https://app:12/s3?cr3t@host",
                "app:12/s3cr3t@host",
                "https://app:s3@cr;a=3t@host/base",
                // Passwords in parameters.
                "postgres://db/x?user=app&password=s3cr3t",
                "postgres://db/x?sslmode=require&PASSWORD=s3cr3t",
                "https://host/path?password=s3@cr3t",
                "jdbc:sqlserver://db:1433;user=sa;password=s3cr3t",
                "Server=db;User Id=sa;Password=s3cr3t;",
                "Server=db;Uid=sa;Pwd = s3cr3t",
                "host=db user=app password=s3cr3t",
                "mongodb://h1/app?tlsCertificateKeyFilePassword=s3cr3t",
            ] {
                assert!(has_credentials(text, kind), "{kind} {text}");
            }
        }
    }

    #[test]
    fn accepts_hosts_without_a_login() {
        use ServiceKind::*;
        for (kind, text) in [
            (Postgres, "localhost"),
            (Postgres, "db.internal:5432"),
            (Postgres, "::1"),
            (Postgres, "[2001:db8::1]:5432"),
            (Postgres, "fe80::1%en0"),
            (Postgres, "/var/run/postgresql"),
            (Postgres, "postgres://db/x?application_name=me@laptop"),
            (Postgres, "postgres://db/x?password="),
            (Mssql, "sql.internal\\SQLEXPRESS"),
            (Mssql, "tcp:host,1433"),
            (Mssql, "tcp:server.database.windows.net,1433"),
            (Mssql, "(localdb)\\MSSQLLocalDB"),
            (Mssql, "."),
            (Redis, "redis://cache:6379/2"),
            (
                MongoDb,
                "mongodb://h1:27017,h2,[::1]:27018/app?replicaSet=rs0",
            ),
            (MongoDb, "mongodb://h1/app?appName=me@laptop"),
            (MongoDb, "mongodb+srv://cluster0.example.net/prod"),
            (Jenkins, "https://ci.example.com/job/@team/"),
            (Jenkins, "https://ci.example.com:8443/jenkins?view=a@b"),
            (Jenkins, "https://ci.example.com:8443/job/@team/"),
            (Jenkins, "ci.example.com/job/@team"),
            (RabbitMq, "http://mq:15672/#/queues/%2F/a@b"),
            (Minio, "https://s3.example.com/base"),
            (Kubernetes, "https://rancher.example.com/k8s/clusters/c-1"),
            (Kubernetes, "https://127.0.0.1:6443"),
            (Kubernetes, ""),
        ] {
            assert!(!has_credentials(text, kind), "{kind} {text}");
        }
    }

    #[test]
    fn sorts_sql_addresses_into_fields() {
        use ServiceKind::{Mssql, Postgres};
        let app = Some("app");
        let password = Some(PASSWORD);

        for (text, expected) in [
            ("db.internal", ("db.internal", None, None, None, None)),
            (
                "postgres://app:s3cr3t@db:6432/orders",
                ("db", Some(6432), Some("orders"), app, password),
            ),
            (
                "PostgreSQL://app:s3cr3t@db/orders?connect_timeout=5",
                ("db", None, Some("orders"), app, password),
            ),
            ("app:s3cr3t@db", ("db", None, None, app, password)),
            ("db:6432", ("db", Some(6432), None, None, None)),
            ("db:/orders", ("db", None, Some("orders"), None, None)),
            (
                "postgres://me%40corp:p%40s%2Fs%3A%25@db/my%20orders",
                (
                    "db",
                    None,
                    Some("my orders"),
                    Some("me@corp"),
                    Some("p@s/s:%"),
                ),
            ),
            (
                "jdbc:postgresql://db:6432/orders?user=app&password=s3cr3t",
                ("db", Some(6432), Some("orders"), app, password),
            ),
            (
                "postgres://db/orders?password=s3@c&r3t",
                ("db", None, Some("orders"), None, Some("s3@c")),
            ),
            (
                "postgres://app:s3cr3t@[2001:db8::1]:6432/orders",
                ("2001:db8::1", Some(6432), Some("orders"), app, password),
            ),
            ("::1", ("::1", None, None, None, None)),
            ("fe80::", ("fe80::", None, None, None, None)),
            (
                "postgres://db/orders?port=6432",
                ("db", Some(6432), Some("orders"), None, None),
            ),
            (
                "postgres://db:7000/orders?port=6432",
                ("db", Some(7000), Some("orders"), None, None),
            ),
            (
                "  \"postgres://app:s3cr3t@db/orders\" ",
                ("db", None, Some("orders"), app, password),
            ),
            ("'db.internal'", ("db.internal", None, None, None, None)),
            (
                "/var/run/postgresql",
                ("/var/run/postgresql", None, None, None, None),
            ),
            (
                "postgres://app:s3cr3t@h1:5432,h2:5432/orders",
                ("h1:5432,h2:5432", None, Some("orders"), app, password),
            ),
        ] {
            assert_parts(text, Postgres, expected);
        }

        let sa = Some("sa");
        for (text, expected) in [
            (
                "sql.internal\\SQLEXPRESS",
                ("sql.internal\\SQLEXPRESS", None, None, None, None),
            ),
            ("tcp:host,1433", ("host", Some(1433), None, None, None)),
            ("sql\\DEV,1500", ("sql\\DEV", Some(1500), None, None, None)),
            ("fe80::1,1500", ("fe80::1", Some(1500), None, None, None)),
            ("tcp:::1,1433", ("::1", Some(1433), None, None, None)),
            ("[::1],1500", ("[::1]", Some(1500), None, None, None)),
            (
                "jdbc:sqlserver://sql;portNumber=1500;databaseName=orders",
                ("sql", Some(1500), Some("orders"), None, None),
            ),
            (
                "sqlserver://sa:s3cr3t@sql:1500/orders",
                ("sql", Some(1500), Some("orders"), sa, password),
            ),
            (
                "sqlserver://sa:s3cr3t@sql/DEV?database=orders",
                ("sql\\DEV", None, Some("orders"), sa, password),
            ),
            (
                "jdbc:sqlserver://sql:1500;databaseName=orders;user=sa;password=s3&c%41;",
                ("sql", Some(1500), Some("orders"), sa, Some("s3&c%41")),
            ),
            (
                "jdbc:sqlserver://sql;instanceName=DEV;databaseName=orders",
                ("sql\\DEV", None, Some("orders"), None, None),
            ),
            (
                "CORP\\sa:s3cr3t@sql",
                ("sql", None, None, Some("CORP\\sa"), password),
            ),
        ] {
            assert_parts(text, Mssql, expected);
        }
    }

    #[test]
    fn keeps_in_the_host_what_the_other_providers_read_from_it() {
        use ServiceKind::*;
        let app = Some("app");
        let password = Some(PASSWORD);

        for (kind, text, expected) in [
            (
                Redis,
                "redis://:s3cr3t@cache:6380/0",
                ("cache", Some(6380), None, None, password),
            ),
            (
                Redis,
                "redis://app:s3cr3t@cache:6380/2?protocol=2",
                ("cache/2", Some(6380), None, app, password),
            ),
            (
                Redis,
                "rediss://:s3cr3t@cache:6380",
                ("rediss://cache", Some(6380), None, None, password),
            ),
            (Redis, "[::1]:6380", ("[::1]", Some(6380), None, None, None)),
            (
                MongoDb,
                "mongodb://app:s3cr3t@h1:27017,h2/orders?replicaSet=rs0",
                (
                    "mongodb://h1:27017,h2/orders?replicaSet=rs0",
                    None,
                    None,
                    app,
                    password,
                ),
            ),
            (
                // Azure Cosmos DB. No server can follow the last `@`.
                MongoDb,
                "mongodb://app:s3cr3t@app.example.com:10255/?ssl=true&appName=@app@",
                (
                    "mongodb://app.example.com:10255/?ssl=true&appName=@app@",
                    None,
                    None,
                    app,
                    password,
                ),
            ),
            (
                MongoDb,
                "app:s3cr3t@mongo:27018",
                ("mongo", Some(27018), None, app, password),
            ),
            (
                MongoDb,
                "app:s3cr3t@h1,h2/orders",
                ("mongodb://h1,h2/orders", None, None, app, password),
            ),
            (
                Jenkins,
                "https://app:s3cr3t@ci.example.com:8443/jenkins/",
                (
                    "https://ci.example.com/jenkins/",
                    Some(8443),
                    None,
                    app,
                    password,
                ),
            ),
            (
                Jenkins,
                "https://ci.example.com/job/@team",
                ("https://ci.example.com/job/@team", None, None, None, None),
            ),
            (
                Minio,
                "minio.internal:9000/base",
                ("minio.internal/base", Some(9000), None, None, None),
            ),
            (
                RabbitMq,
                "http://mq/path?a=1&password=s3cr3t&b=2",
                ("http://mq/path?a=1&b=2", None, None, None, password),
            ),
            (
                Kubernetes,
                "https://app:s3cr3t@rancher:6443/k8s/clusters/c-1",
                (
                    "https://rancher:6443/k8s/clusters/c-1",
                    None,
                    None,
                    app,
                    password,
                ),
            ),
        ] {
            assert_parts(text, kind, expected);
        }
    }

    #[test]
    fn the_port_field_moves_into_a_mongodb_uri() {
        for (text, port, host) in [
            // The provider also gives the port only to the last server of a plain list.
            ("h1,h2", "27018", "mongodb://h1,h2:27018"),
            ("h1:27019,h2", " 27018 ", "mongodb://h1:27019,h2:27018"),
            ("h1,h2:27019", "27018", "mongodb://h1,h2:27019"),
            ("localhost/app", "27018", "mongodb://localhost:27018/app"),
            ("[::1]/app", "27018", "mongodb://[::1]:27018/app"),
            ("app:s3cr3t@h1,h2/x", "27018", "mongodb://h1,h2:27018/x"),
            // The default port needs no text, and an address with a scheme is complete.
            ("h1,h2", "27017", "mongodb://h1,h2"),
            ("h1,h2", "", "mongodb://h1,h2"),
            ("mongodb://h1,h2/app", "27018", "mongodb://h1,h2/app"),
            // The provider reads the field next to a single server.
            ("h1", "27018", "h1"),
        ] {
            let address = parse_with_port(text, ServiceKind::MongoDb, port).unwrap();
            assert_eq!(address.host, host, "{text} {port}");
            assert_eq!(address.port, None, "{text} {port}");
        }

        let with_port = |text| parse_with_port(text, ServiceKind::MongoDb, "2701x");
        assert_eq!(with_port("h1,h2"), Err(AddressError::InvalidPort));
        assert!(with_port("mongodb://h1,h2").is_ok());
        assert!(with_port("h1:27018").is_ok());
    }

    #[test]
    fn a_base64_key_is_never_taken_for_a_server() {
        // A number at its start looks like a port, and `/` like the start of a path.
        let mut keys = vec![String::new()];
        for _ in 0..4 {
            keys = keys
                .iter()
                .flat_map(|key| ["", "7", "aB", "/", "+"].map(|part| format!("{key}{part}")))
                .collect();
        }
        for key in keys.iter().filter(|key| !key.is_empty()) {
            for kind in ServiceKind::ALL {
                let scheme = schemes(kind)[0];
                let text = format!("{scheme}://app:{key}@s3.internal/base");
                assert!(has_credentials(&text, kind), "{text}");
                if let Ok(address) = parse(&text, kind) {
                    assert_eq!(address.password.as_ref(), Some(key), "{text}");
                }
            }
        }
    }

    #[test]
    fn raw_special_characters_stay_part_of_the_password() {
        for password in [
            "s3/c", "s3?c", "s3#c", "s3;c", "s3@c", "s3://c", "s3:c", "/c",
        ] {
            let address = parsed(
                &format!("postgres://app:{password}@db:6432/orders"),
                ServiceKind::Postgres,
            );
            assert_eq!(address.password.as_deref(), Some(password));
            assert_eq!(address.username.as_deref(), Some("app"));
            assert_eq!(address.host, "db");
            assert_eq!(address.port, Some(6432));
        }
    }

    #[test]
    fn refuses_to_guess() {
        use ServiceKind::*;
        for (kind, text, expected) in [
            // `app:12` can be a server with a port, and `/cr3t@db` its path.
            (
                Postgres,
                "postgres://app:12/s3cr3t@db",
                AddressError::Ambiguous,
            ),
            (
                Postgres,
                "postgres://app:s3@cr/3t@db/x",
                AddressError::Ambiguous,
            ),
            (Jenkins, "https://u:s3@cr/3t@host/", AddressError::Ambiguous),
            // `u:7` can be a server with a port, and `/s3cr3t@host` its path.
            (Minio, "https://u:7/s3cr3t@host", AddressError::Ambiguous),
            (Minio, "u:7/s3cr3t/@s3.internal", AddressError::Ambiguous),
            (
                RabbitMq,
                "https://u:7/s3#cr3t@host",
                AddressError::Ambiguous,
            ),
            // `cr` can be the server and `t=3t@host` a parameter.
            (
                Postgres,
                "postgres://app:s3@cr;t=3t@host/x",
                AddressError::Ambiguous,
            ),
            (
                Postgres,
                "postgres://app:s3@cr/x?t=3t@host",
                AddressError::Ambiguous,
            ),
            (
                Jenkins,
                "https://u:s3@cr#t=3t@host",
                AddressError::Ambiguous,
            ),
            (
                Jenkins,
                "https://app:12#s3cr3t@host",
                AddressError::Ambiguous,
            ),
            (Postgres, "app:s3cr3t", AddressError::InvalidPort),
            (Postgres, "db:70000", AddressError::InvalidPort),
            (Postgres, "db:0", AddressError::InvalidPort),
            (
                Postgres,
                "postgres://db/x?port=70000",
                AddressError::InvalidPort,
            ),
            (
                Postgres,
                "postgres://db/x?port=+80",
                AddressError::InvalidPort,
            ),
            (
                Mssql,
                "sqlserver://db;portNumber=x",
                AddressError::InvalidPort,
            ),
            (Mssql, "sql,", AddressError::InvalidPort),
            (Mssql, "sql,0", AddressError::InvalidPort),
            (Mssql, "sql,1500,1600", AddressError::InvalidPort),
            (Mssql, "sql:1500,1600", AddressError::InvalidPort),
            (Postgres, "postgres:///orders", AddressError::MissingHost),
            // The number can be a password.
            (Redis, "redis://:48213", AddressError::MissingHost),
            (Mssql, "tcp:,1433", AddressError::MissingHost),
            // A login that still misses its password and server.
            (Postgres, "postgres://app:", AddressError::Unreadable),
            (Postgres, "app:", AddressError::Unreadable),
            (Redis, "redis://:", AddressError::Unreadable),
            (Kubernetes, "https://app:", AddressError::Unreadable),
            // Text in front of the scheme.
            (
                Postgres,
                "DATABASE_URL=postgres://app:s3cr3t@db/x",
                AddressError::Unreadable,
            ),
            (
                Postgres,
                "DATABASE_URL: postgres://app:s3cr3t@db/x",
                AddressError::Unreadable,
            ),
            (
                Postgres,
                "\"postgres://app:s3cr3t@db/x",
                AddressError::Unreadable,
            ),
            (Postgres, "\"postgres://db/x", AddressError::Unreadable),
            (
                Postgres,
                "DATABASE_URL: postgres://db/x?user=app&password=s3cr3t",
                AddressError::Unreadable,
            ),
            (
                Mssql,
                "jdbc:jtds:sqlserver://sql:1433/orders;user=sa;password=s3cr3t",
                AddressError::Unreadable,
            ),
            (Postgres, "postgres://app:%FF@db", AddressError::Unreadable),
            (
                Mssql,
                "Server=db;User Id=sa;Password=s3cr3t",
                AddressError::Unreadable,
            ),
            (
                Mssql,
                "sqlserver://db;user=sa;password={s3;cr3t}",
                AddressError::Unreadable,
            ),
            (
                Postgres,
                "host=db user=app password=s3cr3t",
                AddressError::Unreadable,
            ),
        ] {
            assert_eq!(parse(text, kind), Err(expected), "{kind} {text}");
        }
    }

    #[test]
    fn a_login_is_taken_out_even_when_the_rest_is_wrong() {
        for (text, host) in [
            ("postgres://app:s3cr3t@db:70000", "db:70000"),
            ("postgres://app:s3cr3t@:5432/orders", ":5432"),
            ("postgres://app:s3cr3t@db:", "db"),
        ] {
            let address = parsed(text, ServiceKind::Postgres);
            assert_eq!(address.host, host);
            assert_eq!(address.port, None);
            assert_eq!(address.username.as_deref(), Some("app"));
            assert_eq!(address.password.as_deref(), Some(PASSWORD));
        }
    }

    #[test]
    fn a_long_text_does_not_block_the_window() {
        let started = std::time::Instant::now();
        for kind in [ServiceKind::Postgres, ServiceKind::MongoDb] {
            for part in ["=", "a=", "= ", ",", "@"] {
                let text = part.repeat(100_000 / part.len());
                let _ = has_credentials(&text, kind);
                let _ = parse(&text, kind);
                let _ = asks_for_same_tls(&format!("mongodb://h/?{text}"), &text, kind);
            }
        }
        // A search that starts again at every `=` needs more than a minute for a single call, even
        // in a release build.
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(60), "{elapsed:?}");
    }

    #[test]
    fn names_the_service_a_foreign_address_belongs_to() {
        use ServiceKind::*;
        for (kind, text, owner) in [
            (Redis, "postgres://app:s3cr3t@db/x", Postgres),
            (Postgres, "mongodb+srv://app:s3cr3t@db/x", MongoDb),
            (Jenkins, "redis://:s3cr3t@db", Redis),
            (Redis, "amqp://guest:s3cr3t@mq", RabbitMq),
            (MongoDb, "jdbc:sqlserver://db;password=s3cr3t", Mssql),
        ] {
            let error = parse(text, kind).unwrap_err();
            assert_eq!(error, AddressError::OtherService { owner, kind });
            assert!(error.to_string().contains(owner.label()));
        }
        for (kind, text) in [
            (Postgres, "https://db"),
            (RabbitMq, "amqp://guest:s3cr3t@mq:5672"),
            (Postgres, "s3cr3t://db"),
        ] {
            let error = parse(text, kind).unwrap_err();
            assert_eq!(error, AddressError::UnknownScheme { kind });
            assert!(!error.to_string().contains("s3cr3t"));
        }
    }

    #[test]
    fn a_login_can_be_taken_out_of_an_address_of_another_service() {
        let address =
            strip_credentials("amqp://guest:s3cr3t@mq:5672/v", ServiceKind::RabbitMq).unwrap();
        assert_eq!(address.host, "amqp://mq:5672/v");
        assert_eq!(address.username.as_deref(), Some("guest"));
        assert_eq!(address.password.as_deref(), Some(PASSWORD));
    }

    #[test]
    fn reports_the_tls_mode_an_address_asks_for() {
        use ServiceKind::*;
        for (kind, text, expected) in [
            (Postgres, "postgres://db/x", None),
            (
                Postgres,
                "postgres://db/x?sslmode=disable",
                Some(TlsMode::Disable),
            ),
            (
                Postgres,
                "postgres://db/x?sslmode=require",
                Some(TlsMode::Require),
            ),
            (
                Postgres,
                "postgres://db/x?sslmode=verify-ca",
                Some(TlsMode::VerifyFull),
            ),
            (Postgres, "postgres://db/x?ssl=true", Some(TlsMode::Require)),
            (
                Postgres,
                "jdbc:postgresql://db/x?ssl=true",
                Some(TlsMode::VerifyFull),
            ),
            (
                Mssql,
                "sqlserver://db;encrypt=true",
                Some(TlsMode::VerifyFull),
            ),
            (
                Mssql,
                "sqlserver://db;encrypt=true;trustServerCertificate=true",
                Some(TlsMode::Require),
            ),
            (Mssql, "sqlserver://db;encrypt=false", None),
            (Redis, "redis://cache", None),
            (Redis, "rediss://cache", Some(TlsMode::VerifyFull)),
            (MongoDb, "mongodb://h1", None),
            (MongoDb, "mongodb://h1/?tls=true", Some(TlsMode::VerifyFull)),
            (
                MongoDb,
                "mongodb://h1/?tls=true&tlsInsecure=true",
                Some(TlsMode::Require),
            ),
            (MongoDb, "mongodb+srv://h1", Some(TlsMode::VerifyFull)),
            (MongoDb, "mongodb+srv://h1/?tls=false", None),
            (Jenkins, "https://ci", None),
        ] {
            assert_eq!(parsed(text, kind).tls, expected, "{kind} {text}");
        }
    }

    #[test]
    fn a_tls_mode_holds_for_the_same_request_to_the_same_server() {
        use ServiceKind::*;
        let mongo = "mongodb://h1:27017,h2/app?tls=true";
        for (kind, old, new, expected) in [
            (MongoDb, mongo, mongo, true),
            (MongoDb, mongo, "mongodb://h2,h3/?ssl=true", true),
            (MongoDb, mongo, "mongodb://app:s3cr3t@h2/?tls=true", true),
            (MongoDb, mongo, "mongodb://h3/?tls=true", false),
            (
                MongoDb,
                mongo,
                "mongodb://h2/?tls=true&tlsInsecure=true",
                false,
            ),
            (MongoDb, "mongodb://h2", mongo, false),
            (MongoDb, "", mongo, false),
            (
                Postgres,
                "postgres://db/x?sslmode=require",
                "postgres://db/y?sslmode=require",
                true,
            ),
            (Postgres, "db", "postgres://db/x?sslmode=require", false),
        ] {
            assert_eq!(
                asks_for_same_tls(old, new, kind),
                expected,
                "{kind} {old} -> {new}"
            );
        }
    }

    #[test]
    fn debug_output_redacts_the_password() {
        let address = parsed("postgres://app:s3cr3t@db", ServiceKind::Postgres);
        let debug = format!("{address:?}");
        assert!(!debug.contains(PASSWORD), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }
}
