//! A tiny TDS server for tests, which shows exactly what the provider sends over which connection.
//!
//! It accepts any login without encryption and answers every SQL batch and parameterised query with
//! the reply a test chooses. It runs on plain threads that end with the test process.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use tiberius::{AuthMethod, Config, EncryptionLevel};

const PACKET_BATCH: u8 = 0x01;
const PACKET_RPC: u8 = 0x03;
const PACKET_LOGIN: u8 = 0x10;
const PACKET_PRELOGIN: u8 = 0x12;

/// One value of a result row.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Cell {
    Int(i32),
    Text(&'static str),
}

/// Answer to one SQL batch or parameterised query.
pub(crate) enum Reply {
    /// Result sets, each a column name and the rows; one row is a list of cells.
    Sets(Vec<(&'static str, Vec<Vec<Cell>>)>),
    /// The same, followed by a server error.
    Error(Vec<(&'static str, Vec<Vec<Cell>>)>, &'static str),
    /// No answer until the client disconnects.
    Hang,
}

impl Reply {
    /// A batch without result sets.
    pub(crate) fn empty() -> Self {
        Self::Sets(Vec::new())
    }

    /// One result set with a single integer column.
    pub(crate) fn ints(column: &'static str, values: &[i32]) -> Self {
        Self::Sets(vec![int_set(column, values)])
    }
}

/// A result set with a single integer column.
pub(crate) fn int_set(column: &'static str, values: &[i32]) -> (&'static str, Vec<Vec<Cell>>) {
    let rows = values.iter().map(|value| vec![Cell::Int(*value)]).collect();
    (column, rows)
}

/// What the server received.
#[derive(Default)]
struct Log {
    /// Database named by each login, in connection order.
    logins: Vec<String>,
    /// Connection index and text of each SQL batch or parameterised query.
    batches: Vec<(usize, String)>,
}

type Script = dyn Fn(usize, &str) -> Reply + Send + Sync;

/// A running fake server.
pub(crate) struct FakeServer {
    port: u16,
    log: Arc<Mutex<Log>>,
}

impl FakeServer {
    /// Starts a server that answers each batch with `script(connection index, batch text)`.
    pub(crate) fn start(script: impl Fn(usize, &str) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let log = Arc::new(Mutex::new(Log::default()));
        let shared = log.clone();
        let script: Arc<Script> = Arc::new(script);
        std::thread::spawn(move || {
            for (index, stream) in listener.incoming().flatten().enumerate() {
                let (script, log) = (script.clone(), shared.clone());
                std::thread::spawn(move || serve(stream, index, &*script, &log));
            }
        });
        Self { port, log }
    }

    /// Client configuration for this server with `profile_db` as the profile's database.
    pub(crate) fn config(&self) -> Config {
        let mut config = Config::new();
        config.host("127.0.0.1");
        config.port(self.port);
        config.database("profile_db");
        config.authentication(AuthMethod::sql_server("user", "unused"));
        config.encryption(EncryptionLevel::NotSupported);
        config
    }

    /// Databases of the logins so far, in connection order.
    pub(crate) fn logins(&self) -> Vec<String> {
        self.log.lock().expect("log").logins.clone()
    }

    /// Every batch received so far.
    pub(crate) fn batches(&self) -> Vec<(usize, String)> {
        self.log.lock().expect("log").batches.clone()
    }

    /// Text of the batches received on one connection.
    pub(crate) fn batches_on(&self, connection: usize) -> Vec<String> {
        self.batches()
            .into_iter()
            .filter(|(index, _)| *index == connection)
            .map(|(_, batch)| batch)
            .collect()
    }
}

/// Answers one client until it disconnects.
fn serve(mut stream: TcpStream, index: usize, script: &Script, log: &Mutex<Log>) {
    while let Some((kind, payload)) = read_message(&mut stream) {
        let answer = match kind {
            PACKET_PRELOGIN => prelogin_answer(),
            PACKET_LOGIN => {
                log.lock()
                    .expect("log")
                    .logins
                    .push(login_database(&payload));
                login_answer()
            }
            PACKET_BATCH | PACKET_RPC => {
                let headers = u32::from_le_bytes(payload[..4].try_into().expect("length"));
                let body = &payload[headers as usize..];
                let batch = if kind == PACKET_RPC {
                    rpc_statement(body)
                } else {
                    decode_utf16(body)
                };
                log.lock()
                    .expect("log")
                    .batches
                    .push((index, batch.clone()));
                match script(index, &batch) {
                    Reply::Sets(sets) => batch_answer(&sets, None),
                    Reply::Error(sets, message) => batch_answer(&sets, Some(message)),
                    Reply::Hang => continue,
                }
            }
            other => panic!("unexpected TDS packet type {other:#x}"),
        };
        if write_message(&mut stream, &answer).is_err() {
            return;
        }
    }
}

/// Reads packets up to the end of a message.
fn read_message(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut payload = Vec::new();
    loop {
        let mut header = [0u8; 8];
        stream.read_exact(&mut header).ok()?;
        let length = usize::from(u16::from_be_bytes([header[2], header[3]])) - header.len();
        let start = payload.len();
        payload.resize(start + length, 0);
        stream.read_exact(&mut payload[start..]).ok()?;
        if header[1] & 1 == 1 {
            return Some((header[0], payload));
        }
    }
}

/// Sends a tabular response, split into packets of the default size.
fn write_message(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let mut chunks = payload.chunks(4_000).peekable();
    while let Some(chunk) = chunks.next() {
        let length = u16::try_from(chunk.len() + 8).expect("packet length");
        let mut packet = vec![0x04, u8::from(chunks.peek().is_none())];
        packet.extend(length.to_be_bytes());
        packet.extend([0, 0, 1, 0]);
        packet.extend(chunk);
        stream.write_all(&packet)?;
    }
    stream.flush()
}

fn prelogin_answer() -> Vec<u8> {
    // Version (6 bytes at offset 11) and encryption (1 byte at offset 17): "not supported".
    vec![0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 16, 0, 0, 0, 0, 0, 2]
}

fn login_answer() -> Vec<u8> {
    let mut ack = vec![1];
    ack.extend(0x7400_0004u32.to_be_bytes());
    ack.extend(b_varchar("fake"));
    ack.extend(0u32.to_le_bytes());
    let mut answer = vec![0xad];
    answer.extend(u16::try_from(ack.len()).expect("length").to_le_bytes());
    answer.extend(ack);
    answer.extend(done());
    answer
}

/// Database name in a LOGIN7 message.
fn login_database(payload: &[u8]) -> String {
    let field = |at: usize| usize::from(u16::from_le_bytes([payload[at], payload[at + 1]]));
    let (offset, chars) = (field(68), field(70));
    decode_utf16(&payload[offset..offset + chars * 2])
}

/// Statement of an `sp_executesql` call, which is the text of its first parameter `stmt`.
fn rpc_statement(body: &[u8]) -> String {
    // Procedure and flags (6 bytes), parameter name (9) and status (1), then the type: its id, the
    // size (0xffff for long text) and the collation (5).
    let is_long = body[17..19] == [0xff, 0xff];
    let (length, text) = if is_long {
        // An unknown total length (8 bytes) comes before the only chunk.
        let length = u32::from_le_bytes(body[32..36].try_into().expect("length"));
        (length as usize, &body[36..])
    } else {
        let length = u16::from_le_bytes([body[24], body[25]]);
        (usize::from(length), &body[26..])
    };
    decode_utf16(&text[..length])
}

fn batch_answer(sets: &[(&'static str, Vec<Vec<Cell>>)], error: Option<&str>) -> Vec<u8> {
    let mut answer = Vec::new();
    for (column, rows) in sets {
        let width = rows.first().map_or(1, Vec::len);
        answer.push(0x81);
        answer.extend(u16::try_from(width).expect("columns").to_le_bytes());
        for position in 0..width {
            answer.extend([0; 6]);
            match rows.first().map(|row| row[position]) {
                Some(Cell::Text(_)) => answer.extend([0xe7, 0, 1, 0, 0, 0, 0, 0]),
                _ => answer.extend([0x26, 4]),
            }
            answer.extend(b_varchar(column));
        }
        for row in rows {
            answer.push(0xd1);
            for cell in row {
                match cell {
                    Cell::Int(value) => {
                        answer.push(4);
                        answer.extend(value.to_le_bytes());
                    }
                    Cell::Text(text) => {
                        let bytes = encode_utf16(text);
                        answer.extend(u16::try_from(bytes.len()).expect("text").to_le_bytes());
                        answer.extend(bytes);
                    }
                }
            }
        }
    }
    if let Some(message) = error {
        let mut token = 50_000u32.to_le_bytes().to_vec();
        token.extend([1, 16]);
        token.extend(u16::try_from(message.len()).expect("message").to_le_bytes());
        token.extend(encode_utf16(message));
        token.extend(b_varchar(""));
        token.extend(b_varchar(""));
        token.extend(1u32.to_le_bytes());
        answer.push(0xaa);
        answer.extend(u16::try_from(token.len()).expect("length").to_le_bytes());
        answer.extend(token);
    }
    answer.extend(done());
    answer
}

fn done() -> Vec<u8> {
    let mut token = vec![0xfd];
    token.extend([0; 12]);
    token
}

/// Length-prefixed UTF-16 text; only used with ASCII, so characters and code units agree.
fn b_varchar(text: &str) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(text.len()).expect("short text")];
    bytes.extend(encode_utf16(text));
    bytes
}

fn encode_utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}
