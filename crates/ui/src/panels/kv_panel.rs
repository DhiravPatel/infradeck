//! Redis-style key/value browser and editor.
//!
//! The panel borrows the [`KeyValueProvider`] capability from [`ConnectionManager`]; it never
//! opens a Redis connection itself. Keys are scanned page by page into a virtualized list, and the
//! selected key is read through a database-scoped provider so switching `db0`/`db1` never reads a
//! key from the wrong logical database.
//!
//! Every asynchronous operation is guarded by a generation counter and, where it can be replaced,
//! kept in a [`Task`] field: refreshing, switching database or closing the tab drops the previous
//! result instead of letting it overwrite the new one.
//!
//! # What Save writes
//!
//! The editor keeps the stored text next to the text on screen (see [`EditorText`]). Formatted
//! JSON is only a way to read the value: while nobody edits it, Save writes the stored bytes.
//! After an edit, Save writes exactly what the editor shows, line breaks included, the Format
//! button switches off and a note below the editor says so. The TTL is sent only when its field
//! was changed. Just before writing, the key is read again; a key that is gone or was changed by
//! another client is never overwritten without asking. That read and the write are one background
//! step, so a started save ends the same way when the user types on, opens another key or closes
//! the tab. A finished save leaves the editor alone for the same reason.

use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dock::{BasePanel, Panel as DockPanel, PanelEvent};
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::resizable::{h_resizable, resizable_panel};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, IndexPath, Selectable as _, Sizable as _,
    StyledExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::*;
use infradeck_core::{
    AgentFocus, CellValue, ConnectionProfile, CoreError, KvDatabase, KvTtl, KvValue, ServiceKind,
};
use uuid::Uuid;

use crate::connection_color;
use crate::connections::{ConnectionEvent, ConnectionManager, ConnectionStatus};
use crate::dialogs::ProdConfirmLabels;
use crate::icons::{Lucide, service_brand_icon};
use crate::panels::format_util::{human_bytes, normalize_scan_pattern, pretty_json_or_raw};
use crate::panels::write_confirm::{
    Answer, PlainQuestion, WritePanel, WriteReview, WriteSession, WriteTarget, ask, confirm_write,
    needs_production_review, same_server, short_name, visible_name,
};
use crate::runtime;
use crate::session::SavedTab;
use crate::state::{ProfilesModel, StatusMessage};
use crate::syntax::{detect_language, highlight_text};

/// Height of the compact single-row toolbar.
const TOOLBAR_HEIGHT: Pixels = px(40.);

/// Height of one virtualized key row.
const ROW_HEIGHT: Pixels = px(26.);

/// Keys requested per scan page.
const SCAN_PAGE: usize = 200;

/// Maximum number of value bytes read for the editor.
const MAX_VALUE_BYTES: usize = 1_048_576;

/// Events raised by [`KvPanel`] so the workspace can drop its tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvPanelEvent {
    /// The panel left the dock; the tab for this connection can be forgotten.
    Closed(Uuid),
    /// The persisted state of the panel changed and should be saved.
    SessionChanged,
}

/// The text in the value editor and the stored text it stands for.
///
/// `source` is what Save writes while the editor still holds `shown`. Formatting therefore never
/// changes a value by itself; an edit makes the text on screen the value.
struct EditorText {
    source: String,
    shown: SharedString,
    formatted: bool,
}

impl EditorText {
    fn is_edited(&self, current: &str) -> bool {
        self.shown.as_ref() != current
    }

    /// The text to store when the editor holds `current`.
    fn to_save(&self, current: &str) -> String {
        if self.is_edited(current) {
            current.to_string()
        } else {
            self.source.clone()
        }
    }
}

/// One string value the user asked to store, compared as a whole before anything is written.
#[derive(Clone, PartialEq)]
struct KeyWrite {
    db_index: u32,
    key: String,
    content: String,
    ttl: KvTtl,
}

/// How a save ended on the server.
enum SaveOutcome {
    /// Stored over this value, or as a new key.
    Saved(Option<KvValue>),
    /// The key holds something else than the user agreed to replace, so it was left alone.
    Changed(Option<KvValue>),
    /// The key could not be read, so it was left alone.
    Unchecked(CoreError),
}

/// A dockable key/value browser bound to one connection profile.
pub struct KvPanel {
    profile: ConnectionProfile,
    read_only: bool,
    missing: bool,
    profiles: Entity<ProfilesModel>,
    connections: Entity<ConnectionManager>,
    focus_handle: FocusHandle,

    databases: Vec<KvDatabase>,
    db_index: u32,
    database_select: Entity<SelectState<Vec<SharedString>>>,

    pattern_input: Entity<InputState>,
    keys: Vec<String>,
    cursor: Option<String>,
    scanning: bool,
    databases_loading: bool,

    selected: Option<String>,
    /// Counts opened keys, so a finished save knows whether its editor is still open.
    selection_seq: u64,
    value: Option<KvValue>,
    value_loading: bool,
    ttl_input: Entity<InputState>,
    /// TTL field text as filled in from the server; Save keeps the expiry while it is unchanged.
    ttl_loaded: String,
    value_editor: Entity<TextareaState>,
    editor_text: Option<EditorText>,
    /// Whether the user changed the editor since `editor_text` was shown.
    edited: bool,
    /// Whether JSON values open formatted; follows the last use of the Format button.
    format_json: bool,
    saving: bool,

    status: Option<StatusMessage>,
    scroll: UniformListScrollHandle,
    generation: u64,
    databases_task: Option<Task<()>>,
    scan_task: Option<Task<()>>,
    value_task: Option<Task<()>>,
    delete_task: Option<Task<()>>,
    needs_connect: bool,
    _subscriptions: Vec<Subscription>,
}

impl KvPanel {
    /// Builds the panel state and leases the connection without touching the network.
    fn build(
        profile: ConnectionProfile,
        profiles: Entity<ProfilesModel>,
        connections: Entity<ConnectionManager>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let db_index = profile
            .database
            .as_deref()
            .and_then(|database| database.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let database_select = cx.new(|cx| {
            SelectState::new(
                Vec::<SharedString>::new(),
                Some(IndexPath::new(0)),
                window,
                cx,
            )
        });
        let pattern_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter keys…")
                .clean_on_escape()
        });
        let ttl_input = cx.new(|cx| InputState::new(window, cx).placeholder("TTL seconds"));
        let value_editor = cx.new(|cx| TextareaState::new(window, cx).auto_grow(8, 40));

        let mut this = Self {
            read_only: profile.read_only,
            profile,
            missing: false,
            profiles,
            connections: connections.clone(),
            focus_handle: cx.focus_handle(),
            databases: Vec::new(),
            db_index,
            database_select,
            pattern_input,
            keys: Vec::new(),
            cursor: None,
            scanning: false,
            databases_loading: false,
            selected: None,
            selection_seq: 0,
            value: None,
            value_loading: false,
            ttl_input,
            ttl_loaded: String::new(),
            value_editor,
            editor_text: None,
            edited: false,
            format_json: true,
            saving: false,
            status: None,
            scroll: UniformListScrollHandle::new(),
            generation: 0,
            databases_task: None,
            scan_task: None,
            value_task: None,
            delete_task: None,
            needs_connect: false,
            _subscriptions: Vec::new(),
        };
        this.subscribe(window, cx);
        let id = this.profile.id;
        connections.update(cx, |manager, _| manager.add_lease(id));
        this
    }

    /// Opens the shared session and loads the database list.
    fn connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.profile.id;
        self.connections
            .update(cx, |manager, cx| manager.ensure_connected(id, cx));
        self.load_databases(window, cx);
    }

    /// Builds the panel and leases the connection from `connections`.
    pub fn new(
        profile: ConnectionProfile,
        profiles: Entity<ProfilesModel>,
        connections: Entity<ConnectionManager>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut this = Self::build(profile, profiles, connections, window, cx);
        this.connect(window, cx);
        this
    }

    /// Builds a lazily restorable panel; the first activation connects it.
    pub fn restored(
        profile: ConnectionProfile,
        profiles: Entity<ProfilesModel>,
        connections: Entity<ConnectionManager>,
        db_index: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut this = Self::build(profile, profiles, connections, window, cx);
        this.db_index = db_index;
        this.sync_database_select(window, cx);
        this.needs_connect = true;
        this
    }

    /// Aligns the database select with the stored `db_index` once the list is available.
    fn sync_database_select(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(position) = self
            .databases
            .iter()
            .position(|database| database.index == self.db_index)
        else {
            return;
        };
        self.database_select.update(cx, |select, cx| {
            select.set_selected_index(Some(IndexPath::new(position)), window, cx);
        });
    }

    /// Persisted session description of this panel.
    pub fn saved_tab(&self, _cx: &App) -> SavedTab {
        SavedTab::Kv {
            connection_id: self.profile.id,
            db_index: self.db_index,
        }
    }

    /// The profile this panel is bound to.
    pub fn profile(&self) -> &ConnectionProfile {
        &self.profile
    }

    /// Focus context for the AI Copilot.
    pub fn agent_focus(&self) -> AgentFocus {
        AgentFocus::Key {
            connection: self.profile.id,
            database: Some(self.db_index.to_string()),
            key: self.selected.clone(),
        }
    }

    /// Replaces the snapshot shown by the panel after an edit.
    ///
    /// A value read from the previous server is dropped, so it can never be saved to the new one.
    pub fn set_profile(&mut self, profile: ConnectionProfile, cx: &mut Context<Self>) {
        if !same_server(&self.profile, &profile) {
            self.selected = None;
            self.value = None;
        }
        self.read_only = profile.read_only;
        self.profile = profile;
        self.missing = false;
        cx.notify();
    }

    /// Marks the panel as pointing at a profile that no longer exists.
    pub fn mark_missing(&mut self, cx: &mut Context<Self>) {
        self.missing = true;
        self.stop_tasks();
        self.keys.clear();
        self.selected = None;
        self.value = None;
        self.status = None;
        cx.notify();
    }

    /// Switches the browser to one logical database and scans it again.
    pub fn focus_database(&mut self, db_index: u32, window: &mut Window, cx: &mut Context<Self>) {
        let changed = self.db_index != db_index;
        self.db_index = db_index;
        self.sync_database_select(window, cx);
        self.keys.clear();
        self.selected = None;
        self.value = None;
        self.scan(true, window, cx);
        if changed {
            cx.emit(KvPanelEvent::SessionChanged);
        }
    }

    fn subscribe(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pattern = self.pattern_input.clone();
        self._subscriptions.push(cx.subscribe_in(
            &pattern,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.scan(true, window, cx);
                }
            },
        ));

        let ttl = self.ttl_input.clone();
        self._subscriptions
            .push(cx.subscribe(&ttl, |_, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            }));
        let editor = self.value_editor.clone();
        self._subscriptions.push(
            cx.subscribe(&editor, |this, editor, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.edited = this
                        .editor_text
                        .as_ref()
                        .is_some_and(|text| text.is_edited(editor.read(cx).value().as_ref()));
                    cx.notify();
                }
            }),
        );

        let select = self.database_select.clone();
        self._subscriptions.push(cx.subscribe_in(
            &select,
            window,
            |this, _, event: &SelectEvent<Vec<SharedString>>, window, cx| {
                let SelectEvent::Confirm(Some(label)) = event else {
                    return;
                };
                let Some(index) = label.trim_start_matches("db").trim().parse::<u32>().ok() else {
                    return;
                };
                this.focus_database(index, window, cx);
            },
        ));

        let connections = self.connections.clone();
        self._subscriptions.push(cx.subscribe_in(
            &connections,
            window,
            |this, _, event: &ConnectionEvent, window, cx| {
                let ConnectionEvent::StateChanged(id) = event else {
                    return;
                };
                if *id != this.profile.id {
                    return;
                }
                match this.connections.read(cx).status(*id) {
                    ConnectionStatus::Ready => this.load_databases(window, cx),
                    ConnectionStatus::Failed(message) => {
                        this.load_databases_failed(message.clone(), cx)
                    }
                    ConnectionStatus::Idle | ConnectionStatus::Connecting => {}
                }
                cx.notify();
            },
        ));
    }

    /// Reads the database list and starts the first scan once it arrived.
    fn load_databases(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(provider) = self.connections.read(cx).kv(self.profile.id) else {
            self.databases_loading = true;
            self.connections.update(cx, |manager, cx| {
                manager.ensure_connected(self.profile.id, cx)
            });
            cx.notify();
            return;
        };

        self.databases_loading = true;
        let task = runtime::spawn_io(cx, async move { provider.list_databases().await });
        self.databases_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.databases_loading = false;
                match result {
                    Ok(databases) => this.apply_databases(databases, window, cx),
                    Err(err) => {
                        this.set_error(format!("Could not list Redis databases: {err}"), cx)
                    }
                }
            });
        }));
    }

    fn load_databases_failed(&mut self, message: String, cx: &mut Context<Self>) {
        self.databases_loading = false;
        self.scanning = false;
        self.set_error(message, cx);
    }

    fn apply_databases(
        &mut self,
        databases: Vec<KvDatabase>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.databases = databases;
        let items: Vec<SharedString> = self
            .databases
            .iter()
            .map(|database| SharedString::from(format!("db{}", database.index)))
            .collect();
        let position = self
            .databases
            .iter()
            .position(|database| database.index == self.db_index)
            .unwrap_or(0);
        let previous_index = self.db_index;
        if let Some(database) = self.databases.get(position) {
            self.db_index = database.index;
        }
        let changed = self.db_index != previous_index;
        self.database_select.update(cx, |select, cx| {
            select.set_items(items, window, cx);
            select.set_selected_index(Some(IndexPath::new(position)), window, cx);
        });
        self.scan(true, window, cx);
        if changed {
            cx.emit(KvPanelEvent::SessionChanged);
        }
    }

    /// Scans the current database, either from the beginning or from the stored cursor.
    fn scan(&mut self, reset: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.missing {
            return;
        }
        let Some(provider) = self.connections.read(cx).kv(self.profile.id) else {
            self.connections.update(cx, |manager, cx| {
                manager.ensure_connected(self.profile.id, cx)
            });
            self.set_error("Not connected".to_string(), cx);
            return;
        };
        if !reset && (self.scanning || self.cursor.is_none()) {
            return;
        }

        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        let pattern = normalize_scan_pattern(self.pattern_input.read(cx).value().as_ref());
        let cursor = if reset { None } else { self.cursor.clone() };
        let index = self.db_index;
        let page_cursor = cursor.clone();
        if reset {
            self.keys.clear();
            self.cursor = None;
            self.selected = None;
            self.value = None;
            self.value_loading = false;
            self.value_task = None;
        }
        self.scanning = true;
        self.status = None;
        cx.notify();

        let task = runtime::spawn_io(cx, async move {
            let database = provider.for_database(index).await?;
            database.scan(&pattern, page_cursor, SCAN_PAGE).await
        });
        self.scan_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, _window, cx| {
                if this.generation != generation {
                    return;
                }
                this.scanning = false;
                match result {
                    Ok(page) => {
                        let mut keys = page.keys;
                        keys.sort();
                        if reset {
                            this.keys = keys;
                        } else {
                            this.keys.extend(keys);
                        }
                        this.cursor = page.cursor;
                    }
                    Err(err) => this.set_error(format!("Scan failed: {err}"), cx),
                }
                cx.notify();
            });
        }));
    }

    fn select_key(&mut self, key: String, window: &mut Window, cx: &mut Context<Self>) {
        self.selected = Some(key);
        self.selection_seq = self.selection_seq.wrapping_add(1);
        self.value = None;
        self.status = None;
        // The previous key's body must not stay on screen while the new one loads.
        self.set_ttl(String::new(), window, cx);
        self.editor_text = None;
        self.edited = false;
        self.value_editor.update(cx, |editor, cx| {
            editor.set_value(String::new(), window, cx);
        });
        self.load_value(window, cx);
        cx.emit(KvPanelEvent::SessionChanged);
    }

    /// Fills the TTL field and remembers its text, so only a change by the user is ever sent.
    fn set_ttl(&mut self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        self.ttl_loaded = text.clone();
        self.ttl_input.update(cx, |input, cx| {
            input.set_value(text, window, cx);
        });
    }

    /// Reads the selected key into the value editor.
    fn load_value(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(key) = self.selected.clone() else {
            return;
        };
        let Some(provider) = self.connections.read(cx).kv(self.profile.id) else {
            return;
        };

        self.value_loading = true;
        // Cleared here and not when the value arrives: a save of the previous key may report a
        // problem in between.
        self.status = None;
        let generation = self.generation;
        let index = self.db_index;
        cx.notify();

        let task = runtime::spawn_io(cx, async move {
            let database = provider.for_database(index).await?;
            database.get(&key, Some(MAX_VALUE_BYTES)).await
        });
        self.value_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.generation != generation {
                    return;
                }
                this.value_loading = false;
                match result {
                    Ok(Some(value)) => this.apply_value(value, window, cx),
                    Ok(None) => {
                        this.selected = None;
                        this.value = None;
                        this.set_error("The key no longer exists".to_string(), cx);
                    }
                    Err(err) => this.set_error(format!("Could not read the key: {err}"), cx),
                }
                cx.notify();
            });
        }));
    }

    fn apply_value(&mut self, value: KvValue, window: &mut Window, cx: &mut Context<Self>) {
        self.set_ttl(ttl_text(&value), window, cx);

        let source = value_text(&value);
        let (text, formatted) = if self.format_json {
            pretty_json_or_raw(&source)
        } else {
            (source.clone(), false)
        };
        self.value_editor.update(cx, |editor, cx| {
            editor.set_value(text, window, cx);
        });
        self.remember_editor(source, formatted, cx);
        self.value = Some(value);
        cx.notify();
    }

    /// Records that the text now in the editor stands for `source`.
    fn remember_editor(&mut self, source: String, formatted: bool, cx: &App) {
        self.editor_text = Some(EditorText {
            source,
            shown: self.value_editor.read(cx).value(),
            formatted,
        });
        self.edited = false;
    }

    /// Whether the editor shows formatted JSON that nobody edited.
    fn shows_formatted(&self) -> bool {
        !self.edited && self.editor_text.as_ref().is_some_and(|text| text.formatted)
    }

    /// Switches between the text as it would be saved and its formatted view.
    fn toggle_format(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(shown) = self.editor_text.as_ref() else {
            return;
        };
        let source = shown.to_save(self.value_editor.read(cx).value().as_ref());
        let format = !self.shows_formatted();
        let (text, formatted) = if format {
            pretty_json_or_raw(&source)
        } else {
            (source.clone(), false)
        };
        if format && !formatted {
            self.set_error(
                "This value cannot be formatted: it is not valid JSON, or it is too large"
                    .to_string(),
                cx,
            );
            return;
        }
        self.format_json = format;
        // Clears the undo history. Undo would otherwise bring back the other view, which no longer
        // stands for `source` and would be saved as if the user had typed it.
        self.value_editor.update(cx, |editor, cx| {
            editor.set_value(text, window, cx);
        });
        self.remember_editor(source, formatted, cx);
        self.status = None;
        cx.notify();
    }

    /// The write described by the editor and the TTL field, or `None` when the selected value
    /// cannot be written without damaging it.
    fn key_write(&self, cx: &App) -> Result<Option<KeyWrite>, String> {
        let (Some(key), Some(value), Some(text)) = (
            self.selected.as_ref(),
            self.value.as_ref(),
            self.editor_text.as_ref(),
        ) else {
            return Ok(None);
        };
        if !is_editable(value) {
            return Ok(None);
        }
        let ttl = ttl_policy(&self.ttl_loaded, self.ttl_input.read(cx).value().as_ref())?;
        Ok(Some(KeyWrite {
            db_index: self.db_index,
            key: key.clone(),
            content: text.to_save(self.value_editor.read(cx).value().as_ref()),
            ttl,
        }))
    }

    /// Stores the editor content, on Production after its dialog was confirmed.
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let write = match self.key_write(cx) {
            Ok(Some(write)) => write,
            Ok(None) => return,
            Err(message) => {
                self.set_error(message, cx);
                return;
            }
        };
        let opened = self.value.clone();
        let selection = self.selection_seq;
        let review = save_review(&write, self.ttl_loaded.trim(), opened.as_ref());
        confirm_write(
            self,
            WriteTarget::new(self, write),
            |this, cx| this.key_write(cx).ok().flatten(),
            review,
            move |this, target, window, cx| this.write_key(target, opened, selection, window, cx),
            window,
            cx,
        );
    }

    /// Stores the value if the key still holds `expected`, and asks what to do if it does not.
    ///
    /// `expected` is what the user agreed to replace; `None` stands for a key that does not exist.
    /// `selection` is the count of opened keys when the text was in the editor.
    ///
    /// Checking and writing are one background step that needs nothing from the panel, so the
    /// edit reaches the server even when the user has left the key or closed the tab by then.
    fn write_key(
        &mut self,
        target: WriteTarget<KeyWrite>,
        expected: Option<KvValue>,
        selection: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(provider) = self.connections.read(cx).kv(self.profile.id) else {
            self.set_error("Not connected — nothing was saved".to_string(), cx);
            return;
        };
        let write = target.change().clone();
        let ttl = match write.ttl {
            // A key that has to be created again has no expiry left to keep.
            KvTtl::Keep if expected.is_none() => KvTtl::Persist,
            ttl => ttl,
        };
        self.saving = true;
        self.status = None;
        cx.notify();

        let task = runtime::spawn_io(cx, async move {
            let database = provider.for_database(write.db_index).await?;
            let current = match database.get(&write.key, Some(MAX_VALUE_BYTES)).await {
                Ok(current) => current,
                Err(err) => return Ok(SaveOutcome::Unchecked(err)),
            };
            if !same_stored_value(expected.as_ref(), current.as_ref()) {
                return Ok(SaveOutcome::Changed(current));
            }
            database.set(&write.key, write.content, ttl).await?;
            Ok(SaveOutcome::Saved(current))
        });
        // Holds on to the panel, so the user hears how the save ended even without the tab.
        let panel = cx.entity();
        cx.spawn_in(window, async move |_, cx| {
            let result = task.await;
            let _ = panel.update_in(cx, |this, window, cx| {
                this.saving = false;
                let key = short_name(&target.change().key);
                match result {
                    Ok(SaveOutcome::Saved(replaced)) => {
                        this.report(StatusMessage::success(format!("Saved `{key}`")), cx);
                        if this.still_edits(selection) {
                            let expiry = match ttl {
                                KvTtl::Keep => replaced.as_ref().map(ttl_text).unwrap_or_default(),
                                KvTtl::Persist => String::new(),
                                KvTtl::ExpireIn(seconds) => seconds.to_string(),
                            };
                            this.apply_saved(target.change(), expiry, window, cx);
                        }
                    }
                    Ok(SaveOutcome::Changed(current)) => {
                        this.ask_about_changed_key(target, current, selection, window, cx);
                    }
                    Ok(SaveOutcome::Unchecked(err)) => this.set_error(
                        format!("Could not check `{key}`, so nothing was saved: {err}"),
                        cx,
                    ),
                    Err(err) => this.set_error(format!("Could not save `{key}`: {err}"), cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Whether the editor still belongs to the opening of a key counted as `selection`.
    fn still_edits(&self, selection: u64) -> bool {
        self.selection_seq == selection && self.value.is_some()
    }

    /// The key is not what the user opened: another client changed, replaced or deleted it.
    ///
    /// The question is about the text captured by the save, which may have left the editor by now.
    fn ask_about_changed_key(
        &mut self,
        target: WriteTarget<KeyWrite>,
        current: Option<KvValue>,
        selection: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = short_name(&target.change().key);
        let (title, mut description, write_answer) = match &current {
            None => (
                "The key no longer exists",
                format!(
                    "`{key}` expired or was deleted after you opened it. Create it again with \
                     your text, {}?",
                    match target.change().ttl {
                        KvTtl::ExpireIn(seconds) => format!("expiring in {seconds} s"),
                        KvTtl::Keep | KvTtl::Persist => "without an expiry".to_string(),
                    }
                ),
                Some(("kv-conflict-create", "Create Key")),
            ),
            Some(value) if value.type_name != "string" => (
                "The key changed its type",
                format!(
                    "Another client replaced `{key}` with a {}. It cannot be overwritten here.",
                    value.type_name
                ),
                None,
            ),
            Some(value) => (
                "The key was changed",
                format!(
                    "Another client changed `{key}` after you opened it. It now holds {}. \
                     Overwrite replaces it with your text{}.",
                    value_size(value),
                    match (target.change().ttl, value.ttl_secs) {
                        (KvTtl::Keep, Some(seconds @ 0..)) =>
                            format!(", which then expires in {seconds} s as well"),
                        _ => String::new(),
                    }
                ),
                Some(("kv-conflict-overwrite", "Overwrite")),
            ),
        };
        let mut answers = Vec::new();
        if !self.still_edits(selection) {
            description.push_str(" Your text is no longer in the editor, so Cancel drops it.");
        } else if current.is_some() {
            description.push_str(" Reload shows what it holds now and drops your changes.");
            answers.push(Answer::new(
                "kv-conflict-reload",
                "Reload",
                |this: &mut Self, window, cx| this.load_value(window, cx),
            ));
        }
        if let Some((id, label)) = write_answer {
            let answer = Answer::new(id, label, move |this: &mut Self, window, cx| {
                let write = target.change().clone();
                let loaded_ttl = current.as_ref().map(ttl_text).unwrap_or_default();
                let review = save_review(&write, &loaded_ttl, current.as_ref());
                confirm_write(
                    this,
                    target,
                    move |_, _| Some(write.clone()),
                    review,
                    move |this, target, window, cx| {
                        this.write_key(target, current, selection, window, cx);
                    },
                    window,
                    cx,
                );
            });
            answers.push(answer.danger());
        }
        ask(title, description, answers, window, cx);
    }

    /// Makes `write`, stored with the expiry `ttl`, the state that the next save starts from.
    ///
    /// Text and TTL typed since then stay in their fields as new edits.
    fn apply_saved(
        &mut self,
        write: &KeyWrite,
        expiry: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let current = self.key_write(cx).ok().flatten();
        let size = write.content.len();
        self.value = Some(KvValue {
            // It is too large to be read back whole, so the next save could not compare it.
            truncated: size > MAX_VALUE_BYTES,
            size: Some(size as u64),
            ..KvValue::new(CellValue::text(write.content.as_str()), "string")
        });

        if current.as_ref().is_some_and(|now| now.ttl == write.ttl) {
            self.set_ttl(expiry, window, cx);
        } else {
            self.ttl_loaded = expiry;
        }
        if current.is_some_and(|now| now.content == write.content) {
            self.remember_editor(write.content.clone(), self.shows_formatted(), cx);
        }
    }

    /// Asks for confirmation before deleting the selected key.
    fn delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(key) = self.selected.clone() else {
            return;
        };
        let index = self.db_index;
        let review = WriteReview {
            scope: format!("db{index}"),
            preview: delete_preview(index, &key, self.value.as_ref()),
            warning: Some("Deleting a key cannot be undone.".to_string()),
            labels: ProdConfirmLabels::new("Delete Production Key", "Delete on Production"),
            question: Some(PlainQuestion {
                title: "Delete key",
                description: format!(
                    "Permanently delete the Redis key `{}`? This cannot be undone.",
                    short_name(&key)
                ),
                ok_text: "Delete",
            }),
        };
        // Only the Production dialog shows the value, so only there it has been reviewed.
        let reviewed = self.value.clone().filter(|_| needs_production_review(self));
        let target = WriteTarget::new(self, (index, key));
        confirm_write(
            self,
            target,
            Self::selected_key,
            review,
            |this, target, window, cx| this.delete_key(target, reviewed, window, cx),
            window,
            cx,
        );
    }

    /// Database and name of the selected key.
    fn selected_key(&self, _: &App) -> Option<(u32, String)> {
        Some((self.db_index, self.selected.clone()?))
    }

    /// Deletes one key, keeping its own task so it cannot be overwritten by value loads.
    ///
    /// With `reviewed`, the key is read again first, and one that holds something else by now is
    /// not deleted without asking.
    fn delete_key(
        &mut self,
        target: WriteTarget<(u32, String)>,
        reviewed: Option<KvValue>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(provider) = self.connections.read(cx).kv(self.profile.id) else {
            return;
        };
        let generation = self.generation;
        let (index, key) = target.change().clone();
        let provider_key = key.clone();

        // `None` stands for a key that was changed and therefore left alone.
        let task = runtime::spawn_io(cx, async move {
            let database = provider.for_database(index).await?;
            if reviewed.is_some() {
                let current = database.get(&provider_key, Some(MAX_VALUE_BYTES)).await?;
                if current.is_some() && !same_stored_value(reviewed.as_ref(), current.as_ref()) {
                    return Ok(None);
                }
            }
            database.delete(&[provider_key]).await.map(Some)
        });
        self.delete_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.generation != generation {
                    return;
                }
                match result {
                    Ok(None) => this.ask_about_changed_delete(target, window, cx),
                    Ok(Some(removed)) => {
                        this.keys.retain(|candidate| candidate != &key);
                        if this.selected.as_deref() == Some(key.as_str()) {
                            this.selected = None;
                            this.value = None;
                        }
                        this.report(StatusMessage::success(format!("Deleted {removed} key")), cx);
                    }
                    Err(err) => this.set_error(format!("Could not delete the key: {err}"), cx),
                }
                cx.notify();
            });
        }));
    }

    /// The key no longer holds the value that the Production dialog showed.
    fn ask_about_changed_delete(
        &mut self,
        target: WriteTarget<(u32, String)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let description = format!(
            "Another client changed `{}` after you opened it, so nothing was deleted. Reload shows \
             the new value. Delete Anyway removes the key, whatever it holds by then.",
            short_name(&target.change().1)
        );
        let answers = vec![
            Answer::new(
                "kv-delete-reload",
                "Reload",
                |this: &mut Self, window, cx| {
                    this.load_value(window, cx);
                },
            ),
            Answer::new(
                "kv-delete-anyway",
                "Delete Anyway",
                move |this: &mut Self, window, cx| {
                    let current = this.selected_key(cx);
                    match target.check(this, current.as_ref(), cx) {
                        Ok(()) => this.delete_key(target, None, window, cx),
                        Err(reason) => this.set_error(reason.to_string(), cx),
                    }
                },
            )
            .danger(),
        ];
        ask("The key was changed", description, answers, window, cx);
    }

    fn report(&mut self, message: StatusMessage, cx: &mut Context<Self>) {
        self.profiles.update(cx, |model, cx| {
            model.set_status(message.clone(), cx);
        });
        self.status = Some(message);
        cx.notify();
    }

    fn set_error(&mut self, message: String, cx: &mut Context<Self>) {
        self.report(StatusMessage::error(message), cx);
    }

    fn stop_tasks(&mut self) {
        self.databases_task = None;
        self.scan_task = None;
        self.value_task = None;
        self.delete_task = None;
        self.scanning = false;
        self.value_loading = false;
        self.databases_loading = false;
        self.generation = self.generation.wrapping_add(1);
    }

    fn session_status(&self, cx: &App) -> ConnectionStatus {
        self.connections.read(cx).status(self.profile.id)
    }

    fn can_save(&self) -> bool {
        !self.read_only
            && self.value.as_ref().is_some_and(is_editable)
            && !self.value_loading
            && !self.saving
    }

    /// Says what Save does with a formatted value, so the stored text never changes unnoticed.
    fn format_note(&self) -> Option<&'static str> {
        let text = self.editor_text.as_ref().filter(|text| text.formatted)?;
        if !self.can_save() {
            return None;
        }
        if self.edited {
            Some("You edited the formatted text. Save writes it exactly as shown.")
        } else if text.shown.as_ref() == text.source {
            None
        } else if self
            .value
            .as_ref()
            .is_some_and(|value| holds_text(value, &text.source))
        {
            Some("Formatted for reading. Save keeps the stored text as it is.")
        } else {
            Some("Formatted for reading. Save writes your edited text without this formatting.")
        }
    }

    fn render_toolbar(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let status = self.session_status(cx);
        let connected = status == ConnectionStatus::Ready;
        let key_count = self.keys.len();
        let toolbar_bg = self
            .profile
            .color
            .map(|color| connection_color::toolbar_tint(color, theme.is_dark()))
            .unwrap_or_else(|| theme.secondary.opacity(0.5));

        h_flex()
            .id("kv-toolbar")
            .debug_selector(|| "kv-toolbar".to_string())
            .h(TOOLBAR_HEIGHT)
            .w_full()
            .min_w_0()
            .flex_shrink_0()
            .overflow_hidden()
            .px_2()
            .gap_2()
            .items_center()
            .bg(toolbar_bg)
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child("DB"),
            )
            .child(
                h_flex()
                    .id("kv-db-select")
                    .debug_selector(|| "kv-db-select".to_string())
                    .flex_shrink_0()
                    .w(px(92.))
                    .h(px(24.))
                    .items_center()
                    .child(
                        Select::new(&self.database_select)
                            .small()
                            .w(px(92.))
                            .menu_width(px(120.))
                            .accessibility_label("Redis database"),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .max_w(px(280.))
                    .child(Input::new(&self.pattern_input).small().w_full()),
            )
            .child(
                Button::new("kv-scan")
                    .primary()
                    .small()
                    .icon(IconName::Search)
                    .label("Scan")
                    .loading(self.scanning)
                    .tooltip("Scan keys matching the filter")
                    .disabled(!connected)
                    .on_click(cx.listener(|this, _, window, cx| this.scan(true, window, cx))),
            )
            .child(
                Button::new("kv-refresh")
                    .ghost()
                    .small()
                    .icon(IconName::RefreshCw)
                    .accessibility_label("Refresh keys")
                    .tooltip("Reload the database list and scan again")
                    .disabled(!connected)
                    .on_click(cx.listener(|this, _, window, cx| this.load_databases(window, cx))),
            )
            .child(div().flex_1().min_w_0())
            .when(self.read_only, |this| {
                this.child(Tag::danger().small().child("READ-ONLY"))
            })
            .child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(format!("{key_count} keys")),
            )
            .into_any_element()
    }

    fn render_keys(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        if self.keys.is_empty() {
            let message = if self.scanning || self.databases_loading {
                "Scanning keys…".to_string()
            } else {
                "No keys match the filter.".to_string()
            };
            return v_flex()
                .id("kv-empty")
                .debug_selector(|| "kv-empty".to_string())
                .size_full()
                .items_center()
                .justify_center()
                .gap_2()
                .when(self.scanning || self.databases_loading, |this| {
                    this.child(Spinner::new().small())
                })
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(message),
                )
                .into_any_element();
        }

        let keys = Rc::new(self.keys.clone());
        let selected = self.selected.clone();
        let entity = cx.entity().downgrade();
        let item_count = keys.len();
        uniform_list("kv-keys", item_count, move |range, _window, cx| {
            range
                .map(|index| {
                    let key = keys[index].clone();
                    let is_selected = selected.as_deref() == Some(key.as_str());
                    let click_key = key.clone();
                    let click_entity = entity.clone();
                    h_flex()
                        .id(("kv-row", index))
                        .h(ROW_HEIGHT)
                        .w_full()
                        .min_w_0()
                        .px_2()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .cursor_pointer()
                        .when(is_selected, |this| this.bg(cx.theme().list_active))
                        .when(!is_selected, |this| {
                            this.hover(|this| this.bg(cx.theme().list_hover))
                        })
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .whitespace_nowrap()
                                .child(key),
                        )
                        .on_click(move |_, window, cx| {
                            let _ = click_entity.update(cx, |this, cx| {
                                this.select_key(click_key.clone(), window, cx);
                            });
                        })
                        .into_any_element()
                })
                .collect::<Vec<_>>()
        })
        .track_scroll(&self.scroll)
        .size_full()
        .into_any_element()
    }

    fn render_details(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let Some(key) = self.selected.clone() else {
            return v_flex()
                .id("kv-details-empty")
                .debug_selector(|| "kv-details-empty".to_string())
                .size_full()
                .items_center()
                .justify_center()
                .gap_2()
                .child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child("Select a key to inspect its value"),
                )
                .into_any_element();
        };

        let value = self.value.as_ref();
        let type_name = value
            .map(|value| value.type_name.clone())
            .unwrap_or_else(|| "…".to_string());
        let truncated = value.is_some_and(|value| value.truncated);
        // Also while the value loads, because it replaces whatever is typed until then.
        let read_only_value = !value.is_some_and(is_editable);
        let ttl_note = value
            .is_some_and(is_editable)
            .then(|| ttl_note(&self.ttl_loaded, self.ttl_input.read(cx).value().as_ref()));

        let mut header = h_flex()
            .flex_shrink_0()
            .w_full()
            .min_w_0()
            .gap_2()
            .items_center()
            .px_3()
            .py_2()
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .whitespace_nowrap()
                    .text_sm()
                    .font_semibold()
                    .child(key),
            )
            .child(Tag::secondary().small().child(type_name));

        if let Some(value) = value {
            if let Some(size) = value.size {
                header = header.child(
                    div()
                        .flex_shrink_0()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(human_bytes(size)),
                );
            }
            if let Some(count) = value.item_count {
                header = header.child(
                    div()
                        .flex_shrink_0()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(format!("{count} items")),
                );
            }
            if value.truncated {
                header = header.child(Tag::warning().small().child(format!(
                    "truncated at {}",
                    human_bytes(MAX_VALUE_BYTES as u64)
                )));
            }
        }

        let ttl_row = h_flex()
            .flex_shrink_0()
            .w_full()
            .min_w_0()
            .gap_2()
            .items_start()
            .px_3()
            .py_1p5()
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child("TTL (s)"),
            )
            .child(
                div().flex_shrink_0().w(px(110.)).child(
                    Input::new(&self.ttl_input)
                        .small()
                        .w_full()
                        .readonly(read_only_value),
                ),
            )
            .when_some(ttl_note, |this, (note, valid)| {
                this.child(
                    div()
                        .id("kv-ttl-note")
                        .debug_selector(|| "kv-ttl-note".to_string())
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .text_color(if valid {
                            theme.muted_foreground
                        } else {
                            theme.danger
                        })
                        .child(note),
                )
            });

        let mut actions = h_flex()
            .flex_shrink_0()
            .gap_2()
            .items_center()
            .px_3()
            .py_2()
            .border_t_1()
            .border_color(theme.border)
            .when(value.is_some_and(is_string_value), |this| {
                this.child(
                    Button::new("kv-format")
                        .debug_selector(|| "kv-format".to_string())
                        .ghost()
                        .small()
                        .label("Format")
                        .selected(self.shows_formatted())
                        .tooltip("Show JSON with line breaks; this never changes what Save writes")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.toggle_format(window, cx);
                        })),
                )
            })
            .child(
                div()
                    .id("kv-format-note")
                    .debug_selector(|| "kv-format-note".to_string())
                    .flex_1()
                    .min_w_0()
                    .text_xs()
                    .text_color(if self.edited {
                        theme.warning
                    } else {
                        theme.muted_foreground
                    })
                    .children(self.format_note()),
            );

        if self.value_loading || self.saving {
            actions = actions.child(Spinner::new().xsmall());
        }
        actions = actions
            .child(
                Button::new("kv-save")
                    .primary()
                    .small()
                    .icon(IconName::Check)
                    .label("Save")
                    .disabled(!self.can_save())
                    .tooltip("Write the editor content back to the key")
                    .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
            )
            .child(
                Button::new("kv-delete")
                    .danger()
                    .small()
                    .icon(Lucide::Trash)
                    .label("Delete")
                    .disabled(self.read_only || read_only_value || self.saving)
                    .tooltip("Delete the selected key")
                    .on_click(cx.listener(|this, _, window, cx| this.delete(window, cx))),
            );

        v_flex()
            .id("kv-details")
            .debug_selector(|| "kv-details".to_string())
            .size_full()
            .min_h_0()
            .min_w_0()
            .overflow_x_hidden()
            .bg(theme.background)
            .child(header)
            .when(truncated, |this| {
                this.child(
                    h_flex()
                        .flex_shrink_0()
                        .w_full()
                        .min_w_0()
                        .gap_2()
                        .items_start()
                        .px_3()
                        .py_1p5()
                        .border_b_1()
                        .border_color(theme.border)
                        .bg(theme.warning.opacity(0.1))
                        .text_xs()
                        .text_color(theme.warning)
                        .child(IconName::TriangleAlert)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child("Truncated — editing disabled to prevent data loss"),
                        ),
                )
            })
            .child(ttl_row)
            .child({
                let viewer: AnyElement = if value.is_some() && (self.read_only || read_only_value) {
                    let body = self.value_editor.read(cx).value();
                    let language = detect_language(None, None, &body);
                    let content = div()
                        .id("kv-value-preview")
                        .debug_selector(|| "kv-value-preview".to_string())
                        .size_full()
                        .min_h_0()
                        .overflow_scroll()
                        .font_family(theme.mono_font_family.clone())
                        .text_xs();
                    let content = match language {
                        Some(language) => content.child(highlight_text(&body, language, &theme)),
                        None => content.child(body),
                    };
                    content.into_any_element()
                } else {
                    Textarea::new(&self.value_editor)
                        .bordered(false)
                        .readonly(self.read_only || read_only_value)
                        .h(relative(1.))
                        .into_any_element()
                };
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .p_2()
                    .child(viewer)
            })
            .child(actions)
            .into_any_element()
    }

    fn render_body(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let keys = self.render_keys(cx);
        let details = self.render_details(cx);
        let has_more = self.cursor.is_some();

        let mut list = v_flex()
            .size_full()
            .min_h_0()
            .bg(theme.tokens.sidebar)
            .border_r_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .flex_shrink_0()
                    .h(px(28.))
                    .w_full()
                    .px_2()
                    .items_center()
                    .gap_2()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(theme.muted_foreground)
                            .child("Keys"),
                    )
                    .child(div().flex_1())
                    .when(self.scanning, |this| this.child(Spinner::new().xsmall())),
            )
            .child(div().flex_1().min_h_0().w_full().child(keys));

        if has_more {
            list = list.child(
                h_flex()
                    .flex_shrink_0()
                    .w_full()
                    .p_2()
                    .items_center()
                    .justify_center()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(
                        Button::new("kv-load-more")
                            .ghost()
                            .xsmall()
                            .label("Load more")
                            .loading(self.scanning)
                            .disabled(self.scanning)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.scan(false, window, cx)),
                            ),
                    ),
            );
        }

        h_resizable("kv-split")
            .child(
                resizable_panel()
                    .size(px(300.))
                    .size_range(px(60.)..px(520.))
                    .child(list),
            )
            .child(
                resizable_panel()
                    .size_range(px(60.)..Pixels::MAX)
                    .child(details),
            )
            .into_any_element()
    }
}

impl Focusable for KvPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl WritePanel for KvPanel {
    fn write_session(&self) -> WriteSession<'_> {
        WriteSession {
            profile: &self.profile,
            read_only: self.read_only,
            profiles: &self.profiles,
            connections: &self.connections,
        }
    }

    fn write_blocked(&mut self, reason: &str, cx: &mut Context<Self>) {
        self.set_error(reason.to_string(), cx);
    }
}

impl EventEmitter<KvPanelEvent> for KvPanel {}
impl EventEmitter<PanelEvent> for KvPanel {}

impl BasePanel for KvPanel {
    fn panel_name(&self) -> &'static str {
        "KvPanel"
    }

    fn set_active(&mut self, active: bool, window: &mut Window, cx: &mut Context<Self>) {
        if active && self.needs_connect {
            self.needs_connect = false;
            self.connect(window, cx);
        }
    }

    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.stop_tasks();
        // A save that is still running has no editor to come back to.
        self.value = None;
        let id = self.profile.id;
        self.connections
            .update(cx, |manager, _| manager.release_lease(id));
        cx.emit(KvPanelEvent::Closed(id));
    }
}

impl DockPanel for KvPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(SharedString::from(self.profile.name.clone()))
    }

    fn title(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_dark = cx.theme().is_dark();
        h_flex()
            .gap_2()
            .items_center()
            .child(service_brand_icon(self.profile.kind, px(16.)))
            .when_some(self.profile.color, |this, color| {
                this.child(connection_color::swatch(color, is_dark))
            })
            .child(self.profile.name.clone())
    }
}

impl Render for KvPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let toolbar = self.render_toolbar(cx);
        let body = self.render_body(cx);
        let banner = self.render_banner(cx);
        let status = self.render_status(cx);

        v_flex()
            .id("kv-panel")
            .debug_selector(|| "kv-panel".to_string())
            .key_context("KvPanel")
            .track_focus(&self.focus_handle)
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .when_some(
                connection_color::accent_bar(self.profile.color, theme.is_dark()),
                |this, bar| this.child(bar),
            )
            .child(toolbar)
            .when_some(banner, |this, banner| this.child(banner))
            .child(
                div()
                    .id("kv-body")
                    .debug_selector(|| "kv-body".to_string())
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(body),
            )
            .child(status)
    }
}

impl KvPanel {
    fn render_banner(&self, cx: &App) -> Option<AnyElement> {
        let theme = cx.theme().clone();
        if self.missing {
            return Some(
                h_flex()
                    .gap_2()
                    .items_center()
                    .w_full()
                    .min_w_0()
                    .px_3()
                    .py_2()
                    .flex_shrink_0()
                    .bg(theme.danger.opacity(0.1))
                    .text_sm()
                    .text_color(theme.danger)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child("This connection profile was deleted."),
                    )
                    .into_any_element(),
            );
        }
        match self.session_status(cx) {
            ConnectionStatus::Failed(message) => Some(
                h_flex()
                    .gap_2()
                    .items_start()
                    .w_full()
                    .min_w_0()
                    .px_3()
                    .py_2()
                    .flex_shrink_0()
                    .bg(theme.danger.opacity(0.1))
                    .border_b_1()
                    .border_color(theme.danger)
                    .child(IconName::TriangleAlert)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_sm()
                            .text_color(theme.danger)
                            .child(message),
                    )
                    .into_any_element(),
            ),
            ConnectionStatus::Connecting => Some(
                h_flex()
                    .gap_2()
                    .items_center()
                    .w_full()
                    .min_w_0()
                    .px_3()
                    .py_1p5()
                    .flex_shrink_0()
                    .bg(theme.secondary.opacity(0.4))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(Spinner::new().xsmall())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!("Connecting to {}…", self.profile.name)),
                    )
                    .into_any_element(),
            ),
            ConnectionStatus::Idle | ConnectionStatus::Ready => None,
        }
    }

    fn render_status(&self, cx: &App) -> AnyElement {
        let theme = cx.theme().clone();
        let mut strip = h_flex()
            .id("kv-status")
            .debug_selector(|| "kv-status".to_string())
            .gap_2()
            .items_center()
            .px_2()
            .h(px(26.))
            .w_full()
            .flex_shrink_0()
            .overflow_hidden()
            .bg(theme.secondary.opacity(0.5))
            .border_t_1()
            .border_color(theme.border)
            .text_xs();

        if let Some(status) = &self.status {
            let color = if status.is_error {
                theme.danger
            } else {
                theme.muted_foreground
            };
            strip = strip.child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(color)
                    .child(status.text.clone()),
            );
        } else {
            let text = match self.session_status(cx) {
                ConnectionStatus::Ready => "Ready".to_string(),
                ConnectionStatus::Connecting => "Connecting…".to_string(),
                ConnectionStatus::Idle => "Not connected".to_string(),
                ConnectionStatus::Failed(_) => "Not connected".to_string(),
            };
            strip = strip.child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(theme.muted_foreground)
                    .child(text),
            );
        }

        strip
            .child(
                div()
                    .flex_shrink_0()
                    .text_color(theme.muted_foreground)
                    .child(format!("db{}", self.db_index)),
            )
            .into_any_element()
    }
}

/// Whether the value can be edited through the provider.
fn is_string_value(value: &KvValue) -> bool {
    value.type_name == "string" && matches!(value.value, CellValue::Text(_) | CellValue::Other(_))
}

/// Whether the whole value is on screen as text, so writing it back cannot damage it.
///
/// Binary values are shown as a size only and truncated ones are incomplete.
fn is_editable(value: &KvValue) -> bool {
    is_string_value(value) && !value.truncated
}

/// Whether the key still holds what the user opened. The expiry runs down by itself and is
/// ignored.
fn same_stored_value(opened: Option<&KvValue>, current: Option<&KvValue>) -> bool {
    match (opened, current) {
        (Some(opened), Some(current)) => {
            opened.type_name == current.type_name
                && opened.value == current.value
                && opened.truncated == current.truncated
                && opened.size == current.size
        }
        (None, None) => true,
        _ => false,
    }
}

/// Plain text form of a value for the editor or the read-only preview.
fn value_text(value: &KvValue) -> String {
    match &value.value {
        CellValue::Text(text) | CellValue::Other(text) => text.to_string(),
        CellValue::Bytes(bytes) => format!("<{} bytes>", bytes.len()),
        other => other.to_string(),
    }
}

/// Text of the TTL field for a value read from the server; empty without an expiry.
fn ttl_text(value: &KvValue) -> String {
    match value.ttl_secs {
        Some(ttl) if ttl >= 0 => ttl.to_string(),
        _ => String::new(),
    }
}

/// Whether the key holds exactly `text`.
fn holds_text(value: &KvValue, text: &str) -> bool {
    matches!(&value.value, CellValue::Text(stored) | CellValue::Other(stored) if **stored == *text)
}

/// Parses the TTL field into a [`KvTtl`] policy.
fn parse_ttl(input: &str) -> Result<KvTtl, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(KvTtl::Keep);
    }
    if trimmed.eq_ignore_ascii_case("persist") {
        return Ok(KvTtl::Persist);
    }
    let seconds: i64 = trimmed
        .parse()
        .map_err(|_| "TTL must be a whole number of seconds".to_string())?;
    if seconds <= 0 {
        Ok(KvTtl::Persist)
    } else {
        Ok(KvTtl::ExpireIn(seconds as u64))
    }
}

/// The expiry to send for the TTL field, where `loaded` is the text it was filled with.
///
/// An untouched field keeps the expiry running on the server, because sending the seconds shown
/// on screen would restart it. An empty field removes the expiry only when the user emptied it.
fn ttl_policy(loaded: &str, current: &str) -> Result<KvTtl, String> {
    if current.trim() == loaded.trim() {
        Ok(KvTtl::Keep)
    } else if current.trim().is_empty() {
        Ok(KvTtl::Persist)
    } else {
        parse_ttl(current)
    }
}

/// Line next to the TTL field that says what Save does with the expiry, and whether the field is
/// valid.
fn ttl_note(loaded: &str, current: &str) -> (String, bool) {
    match ttl_policy(loaded, current) {
        Ok(KvTtl::Keep) if loaded.trim().is_empty() => {
            ("No expiry. Enter seconds to set one.".to_string(), true)
        }
        Ok(KvTtl::Keep) => (
            "Save keeps the current expiry. Empty the field to remove it.".to_string(),
            true,
        ),
        Ok(KvTtl::Persist) => ("Save removes the expiry.".to_string(), true),
        Ok(KvTtl::ExpireIn(seconds)) => (format!("Save sets the expiry to {seconds} s."), true),
        Err(message) => (message, false),
    }
}

/// Size of a stored value for a question or a preview.
fn value_size(value: &KvValue) -> String {
    let size = value.size.unwrap_or_else(|| value_text(value).len() as u64);
    match &value.value {
        CellValue::Bytes(_) => format!("{} of binary data", human_bytes(size)),
        _ => human_bytes(size),
    }
}

/// Describes a save for the Production dialog: the key, its expiry and the new value.
fn save_review(write: &KeyWrite, loaded_ttl: &str, current: Option<&KvValue>) -> WriteReview {
    let expiry = match (write.ttl, current) {
        (KvTtl::Keep, Some(_)) => "keep the current one".to_string(),
        (KvTtl::Keep | KvTtl::Persist, None) => "none".to_string(),
        (KvTtl::Persist, Some(_)) if loaded_ttl.is_empty() => "none".to_string(),
        (KvTtl::Persist, Some(_)) => format!("remove it (was {loaded_ttl} s)"),
        (KvTtl::ExpireIn(seconds), _) => format!("{seconds} s from now"),
    };
    let new_size = human_bytes(write.content.len() as u64);
    let unchanged = current.is_some_and(|value| holds_text(value, &write.content));
    let value = match current {
        Some(_) if unchanged => format!("unchanged ({new_size})"),
        Some(value) => format!("{} replaced by {new_size}", value_size(value)),
        None => format!("new, {new_size}"),
    };
    let mut preview = format!(
        "Save key: {}\nDatabase: db{}\nExpiry: {expiry}\nValue: {value}",
        visible_name(&write.key),
        write.db_index
    );
    if !unchanged {
        preview.push_str("\n\nNew value:\n");
        preview.push_str(&write.content);
    }
    WriteReview {
        scope: format!("db{}", write.db_index),
        preview,
        warning: current
            .is_none()
            .then(|| "The key no longer exists. Saving creates it again.".to_string()),
        labels: ProdConfirmLabels::new("Save Production Key", "Save on Production"),
        question: None,
    }
}

/// Describes a delete for the Production dialog.
fn delete_preview(db_index: u32, key: &str, value: Option<&KvValue>) -> String {
    let mut preview = format!("Delete key: {}\nDatabase: db{db_index}", visible_name(key));
    if let Some(value) = value {
        preview.push_str(&format!(
            "\nValue when opened: {}, {}",
            value.type_name,
            value_size(value)
        ));
    }
    preview
}

/// Service kinds served by [`KvPanel`].
pub fn is_kv_kind(kind: ServiceKind) -> bool {
    kind == ServiceKind::Redis
}

#[cfg(test)]
mod tests {
    use super::{
        EditorText, KeyWrite, is_kv_kind, is_string_value, parse_ttl, save_review, ttl_note,
        ttl_policy, value_text,
    };
    use infradeck_core::{CellValue, KvTtl, KvValue, ServiceKind};

    #[test]
    fn only_a_changed_ttl_field_changes_the_expiry() {
        assert_eq!(ttl_policy("60", "60"), Ok(KvTtl::Keep));
        assert_eq!(ttl_policy("60", " 60 "), Ok(KvTtl::Keep));
        assert_eq!(ttl_policy("", ""), Ok(KvTtl::Keep));
        assert_eq!(ttl_policy("60", ""), Ok(KvTtl::Persist));
        assert_eq!(ttl_policy("60", "-1"), Ok(KvTtl::Persist));
        assert_eq!(ttl_policy("60", "90"), Ok(KvTtl::ExpireIn(90)));
        assert_eq!(ttl_policy("", "90"), Ok(KvTtl::ExpireIn(90)));
        assert!(ttl_policy("60", "soon").is_err());

        // The line next to the field announces each of these before Save is clicked.
        assert!(ttl_note("60", "60").0.contains("keeps the current expiry"));
        assert!(ttl_note("60", "").0.contains("removes the expiry"));
        assert!(ttl_note("60", "90").0.contains("90 s"));
        assert!(!ttl_note("60", "soon").1);
    }

    #[test]
    fn the_stored_text_is_saved_until_the_shown_text_is_edited() {
        let text = EditorText {
            source: "{\"a\":1}".to_string(),
            shown: "{\n  \"a\": 1\n}".into(),
            formatted: true,
        };
        assert_eq!(text.to_save("{\n  \"a\": 1\n}"), "{\"a\":1}");
        assert_eq!(text.to_save("{\n  \"a\": 2\n}"), "{\n  \"a\": 2\n}");
    }

    #[test]
    fn a_save_is_described_with_its_key_expiry_and_new_value() {
        let stored = KvValue {
            size: Some(5),
            ..KvValue::new(CellValue::text("hello"), "string")
        };
        let mut write = KeyWrite {
            db_index: 3,
            key: "a\nExpiry: none".to_string(),
            content: "hello world".to_string(),
            ttl: KvTtl::Keep,
        };
        let review = save_review(&write, "60", Some(&stored));
        assert_eq!(
            review.preview,
            "Save key: a\\nExpiry: none\nDatabase: db3\nExpiry: keep the current one\n\
             Value: 5 B replaced by 11 B\n\nNew value:\nhello world"
        );
        assert_eq!(review.scope, "db3");
        assert!(review.warning.is_none());

        write.content = "hello".to_string();
        write.ttl = KvTtl::Persist;
        let review = save_review(&write, "60", Some(&stored));
        assert!(review.preview.contains("Expiry: remove it (was 60 s)"));
        assert!(review.preview.ends_with("Value: unchanged (5 B)"));

        let review = save_review(&write, "60", None);
        assert!(review.preview.contains("Expiry: none"));
        assert!(
            review.warning.is_some(),
            "creating a key again is announced"
        );
    }

    #[test]
    fn only_redis_uses_the_kv_panel() {
        assert!(is_kv_kind(ServiceKind::Redis));
        for kind in ServiceKind::ALL {
            if kind != ServiceKind::Redis {
                assert!(!is_kv_kind(kind), "{kind:?} must not use the KV panel");
            }
        }
    }

    #[test]
    fn ttl_field_parses_into_a_policy() {
        assert_eq!(parse_ttl(""), Ok(KvTtl::Keep));
        assert_eq!(parse_ttl("  "), Ok(KvTtl::Keep));
        assert_eq!(parse_ttl("persist"), Ok(KvTtl::Persist));
        assert_eq!(parse_ttl("-1"), Ok(KvTtl::Persist));
        assert_eq!(parse_ttl("0"), Ok(KvTtl::Persist));
        assert_eq!(parse_ttl("60"), Ok(KvTtl::ExpireIn(60)));
        assert!(parse_ttl("soon").is_err());
    }

    #[test]
    fn non_string_values_are_read_only() {
        let text = KvValue::new(CellValue::text("hello"), "string");
        assert!(is_string_value(&text));
        assert_eq!(value_text(&text), "hello");

        let hash = KvValue::new(CellValue::text("{}"), "hash");
        assert!(!is_string_value(&hash));

        let binary = KvValue::new(
            CellValue::Bytes(std::sync::Arc::from(&[1u8, 2, 3][..])),
            "string",
        );
        assert!(!is_string_value(&binary));
        assert_eq!(value_text(&binary), "<3 bytes>");
    }
}

#[cfg(test)]
mod panel_tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use gpui_kit::component::Root;
    use gpui_kit::component::dock::BasePanel as _;
    use gpui_kit::test::TestWindowExt as _;
    use gpui_kit::{AppContext as _, Entity, TestAppContext, VisualTestContext, px};
    use infradeck_core::{
        AuthMethod, CellValue, ConnectionProfile, ConnectionProvider, CoreResult, Environment,
        KeyScanPage, KeyValueProvider, KvDatabase, KvTtl, KvValue, ProviderFactory, SecretKey,
        SecretStore, ServiceKind,
    };
    use uuid::Uuid;

    use super::KvPanel;
    use crate::connections::{ConnectionManager, ConnectionStatus};
    use crate::panels::test_support;
    use crate::session::SavedTab;
    use crate::state::ProfilesModel;

    /// Redis stand-in that serves two keys and one JSON value.
    struct FakeKv {
        profile: ConnectionProfile,
        scans: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ConnectionProvider for FakeKv {
        fn id(&self) -> Uuid {
            self.profile.id
        }

        fn kind(&self) -> ServiceKind {
            ServiceKind::Redis
        }

        fn read_only(&self) -> bool {
            self.profile.read_only
        }

        async fn test_connection(&self) -> CoreResult<()> {
            Ok(())
        }

        async fn disconnect(&self) -> CoreResult<()> {
            Ok(())
        }

        fn as_kv(self: Arc<Self>) -> Option<Arc<dyn KeyValueProvider>> {
            Some(self)
        }
    }

    #[async_trait]
    impl KeyValueProvider for FakeKv {
        async fn list_databases(&self) -> CoreResult<Vec<KvDatabase>> {
            Ok(vec![
                KvDatabase {
                    index: 0,
                    keys: Some(2),
                },
                KvDatabase {
                    index: 1,
                    keys: Some(0),
                },
                KvDatabase {
                    index: 2,
                    keys: Some(2),
                },
            ])
        }

        async fn for_database(&self, _index: u32) -> CoreResult<Arc<dyn KeyValueProvider>> {
            Ok(Arc::new(FakeKv {
                profile: self.profile.clone(),
                scans: self.scans.clone(),
            }))
        }

        async fn scan(
            &self,
            _pattern: &str,
            _cursor: Option<String>,
            _limit: usize,
        ) -> CoreResult<KeyScanPage> {
            self.scans.fetch_add(1, Ordering::SeqCst);
            Ok(KeyScanPage {
                keys: vec!["user:1".to_string(), "user:2".to_string()],
                cursor: None,
            })
        }

        async fn get(&self, _key: &str, _max_bytes: Option<usize>) -> CoreResult<Option<KvValue>> {
            Ok(Some(KvValue {
                value: CellValue::text(r#"{"name":"infradeck","roles":["admin"]}"#),
                ttl_secs: Some(60),
                type_name: "string".to_string(),
                truncated: false,
                size: Some(37),
                item_count: None,
            }))
        }

        async fn set(&self, _key: &str, _value: String, _ttl: KvTtl) -> CoreResult<()> {
            Ok(())
        }

        async fn delete(&self, keys: &[String]) -> CoreResult<u64> {
            Ok(keys.len() as u64)
        }
    }

    struct FakeKvFactory {
        scans: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ProviderFactory for FakeKvFactory {
        fn kind(&self) -> ServiceKind {
            ServiceKind::Redis
        }

        async fn connect(
            &self,
            profile: &ConnectionProfile,
            _secrets: Arc<dyn SecretStore>,
        ) -> CoreResult<Arc<dyn ConnectionProvider>> {
            Ok(Arc::new(FakeKv {
                profile: profile.clone(),
                scans: self.scans.clone(),
            }))
        }
    }

    fn profile() -> ConnectionProfile {
        ConnectionProfile::new(
            "cache",
            ServiceKind::Redis,
            Environment::Dev,
            "127.0.0.1",
            AuthMethod::Credentials {
                username: String::new(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        )
    }

    fn build_panel(
        cx: &mut TestAppContext,
    ) -> (Entity<KvPanel>, Arc<AtomicUsize>, &mut VisualTestContext) {
        let scans = Arc::new(AtomicUsize::new(0));
        cx.executor().allow_parking();
        cx.update(|cx| {
            test_support::install_services(
                cx,
                Arc::new(FakeKvFactory {
                    scans: scans.clone(),
                }),
            )
        });

        let captured: Rc<RefCell<Option<Entity<KvPanel>>>> = Rc::default();
        let capture = captured.clone();
        let (_, vcx) = cx.add_window_view(move |window, cx| {
            let profile = profile();
            let profiles = cx.new(|_| ProfilesModel::new(vec![profile.clone()], None));
            let connections = cx.new(|_| ConnectionManager::new(profiles.clone()));
            let panel = cx.new(|cx| KvPanel::new(profile, profiles, connections, window, cx));
            capture.borrow_mut().replace(panel.clone());
            Root::new(panel, window, cx)
        });
        let panel = captured
            .borrow_mut()
            .take()
            .expect("the window builds the KV panel");
        (panel, scans, vcx)
    }

    fn settle(cx: &mut VisualTestContext, mut ready: impl FnMut(&mut VisualTestContext) -> bool) {
        for _ in 0..600 {
            cx.run_until_parked();
            if ready(cx) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        cx.run_until_parked();
        assert!(ready(cx), "the KV panel did not settle");
    }

    #[gpui_kit::test]
    fn panel_scans_keys_edits_values_and_keeps_a_single_toolbar_row(cx: &mut TestAppContext) {
        let (panel, scans, vcx) = build_panel(cx);
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.keys.len() == 2)
        });
        assert_eq!(scans.load(Ordering::SeqCst), 1, "one scan per database");

        vcx.update(|window, cx| window.render_frame(cx));
        let toolbar = vcx
            .debug_bounds("kv-toolbar")
            .expect("the toolbar records its bounds");
        assert!(
            toolbar.size.height <= px(44.),
            "the KV toolbar must stay a single 40px row, got {:?}",
            toolbar.size.height
        );
        assert!(
            vcx.debug_bounds("kv-body").is_some(),
            "the body renders below the toolbar"
        );
        let select = vcx
            .debug_bounds("kv-db-select")
            .expect("the database select records its bounds");
        assert!(
            (select.center().y - toolbar.center().y).as_f32().abs() <= 1.0,
            "the database select must be vertically centered in the toolbar"
        );

        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| {
                panel.select_key("user:1".to_string(), window, cx);
            });
        });
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.value.is_some())
        });

        let text = panel.read_with(vcx, |panel, cx| {
            panel.value_editor.read(cx).value().to_string()
        });
        assert!(
            text.contains("\n  \"name\": \"infradeck\""),
            "valid JSON is pretty printed, got {text:?}"
        );
        assert_eq!(
            panel.read_with(vcx, |panel, cx| panel
                .ttl_input
                .read(cx)
                .value()
                .to_string()),
            "60"
        );
        assert!(
            panel.read_with(vcx, |panel, _| panel.can_save()),
            "a connected writable string value can be saved"
        );
    }

    #[gpui_kit::test]
    fn truncated_string_values_cannot_be_saved(cx: &mut TestAppContext) {
        let (panel, _scans, vcx) = build_panel(cx);
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.keys.len() == 2)
        });
        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| {
                panel.select_key("user:1".to_string(), window, cx);
            });
        });
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.value.is_some())
        });
        assert!(
            panel.read_with(vcx, |panel, _| panel.can_save()),
            "the writable connection can save an untruncated string"
        );

        vcx.update(|_window, cx| {
            panel.update(cx, |panel, cx| {
                panel
                    .value
                    .as_mut()
                    .expect("the key loaded a value")
                    .truncated = true;
                cx.notify();
            });
        });
        assert!(
            !panel.read_with(vcx, |panel, _| panel.can_save()),
            "a truncated string value must never overwrite the full Redis value"
        );
    }

    #[gpui_kit::test]
    fn restored_panel_preserves_db_index_across_the_first_connect(cx: &mut TestAppContext) {
        let scans = Arc::new(AtomicUsize::new(0));
        cx.executor().allow_parking();
        cx.update(|cx| {
            test_support::install_services(
                cx,
                Arc::new(FakeKvFactory {
                    scans: scans.clone(),
                }),
            )
        });

        let captured: Rc<RefCell<Option<Entity<KvPanel>>>> = Rc::default();
        let capture = captured.clone();
        let (_, vcx) = cx.add_window_view(move |window, cx| {
            let profile = profile();
            let profiles = cx.new(|_| ProfilesModel::new(vec![profile.clone()], None));
            let connections = cx.new(|_| ConnectionManager::new(profiles.clone()));
            let panel =
                cx.new(|cx| KvPanel::restored(profile, profiles, connections, 2, window, cx));
            capture.borrow_mut().replace(panel.clone());
            Root::new(panel, window, cx)
        });
        let panel = captured
            .borrow_mut()
            .take()
            .expect("the window builds the KV panel");
        let id = panel.read_with(vcx, |panel, _| panel.profile.id);
        let connections = panel.read_with(vcx, |panel, _| panel.connections.clone());

        vcx.run_until_parked();
        assert_eq!(
            connections.read_with(vcx, |manager, _| manager.status(id)),
            ConnectionStatus::Idle,
            "building a restored panel must not connect"
        );
        assert_eq!(
            connections.read_with(vcx, |manager, _| manager.lease_count(id)),
            1
        );
        assert_eq!(scans.load(Ordering::SeqCst), 0);
        assert_eq!(panel.read_with(vcx, |panel, _| panel.db_index), 2);
        assert_eq!(
            panel.read_with(vcx, |panel, cx| panel.saved_tab(cx)),
            SavedTab::Kv {
                connection_id: id,
                db_index: 2
            }
        );

        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| panel.set_active(true, window, cx));
        });
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| {
                panel.keys.len() == 2 && !panel.databases_loading && !panel.scanning
            })
        });
        assert_eq!(
            panel.read_with(vcx, |panel, _| panel.db_index),
            2,
            "the first connect must preserve the restored database index"
        );
        assert_eq!(
            panel.read_with(vcx, |panel, cx| panel.saved_tab(cx)),
            SavedTab::Kv {
                connection_id: id,
                db_index: 2
            }
        );
    }
}

/// What reaches the server when a key is saved or deleted.
#[cfg(test)]
mod write_tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use gpui_kit::component::dock::BasePanel as _;
    use gpui_kit::test::TestWindowExt as _;
    use gpui_kit::{Context, Entity, TestAppContext, VisualTestContext, Window};
    use infradeck_core::{
        CellValue, ConnectionProfile, ConnectionProvider, CoreError, CoreResult, Environment,
        KeyScanPage, KeyValueProvider, KvDatabase, KvTtl, KvValue, ServiceKind,
    };
    use uuid::Uuid;

    use super::KvPanel;
    use crate::panels::write_confirm::testing::{
        accept_production, click, dialog_open, disconnect, edit_profile, open_panel, press,
        production_dialog_open, settle, writable_profile,
    };

    /// Minified on purpose, with numbers and keys that do not survive a parse and print.
    const JSON: &str =
        r#"{"id":12345678901234567890123,"ratio":1.0,"b":1,"a":2,"b":3,"text":"\u00e9\/"}"#;

    #[derive(Default)]
    struct Server {
        value: Option<KvValue>,
        fail_reads: bool,
        fail_writes: bool,
        /// Keys whose reads wait, like on a slow connection.
        held_reads: Vec<&'static str>,
        /// Stores the value but keeps the answer back, like a slow connection.
        hold_replies: bool,
        writes: Vec<(u32, String, String, KvTtl)>,
        deletes: Vec<(u32, Vec<String>)>,
    }

    type Shared = Arc<Mutex<Server>>;

    struct FakeRedis {
        profile: ConnectionProfile,
        database: u32,
        server: Shared,
    }

    #[async_trait]
    impl ConnectionProvider for FakeRedis {
        fn id(&self) -> Uuid {
            self.profile.id
        }

        fn kind(&self) -> ServiceKind {
            ServiceKind::Redis
        }

        fn read_only(&self) -> bool {
            self.profile.read_only
        }

        async fn test_connection(&self) -> CoreResult<()> {
            Ok(())
        }

        async fn disconnect(&self) -> CoreResult<()> {
            Ok(())
        }

        fn as_kv(self: Arc<Self>) -> Option<Arc<dyn KeyValueProvider>> {
            Some(self)
        }
    }

    #[async_trait]
    impl KeyValueProvider for FakeRedis {
        async fn list_databases(&self) -> CoreResult<Vec<KvDatabase>> {
            Ok(vec![KvDatabase {
                index: 0,
                keys: Some(2),
            }])
        }

        async fn for_database(&self, index: u32) -> CoreResult<Arc<dyn KeyValueProvider>> {
            Ok(Arc::new(FakeRedis {
                profile: self.profile.clone(),
                database: index,
                server: self.server.clone(),
            }))
        }

        async fn scan(
            &self,
            _pattern: &str,
            _cursor: Option<String>,
            _limit: usize,
        ) -> CoreResult<KeyScanPage> {
            Ok(KeyScanPage {
                keys: vec!["user:1".to_string(), "user:2".to_string()],
                cursor: None,
            })
        }

        async fn get(&self, key: &str, _max_bytes: Option<usize>) -> CoreResult<Option<KvValue>> {
            while self.server.lock().unwrap().held_reads.contains(&key) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let server = self.server.lock().unwrap();
            if server.fail_reads {
                return Err(CoreError::Connection("the server went away".to_string()));
            }
            Ok(server.value.clone())
        }

        async fn set(&self, key: &str, value: String, ttl: KvTtl) -> CoreResult<()> {
            {
                let mut server = self.server.lock().unwrap();
                if server.fail_writes {
                    return Err(CoreError::Connection("the server went away".to_string()));
                }
                server
                    .writes
                    .push((self.database, key.to_string(), value.clone(), ttl));
                server.value = Some(text(&value));
            }
            while self.server.lock().unwrap().hold_replies {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Ok(())
        }

        async fn delete(&self, keys: &[String]) -> CoreResult<u64> {
            let mut server = self.server.lock().unwrap();
            server.deletes.push((self.database, keys.to_vec()));
            server.value = None;
            Ok(keys.len() as u64)
        }
    }

    fn text(value: &str) -> KvValue {
        KvValue {
            ttl_secs: Some(60),
            size: Some(value.len() as u64),
            ..KvValue::new(CellValue::text(value), "string")
        }
    }

    /// Opens a panel in which `user:1` holds `value` and is selected.
    fn open_key(
        cx: &mut TestAppContext,
        profile: ConnectionProfile,
        value: KvValue,
    ) -> (Entity<KvPanel>, Shared, &mut VisualTestContext) {
        let server: Shared = Arc::new(Mutex::new(Server {
            value: Some(value),
            ..Server::default()
        }));
        let shared = server.clone();
        let (panel, vcx) = open_panel(
            cx,
            profile,
            move |profile| {
                Arc::new(FakeRedis {
                    profile: profile.clone(),
                    database: 0,
                    server: shared.clone(),
                })
            },
            KvPanel::new,
        );
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.keys.len() == 2)
        });
        select(vcx, &panel, "user:1");
        settle_idle(vcx, &panel);
        (panel, server, vcx)
    }

    fn select(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>, key: &str) {
        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| {
                panel.select_key(key.to_string(), window, cx);
            });
        });
    }

    fn open_dev(
        cx: &mut TestAppContext,
        value: KvValue,
    ) -> (Entity<KvPanel>, Shared, &mut VisualTestContext) {
        open_key(
            cx,
            writable_profile(ServiceKind::Redis, Environment::Dev),
            value,
        )
    }

    fn open_prod(
        cx: &mut TestAppContext,
        value: KvValue,
    ) -> (Entity<KvPanel>, Shared, &mut VisualTestContext) {
        open_key(
            cx,
            writable_profile(ServiceKind::Redis, Environment::Prod),
            value,
        )
    }

    fn settle_idle(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>) {
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| !panel.saving && !panel.value_loading)
        });
    }

    fn save(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>) {
        click(vcx, "kv-save");
        settle_idle(vcx, panel);
    }

    fn type_ttl(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>, ttl: &str) {
        vcx.update(|window, cx| {
            let input = panel.read(cx).ttl_input.clone();
            input.update(cx, |input, cx| {
                input.replace_all(ttl.to_string(), window, cx);
            });
        });
        vcx.run_until_parked();
    }

    fn type_value(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>, value: &str) {
        vcx.update(|window, cx| {
            let editor = panel.read(cx).value_editor.clone();
            editor.update(cx, |editor, cx| {
                editor.replace_all(value.to_string(), window, cx);
            });
        });
        vcx.run_until_parked();
    }

    /// Presses the undo shortcut in the value editor.
    fn undo(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>) {
        vcx.update(|window, cx| {
            let editor = panel.read(cx).value_editor.clone();
            editor.update(cx, |editor, cx| editor.focus(window, cx));
            window.press("secondary-z", cx);
        });
        vcx.run_until_parked();
    }

    fn shown(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>) -> String {
        panel.read_with(vcx, |panel, cx| {
            panel.value_editor.read(cx).value().to_string()
        })
    }

    fn format_note(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>) -> &'static str {
        panel.read_with(vcx, |panel, _| panel.format_note().unwrap_or_default())
    }

    fn status(vcx: &mut VisualTestContext, panel: &Entity<KvPanel>) -> String {
        panel.read_with(vcx, |panel, _| {
            panel
                .status
                .as_ref()
                .map(|status| status.text.clone())
                .unwrap_or_default()
        })
    }

    fn writes(server: &Shared) -> Vec<(u32, String, String, KvTtl)> {
        server.lock().unwrap().writes.clone()
    }

    fn write(value: &str, ttl: KvTtl) -> Vec<(u32, String, String, KvTtl)> {
        vec![(0, "user:1".to_string(), value.to_string(), ttl)]
    }

    #[gpui_kit::test]
    fn a_ttl_change_alone_saves_the_original_bytes(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text(JSON));
        let formatted = shown(vcx, &panel);
        assert!(formatted.contains("\n  \"id\": 12345678901234567890123,"));
        assert!(formatted.contains("\n  \"ratio\": 1.0,"));

        type_ttl(vcx, &panel, "90");
        save(vcx, &panel);
        assert!(!dialog_open(vcx), "nothing has to be asked on Dev");
        assert_eq!(writes(&server), write(JSON, KvTtl::ExpireIn(90)));
    }

    #[gpui_kit::test]
    fn windows_line_breaks_survive_a_save(cx: &mut TestAppContext) {
        let original = "first\r\nsecond\nthird\r";
        let (panel, server, vcx) = open_dev(cx, text(original));
        type_ttl(vcx, &panel, "90");
        save(vcx, &panel);
        assert_eq!(writes(&server), write(original, KvTtl::ExpireIn(90)));
    }

    #[gpui_kit::test]
    fn an_untouched_ttl_is_kept_and_an_emptied_one_is_removed(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "hello world");
        save(vcx, &panel);
        assert_eq!(writes(&server), write("hello world", KvTtl::Keep));

        server.lock().unwrap().writes.clear();
        type_ttl(vcx, &panel, "");
        save(vcx, &panel);
        assert_eq!(writes(&server), write("hello world", KvTtl::Persist));
    }

    #[gpui_kit::test]
    fn a_key_without_an_expiry_is_saved_without_touching_it(cx: &mut TestAppContext) {
        let value = KvValue {
            ttl_secs: Some(-1),
            ..text("hello")
        };
        let (panel, server, vcx) = open_dev(cx, value);
        type_value(vcx, &panel, "hello world");
        save(vcx, &panel);
        assert_eq!(writes(&server), write("hello world", KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn an_invalid_ttl_stops_the_save(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_ttl(vcx, &panel, "soon");
        save(vcx, &panel);
        assert!(writes(&server).is_empty());
        assert!(panel.read_with(vcx, |panel, _| {
            panel.status.as_ref().is_some_and(|status| status.is_error)
        }));
    }

    #[gpui_kit::test]
    fn an_edit_of_the_formatted_view_is_saved_as_shown(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text(JSON));
        assert!(panel.read_with(vcx, |panel, _| panel.shows_formatted()));
        let edited = shown(vcx, &panel).replace("\"a\": 2", "\"a\": 4");

        type_value(vcx, &panel, &edited);
        assert!(
            panel.read_with(vcx, |panel, _| {
                !panel.shows_formatted()
                    && panel
                        .format_note()
                        .is_some_and(|note| note.contains("exactly as shown"))
            }),
            "the panel says that the formatted text is now the value"
        );
        save(vcx, &panel);
        assert_eq!(writes(&server), write(&edited, KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn the_format_button_only_changes_the_view(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text(JSON));
        let formatted = shown(vcx, &panel);

        click(vcx, "kv-format");
        assert_eq!(shown(vcx, &panel), JSON);
        click(vcx, "kv-format");
        assert_eq!(shown(vcx, &panel), formatted);
        assert!(panel.read_with(vcx, |panel, _| panel.shows_formatted() && !panel.edited));
        assert!(format_note(vcx, &panel).contains("keeps the stored text"));
        save(vcx, &panel);
        assert_eq!(writes(&server), write(JSON, KvTtl::Keep));

        // Formatting an edited value keeps the edited text as the one that is saved.
        server.lock().unwrap().writes.clear();
        click(vcx, "kv-format");
        type_value(vcx, &panel, "{\"a\":1.50}");
        click(vcx, "kv-format");
        assert_eq!(shown(vcx, &panel), "{\n  \"a\": 1.50\n}");
        let note = format_note(vcx, &panel);
        assert!(note.contains("writes your edited text"), "{note}");
        save(vcx, &panel);
        assert_eq!(writes(&server), write("{\"a\":1.50}", KvTtl::Keep));
        // Now the edited text is the stored one.
        let note = format_note(vcx, &panel);
        assert!(note.contains("keeps the stored text"), "{note}");
    }

    #[gpui_kit::test]
    fn undo_after_a_format_switch_does_not_make_the_view_an_edit(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text(JSON));
        click(vcx, "kv-format");
        undo(vcx, &panel);
        assert_eq!(shown(vcx, &panel), JSON);
        type_ttl(vcx, &panel, "90");
        save(vcx, &panel);
        assert_eq!(writes(&server), write(JSON, KvTtl::ExpireIn(90)));

        // Typing can still be undone, and the original bytes are back.
        server.lock().unwrap().writes.clear();
        type_value(vcx, &panel, "{}");
        undo(vcx, &panel);
        assert_eq!(shown(vcx, &panel), JSON);
        save(vcx, &panel);
        assert_eq!(writes(&server), write(JSON, KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn undo_never_goes_back_to_a_formatted_view_of_the_stored_text(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("{\"a\":1}"));
        let edited = "{\n  \"a\": 2\n}";
        type_value(vcx, &panel, edited);
        click(vcx, "kv-format");
        for _ in 0..4 {
            undo(vcx, &panel);
        }
        save(vcx, &panel);
        assert_eq!(writes(&server), write(edited, KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn text_typed_while_the_key_is_being_saved_is_kept(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        type_ttl(vcx, &panel, "90");
        server.lock().unwrap().hold_replies = true;
        click(vcx, "kv-save");
        settle(vcx, |_| !writes(&server).is_empty());

        type_value(vcx, &panel, "mine, and more");
        type_ttl(vcx, &panel, "5");
        server.lock().unwrap().hold_replies = false;
        settle_idle(vcx, &panel);
        assert_eq!(status(vcx, &panel), "Saved `user:1`");
        assert_eq!(shown(vcx, &panel), "mine, and more");

        // The next save compares with what was stored a moment ago, so it has nothing to ask.
        server.lock().unwrap().writes.clear();
        save(vcx, &panel);
        assert!(!dialog_open(vcx));
        assert_eq!(writes(&server), write("mine, and more", KvTtl::ExpireIn(5)));

        // Nothing was typed this time: the expiry that was just set is left running.
        server.lock().unwrap().writes.clear();
        assert!(panel.read_with(vcx, |panel, _| !panel.edited));
        save(vcx, &panel);
        assert_eq!(writes(&server), write("mine, and more", KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn a_finished_save_leaves_a_key_opened_meanwhile_alone(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        server.lock().unwrap().hold_replies = true;
        click(vcx, "kv-save");
        settle(vcx, |_| !writes(&server).is_empty());

        // The same key again, already changed by another client.
        server.lock().unwrap().value = Some(text("theirs"));
        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| {
                panel.select_key("user:1".to_string(), window, cx);
            });
        });
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.value.is_some())
        });
        server.lock().unwrap().hold_replies = false;
        settle_idle(vcx, &panel);
        assert_eq!(shown(vcx, &panel), "theirs");

        server.lock().unwrap().writes.clear();
        type_ttl(vcx, &panel, "90");
        save(vcx, &panel);
        assert!(!dialog_open(vcx));
        assert_eq!(writes(&server), write("theirs", KvTtl::ExpireIn(90)));
    }

    #[gpui_kit::test]
    fn a_kept_expiry_is_shown_as_the_key_has_it_now(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        let shown_ttl =
            |vcx: &mut VisualTestContext| panel.read_with(vcx, |panel, _| panel.ttl_loaded.clone());
        assert_eq!(shown_ttl(vcx), "60");
        let expiring = |value: &str, seconds| KvValue {
            ttl_secs: Some(seconds),
            ..text(value)
        };
        type_value(vcx, &panel, "mine");
        server.lock().unwrap().value = Some(expiring("hello", 42));
        save(vcx, &panel);
        assert_eq!(writes(&server), write("mine", KvTtl::Keep));
        assert_eq!(shown_ttl(vcx), "42");

        server.lock().unwrap().writes.clear();
        type_value(vcx, &panel, "mine again");
        server.lock().unwrap().value = Some(expiring("theirs", 100));
        save(vcx, &panel);
        assert!(dialog_open(vcx));
        click(vcx, "kv-conflict-overwrite");
        settle_idle(vcx, &panel);
        assert_eq!(writes(&server), write("mine again", KvTtl::Keep));
        assert_eq!(shown_ttl(vcx), "100");
    }

    type Step = fn(&mut KvPanel, &mut Window, &mut Context<KvPanel>);

    /// Things that take the edited text out of the editor. The last one ends the panel.
    const LEAVE: [Step; 4] = [
        |panel, window, cx| panel.select_key("user:2".to_string(), window, cx),
        |panel, window, cx| panel.scan(true, window, cx),
        |panel, window, cx| panel.load_databases(window, cx),
        |panel, window, cx| panel.on_removed(window, cx),
    ];

    /// Edits `user:1`, saves it and does `step` while the save still reads the key.
    fn save_and_leave(
        vcx: &mut VisualTestContext,
        panel: &Entity<KvPanel>,
        server: &Shared,
        step: Step,
    ) {
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| !panel.scanning && !panel.databases_loading)
        });
        {
            let mut server = server.lock().unwrap();
            server.value = Some(text("hello"));
            server.writes.clear();
        }
        select(vcx, panel, "user:1");
        settle_idle(vcx, panel);
        type_value(vcx, panel, "mine");

        server.lock().unwrap().held_reads = vec!["user:1", "user:2"];
        click(vcx, "kv-save");
        if panel.read_with(vcx, |panel, _| {
            panel.profile.environment == Environment::Prod
        }) {
            accept_production(vcx);
        }
        assert!(panel.read_with(vcx, |panel, _| panel.saving));
        vcx.update(|window, cx| panel.update(cx, |panel, cx| step(panel, window, cx)));
        vcx.run_until_parked();
        assert!(writes(server).is_empty(), "the key is still being read");
    }

    #[gpui_kit::test]
    fn leaving_the_key_right_after_save_does_not_lose_the_edit(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        for (index, step) in LEAVE.into_iter().enumerate() {
            save_and_leave(vcx, &panel, &server, step);
            server.lock().unwrap().held_reads.clear();
            settle_idle(vcx, &panel);
            assert!(!dialog_open(vcx), "step {index}");
            assert_eq!(writes(&server), write("mine", KvTtl::Keep), "step {index}");
        }
    }

    #[gpui_kit::test]
    fn leaving_the_key_after_the_production_dialog_does_not_lose_the_edit(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        for (index, step) in LEAVE.into_iter().enumerate() {
            save_and_leave(vcx, &panel, &server, step);
            server.lock().unwrap().held_reads.clear();
            settle_idle(vcx, &panel);
            assert!(!dialog_open(vcx), "step {index}");
            assert_eq!(writes(&server), write("mine", KvTtl::Keep), "step {index}");
        }
    }

    #[gpui_kit::test]
    fn typing_on_right_after_save_stores_the_saved_text_and_keeps_the_new_one(
        cx: &mut TestAppContext,
    ) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        save_and_leave(vcx, &panel, &server, |panel, window, cx| {
            panel.value_editor.update(cx, |editor, cx| {
                editor.replace_all("mine, and more".to_string(), window, cx);
            });
        });
        server.lock().unwrap().held_reads.clear();
        settle_idle(vcx, &panel);
        assert_eq!(writes(&server), write("mine", KvTtl::Keep));
        assert_eq!(status(vcx, &panel), "Saved `user:1`");
        assert_eq!(shown(vcx, &panel), "mine, and more");
    }

    #[gpui_kit::test]
    fn a_conflict_found_after_leaving_the_key_still_offers_the_edit(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        for (index, step) in LEAVE.into_iter().enumerate() {
            save_and_leave(vcx, &panel, &server, step);
            {
                let mut server = server.lock().unwrap();
                server.value = Some(text("theirs"));
                server.held_reads.clear();
            }
            settle(vcx, dialog_open);
            assert!(writes(&server).is_empty(), "step {index}");
            vcx.update(|window, _| {
                assert!(
                    window.try_find("kv-conflict-reload").is_none(),
                    "step {index}: there is no editor left to reload"
                );
            });

            click(vcx, "kv-conflict-overwrite");
            settle_idle(vcx, &panel);
            assert_eq!(writes(&server), write("mine", KvTtl::Keep), "step {index}");
            // The key opened meanwhile must not take over the text of the saved one.
            panel.read_with(vcx, |panel, _| {
                let value = panel.value.as_ref();
                assert!(
                    value.is_none_or(|value| *value == text("theirs")),
                    "step {index}: {value:?}"
                );
            });
        }
    }

    #[gpui_kit::test]
    fn a_failed_save_is_still_reported_after_the_next_key_has_loaded(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        server.lock().unwrap().fail_writes = true;
        save_and_leave(vcx, &panel, &server, LEAVE[0]);
        server.lock().unwrap().held_reads = vec!["user:2"];
        settle(vcx, |vcx| panel.read_with(vcx, |panel, _| !panel.saving));
        server.lock().unwrap().held_reads.clear();
        settle_idle(vcx, &panel);
        assert!(panel.read_with(vcx, |panel, _| panel.value.is_some()));
        assert!(writes(&server).is_empty());
        assert!(status(vcx, &panel).contains("Could not save `user:1`"));
    }

    #[gpui_kit::test]
    fn enter_belongs_to_the_focused_control_of_the_production_dialog(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        save(vcx, &panel);
        click(vcx, "prod-query-confirm");
        press(vcx, "enter");
        assert!(
            production_dialog_open(vcx),
            "the write was neither run nor dropped"
        );
        assert!(writes(&server).is_empty());

        // Enter switched the box off, so it has to be ticked again.
        press(vcx, "space");
        press(vcx, "tab");
        press(vcx, "tab");
        press(vcx, "enter");
        settle_idle(vcx, &panel);
        assert!(!dialog_open(vcx));
        assert_eq!(writes(&server), write("mine", KvTtl::Keep));

        // Cancel with the box ticked is still Cancel.
        type_value(vcx, &panel, "mine again");
        save(vcx, &panel);
        click(vcx, "prod-query-confirm");
        press(vcx, "tab");
        press(vcx, "enter");
        settle_idle(vcx, &panel);
        assert!(!dialog_open(vcx));
        assert_eq!(writes(&server), write("mine", KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn enter_presses_the_focused_answer_of_a_question(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        server.lock().unwrap().value = Some(text("theirs"));
        save(vcx, &panel);
        assert!(dialog_open(vcx));
        // From Cancel over Reload to Overwrite.
        press(vcx, "tab");
        press(vcx, "tab");
        press(vcx, "enter");
        settle_idle(vcx, &panel);
        assert_eq!(writes(&server), write("mine", KvTtl::Keep));

        // A plain question starts on Cancel, and Enter there must not delete anything.
        click(vcx, "kv-delete");
        assert!(dialog_open(vcx));
        press(vcx, "enter");
        assert!(!dialog_open(vcx));
        click(vcx, "kv-delete");
        press(vcx, "tab");
        assert!(server.lock().unwrap().deletes.is_empty());
        press(vcx, "enter");
        settle(vcx, |_| !server.lock().unwrap().deletes.is_empty());
        assert_eq!(
            server.lock().unwrap().deletes,
            vec![(0, vec!["user:1".to_string()])]
        );
    }

    #[gpui_kit::test]
    fn text_that_is_not_json_cannot_be_formatted(cx: &mut TestAppContext) {
        let (panel, _server, vcx) = open_dev(cx, text("plain {text"));
        click(vcx, "kv-format");
        assert_eq!(shown(vcx, &panel), "plain {text");
        assert!(status(vcx, &panel).contains("cannot be formatted"));
    }

    #[gpui_kit::test]
    fn a_key_that_is_gone_is_only_created_after_asking(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "hello world");
        server.lock().unwrap().value = None;

        save(vcx, &panel);
        assert!(dialog_open(vcx));
        assert!(writes(&server).is_empty());
        click(vcx, "write-ask-cancel");
        assert!(!dialog_open(vcx));
        assert!(writes(&server).is_empty());
        assert_eq!(shown(vcx, &panel), "hello world", "the edit is not lost");

        save(vcx, &panel);
        click(vcx, "kv-conflict-create");
        settle_idle(vcx, &panel);
        // There is no expiry left to keep, so the new key is stored without one.
        assert_eq!(writes(&server), write("hello world", KvTtl::Persist));
    }

    #[gpui_kit::test]
    fn a_value_changed_by_another_client_is_not_overwritten_silently(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        server.lock().unwrap().value = Some(text("theirs"));

        save(vcx, &panel);
        assert!(dialog_open(vcx));
        assert!(writes(&server).is_empty());
        click(vcx, "kv-conflict-reload");
        settle_idle(vcx, &panel);
        assert_eq!(shown(vcx, &panel), "theirs");
        assert!(writes(&server).is_empty());

        type_value(vcx, &panel, "mine");
        server.lock().unwrap().value = Some(text("theirs again"));
        save(vcx, &panel);
        click(vcx, "kv-conflict-overwrite");
        settle_idle(vcx, &panel);
        assert_eq!(writes(&server), write("mine", KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn a_change_after_the_overwrite_question_is_asked_about_again(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        server.lock().unwrap().value = Some(text("theirs"));
        save(vcx, &panel);

        server.lock().unwrap().value = Some(text("somebody else"));
        click(vcx, "kv-conflict-overwrite");
        settle_idle(vcx, &panel);
        assert!(dialog_open(vcx), "the user never agreed to replace this");
        assert!(writes(&server).is_empty());
    }

    #[gpui_kit::test]
    fn a_key_that_became_another_type_is_not_overwritten(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        server.lock().unwrap().value = Some(KvValue::new(CellValue::text("{}"), "hash"));
        save(vcx, &panel);
        assert!(dialog_open(vcx));
        vcx.update(|window, _| {
            use gpui_kit::test::TestWindowExt as _;
            assert!(window.try_find("kv-conflict-overwrite").is_none());
            assert!(window.try_find("kv-conflict-reload").is_some());
        });
        assert!(writes(&server).is_empty());
    }

    #[gpui_kit::test]
    fn a_failed_check_saves_nothing(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        server.lock().unwrap().fail_reads = true;
        save(vcx, &panel);
        assert!(writes(&server).is_empty());
        assert!(status(vcx, &panel).contains("nothing was saved"));
        assert_eq!(shown(vcx, &panel), "mine");
    }

    #[gpui_kit::test]
    fn binary_and_truncated_values_are_never_written_back(cx: &mut TestAppContext) {
        let binary = KvValue {
            size: Some(3),
            ..KvValue::new(CellValue::Bytes(vec![0xff, 0x00, 0xfe].into()), "string")
        };
        let (panel, server, vcx) = open_dev(cx, binary);
        let try_to_save = |vcx: &mut VisualTestContext| {
            type_ttl(vcx, &panel, "90");
            vcx.update(|window, cx| {
                panel.update(cx, |panel, cx| {
                    assert!(!panel.can_save());
                    panel.save(window, cx);
                });
            });
            settle_idle(vcx, &panel);
        };
        try_to_save(vcx);

        server.lock().unwrap().value = Some(KvValue {
            truncated: true,
            size: Some(9_000_000),
            ..text("only the start")
        });
        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| {
                panel.select_key("user:2".to_string(), window, cx);
            });
        });
        settle_idle(vcx, &panel);
        try_to_save(vcx);

        assert!(!dialog_open(vcx));
        assert!(writes(&server).is_empty());
    }

    #[gpui_kit::test]
    fn read_only_blocks_writes_before_any_dialog(cx: &mut TestAppContext) {
        let mut profile = writable_profile(ServiceKind::Redis, Environment::Prod);
        profile.read_only = true;
        let (panel, server, vcx) = open_key(cx, profile, text("hello"));
        type_ttl(vcx, &panel, "90");
        for act in [KvPanel::save, KvPanel::delete] {
            vcx.update(|window, cx| panel.update(cx, |panel, cx| act(panel, window, cx)));
            settle_idle(vcx, &panel);
            assert!(!dialog_open(vcx));
            assert!(status(vcx, &panel).contains("read-only"));
        }
        let server = server.lock().unwrap();
        assert!(server.writes.is_empty() && server.deletes.is_empty());
    }

    #[gpui_kit::test]
    fn a_production_save_waits_for_the_production_dialog(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text(JSON));
        type_ttl(vcx, &panel, "90");

        save(vcx, &panel);
        assert!(production_dialog_open(vcx));
        click(vcx, "prod-query-cancel");
        assert!(!dialog_open(vcx));
        assert!(writes(&server).is_empty());

        save(vcx, &panel);
        accept_production(vcx);
        settle_idle(vcx, &panel);
        assert!(!dialog_open(vcx));
        assert_eq!(writes(&server), write(JSON, KvTtl::ExpireIn(90)));
    }

    #[gpui_kit::test]
    fn a_key_changed_behind_the_production_dialog_is_not_overwritten(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        save(vcx, &panel);
        assert!(production_dialog_open(vcx));

        server.lock().unwrap().value = Some(text("theirs"));
        accept_production(vcx);
        settle_idle(vcx, &panel);
        assert!(writes(&server).is_empty());
        assert!(dialog_open(vcx) && !production_dialog_open(vcx));

        // Overwriting is a new decision on Production, so it is reviewed once more.
        click(vcx, "kv-conflict-overwrite");
        settle_idle(vcx, &panel);
        accept_production(vcx);
        settle_idle(vcx, &panel);
        assert_eq!(writes(&server), write("mine", KvTtl::Keep));
    }

    #[gpui_kit::test]
    fn a_confirmed_save_is_dropped_when_its_target_changed(cx: &mut TestAppContext) {
        type Change = fn(&mut VisualTestContext, &Entity<KvPanel>);
        let changes: [Change; 5] = [
            |vcx, panel| type_value(vcx, panel, "typed later"),
            |vcx, panel| type_ttl(vcx, panel, "5"),
            |vcx, panel| {
                edit_profile(vcx, panel, |profile| {
                    profile.host = "other.test".to_string()
                })
            },
            |vcx, panel| edit_profile(vcx, panel, |profile| profile.read_only = true),
            disconnect,
        ];
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        for (index, change) in changes.into_iter().enumerate() {
            type_value(vcx, &panel, "mine");
            type_ttl(vcx, &panel, "90");
            // Undo the profile edits of the previous round.
            edit_profile(vcx, &panel, |profile| {
                profile.host = "127.0.0.1".to_string();
                profile.read_only = false;
            });
            save(vcx, &panel);
            assert!(production_dialog_open(vcx), "change {index}");
            change(vcx, &panel);
            accept_production(vcx);
            settle_idle(vcx, &panel);
            assert!(!dialog_open(vcx), "change {index}");
            assert!(writes(&server).is_empty(), "change {index} must stop it");
            assert!(
                status(vcx, &panel).contains("nothing was sent")
                    || status(vcx, &panel).contains("read-only"),
                "change {index}: {}",
                status(vcx, &panel)
            );
        }
    }

    #[gpui_kit::test]
    fn a_delete_outside_production_asks_a_plain_question(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        click(vcx, "kv-delete");
        assert!(dialog_open(vcx) && !production_dialog_open(vcx));
        click(vcx, "cancel");
        assert!(server.lock().unwrap().deletes.is_empty());
        click(vcx, "kv-delete");
        click(vcx, "ok");
        settle(vcx, |_| !server.lock().unwrap().deletes.is_empty());
        assert_eq!(
            server.lock().unwrap().deletes,
            vec![(0, vec!["user:1".to_string()])]
        );
        assert!(!dialog_open(vcx));
        settle_idle(vcx, &panel);
    }

    #[gpui_kit::test]
    fn a_production_delete_needs_the_production_dialog(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        click(vcx, "kv-delete");
        assert!(production_dialog_open(vcx));
        click(vcx, "prod-query-cancel");
        assert!(server.lock().unwrap().deletes.is_empty());

        // Another key selected meanwhile is not the one that was reviewed.
        click(vcx, "kv-delete");
        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| {
                panel.select_key("user:2".to_string(), window, cx);
            });
        });
        accept_production(vcx);
        settle_idle(vcx, &panel);
        assert!(server.lock().unwrap().deletes.is_empty());

        click(vcx, "kv-delete");
        accept_production(vcx);
        settle(vcx, |_| !server.lock().unwrap().deletes.is_empty());
        assert_eq!(
            server.lock().unwrap().deletes,
            vec![(0, vec!["user:2".to_string()])]
        );
    }

    #[gpui_kit::test]
    fn a_production_delete_stops_when_the_value_is_not_the_reviewed_one(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        click(vcx, "kv-delete");
        server.lock().unwrap().value = Some(text("a newer value"));
        accept_production(vcx);
        settle(vcx, dialog_open);
        assert!(!production_dialog_open(vcx));
        assert!(server.lock().unwrap().deletes.is_empty());
        click(vcx, "kv-delete-reload");
        settle_idle(vcx, &panel);
        assert_eq!(shown(vcx, &panel), "a newer value");

        // A key that changes all the time can still be deleted, but only on purpose.
        click(vcx, "kv-delete");
        server.lock().unwrap().value = Some(text("the newest value"));
        accept_production(vcx);
        settle(vcx, dialog_open);
        assert!(server.lock().unwrap().deletes.is_empty());
        click(vcx, "kv-delete-anyway");
        settle(vcx, |_| !server.lock().unwrap().deletes.is_empty());
        assert_eq!(
            server.lock().unwrap().deletes,
            vec![(0, vec!["user:1".to_string()])]
        );
    }

    #[gpui_kit::test]
    fn a_delete_after_the_second_question_checks_its_target_again(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        click(vcx, "kv-delete");
        server.lock().unwrap().value = Some(text("a newer value"));
        accept_production(vcx);
        settle(vcx, dialog_open);
        edit_profile(vcx, &panel, |profile| profile.read_only = true);
        click(vcx, "kv-delete-anyway");
        assert!(status(vcx, &panel).contains("read-only"));
        assert!(server.lock().unwrap().deletes.is_empty());
    }

    #[gpui_kit::test]
    fn a_production_delete_that_cannot_be_checked_deletes_nothing(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_prod(cx, text("hello"));
        click(vcx, "kv-delete");
        server.lock().unwrap().fail_reads = true;
        accept_production(vcx);
        settle(vcx, |vcx| {
            status(vcx, &panel).contains("Could not delete the key")
        });
        assert!(server.lock().unwrap().deletes.is_empty());
    }

    #[gpui_kit::test]
    fn a_value_from_the_previous_server_cannot_be_saved_to_the_next(cx: &mut TestAppContext) {
        let (panel, server, vcx) = open_dev(cx, text("hello"));
        type_value(vcx, &panel, "mine");
        edit_profile(vcx, &panel, |profile| {
            profile.host = "other.test".to_string()
        });
        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| {
                let mut profile = panel.profile.clone();
                profile.host = "other.test".to_string();
                panel.set_profile(profile, cx);
                assert!(!panel.can_save());
                panel.save(window, cx);
            });
        });
        settle_idle(vcx, &panel);
        assert!(writes(&server).is_empty());
    }
}
