//! Live log panel for one pod, deployment or build target.
//!
//! The panel owns a bounded [`LogBuffer`] and a stream lifecycle. Opening it (or pressing
//! Restart) starts `LogStreamProvider::stream_logs` on the shared Tokio runtime and reads the
//! returned channel in batches on the foreground executor, yielding between batches so a busy
//! stream cannot repaint faster than roughly 60 frames per second.
//!
//! "Analyze" sends a few lines to the AI service. They are always redacted, and lines from a
//! Production connection are shown for approval first.
//!
//! Closing the panel cancels the stream: both [`BasePanel::on_removed`] and [`Drop`] trigger the
//! provider's [`CancellationToken`], so a closed tab never keeps a background log reader alive.

pub mod buffer;
mod upload;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dock::{BasePanel, Panel as DockPanel, PanelEvent};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Selectable as _, Sizable as _, StyledExt as _, Theme,
    h_flex, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::*;
use infradeck_core::log_level::LogLevel;
use infradeck_core::{
    CancellationToken, ConnectionColor, ConnectionProfile, CoreError, CoreResult, Environment,
    LogAnalysisResponse, LogLine, LogRequest, LogStreamProvider, LogTarget, ServiceKind,
};
use uuid::Uuid;

use crate::connection_color;
use crate::icons::Lucide;
use crate::motion::{pulse_dot, status_dot};
use crate::runtime;
use crate::state::AppServices;

use self::buffer::{LogBuffer, LogEntry, format_entry};
use self::upload::{AiDestination, LogUpload, needs_approval, open_send_logs_dialog};

/// Maximum number of channel items read per batch before yielding.
const STREAM_BATCH_LIMIT: usize = 512;

/// Pause between foreground batches; caps repaints at roughly 60 fps on a fast stream.
const STREAM_YIELD: Duration = Duration::from_millis(16);

/// Height of the compact single-row toolbar.
const TOOLBAR_HEIGHT: Pixels = px(40.);

/// Height of the slim status strip.
const STATUS_HEIGHT: Pixels = px(26.);

/// Height of one virtualized log row.
const ROW_HEIGHT: Pixels = px(20.);

/// Default name offered when exporting the visible lines.
const EXPORT_FILE_NAME: &str = "logs.txt";

/// Maximum number of log lines sent to AI root cause analysis.
const AI_ANALYSIS_MAX_LINES: usize = 80;

/// Number of surrounding lines included on each side of a selected log line.
const AI_SELECTION_CONTEXT: usize = 20;

/// Where a [`LogPanel`] reads from.
pub struct LogSource {
    /// Connection the stream belongs to.
    pub connection_id: Uuid,
    /// Title shown in the dock tab.
    pub title: SharedString,
    /// Provider that streams the logs.
    pub provider: Arc<dyn LogStreamProvider>,
    /// Target passed to the provider.
    pub target: LogTarget,
    /// Whether the stream follows new lines.
    pub follow: bool,
    /// Number of lines requested from the tail of the stream.
    pub tail_lines: Option<usize>,
}

/// Events raised by [`LogPanel`] for the workspace to handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPanelEvent {
    /// Open an interactive Kubernetes terminal scoped to this log target's namespace.
    OpenTerminal {
        /// Connection the terminal belongs to.
        connection_id: Uuid,
        /// Namespace of the log target, when known.
        namespace: Option<String>,
    },
}

/// Lifecycle of the log stream feeding the panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamStatus {
    /// The provider is opening the stream.
    Connecting,
    /// Lines are arriving.
    Streaming,
    /// The source ended.
    Ended,
    /// The provider reported a failure.
    Error(String),
}

/// A short-lived message shown next to the stream state, for copy/export feedback.
struct Notice {
    text: SharedString,
    is_error: bool,
}

/// State of the AI root cause analysis card.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AiAnalysisState {
    /// The request is in flight.
    Running,
    /// The model returned a structured analysis.
    Ready(LogAnalysisResponse),
    /// The request failed or the assistant is not configured.
    Failed(String),
}

/// The four level chips of the toolbar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LevelGroup {
    Error,
    Warn,
    Info,
    Debug,
}

/// A dockable log console bound to one [`LogTarget`].
pub struct LogPanel {
    source: LogSource,
    /// Service kind of the connection profile, used to gate Kubernetes-only actions.
    profile_kind: Option<ServiceKind>,
    connection_color: Option<ConnectionColor>,
    /// Environment of the connection when the panel was opened. `None` when it is not known.
    ///
    /// The panel keeps reading from the provider it was opened with, even when the profile is
    /// moved to another environment later.
    opened_in: Option<Environment>,
    focus_handle: FocusHandle,
    filter_input: Entity<InputState>,
    /// Shared with the virtualized list closure, which cannot read the entity while rendering.
    buffer: Rc<RefCell<LogBuffer>>,
    status: StreamStatus,
    /// Cancels the provider stream; set while a stream is open.
    cancel: Option<CancellationToken>,
    /// Foreground batch reader; cancelling it drops the receiver.
    reader: Option<Task<()>>,
    scroll_handle: UniformListScrollHandle,
    follow: bool,
    show_timestamps: bool,
    /// Sequence number of the selected row.
    selected: Option<u64>,
    notice: Option<Notice>,
    /// Current AI root cause analysis card state.
    ai_analysis: Option<AiAnalysisState>,
    /// What the current analysis sent, and where.
    ai_sent: Option<SharedString>,
    /// Cancels the in-flight AI analysis.
    ai_running: Option<(CancellationToken, Task<()>)>,
    _subscriptions: Vec<Subscription>,
}

impl LogPanel {
    /// Builds the panel for `source` and starts streaming immediately.
    pub fn new(
        source: LogSource,
        connection_color: Option<ConnectionColor>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new_with_profile_kind(source, connection_color, None, window, cx)
    }

    /// Builds the panel knowing the connection profile's service kind.
    pub fn new_with_profile_kind(
        source: LogSource,
        connection_color: Option<ConnectionColor>,
        profile_kind: Option<ServiceKind>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter logs…")
                .clean_on_escape()
        });

        let mut subscriptions = Vec::new();
        subscriptions.push(
            cx.subscribe(&filter_input, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.on_filter_change(cx);
                }
            }),
        );

        let follow = source.follow;
        let mut this = Self {
            source,
            profile_kind,
            connection_color,
            opened_in: None,
            focus_handle: cx.focus_handle(),
            filter_input,
            buffer: Rc::new(RefCell::new(LogBuffer::new())),
            status: StreamStatus::Connecting,
            cancel: None,
            reader: None,
            scroll_handle: UniformListScrollHandle::new(),
            follow,
            show_timestamps: true,
            selected: None,
            notice: None,
            ai_analysis: None,
            ai_sent: None,
            ai_running: None,
            _subscriptions: subscriptions,
        };
        this.remember_environment(cx);
        this.start_stream(cx);
        this
    }

    /// Reads the stored profile of the connection. `None` when it is missing or unreadable.
    fn load_profile(&self, cx: &App) -> Task<Option<ConnectionProfile>> {
        let service = AppServices::global(cx).profile_service();
        let connection_id = self.source.connection_id;
        let profiles = runtime::spawn_blocking_io(cx, move || service.stored());
        cx.background_spawn(async move {
            profiles
                .await
                .ok()?
                .into_iter()
                .find(|profile| profile.id == connection_id)
        })
    }

    /// Records the environment the provider of this panel belongs to.
    fn remember_environment(&self, cx: &mut Context<Self>) {
        let profile = self.load_profile(cx);
        cx.spawn(async move |this, cx| {
            let environment = profile.await.map(|profile| profile.environment);
            let _ = this.update(cx, |this, _| this.opened_in = environment);
        })
        .detach();
    }

    /// Connection the stream belongs to.
    pub fn connection_id(&self) -> Uuid {
        self.source.connection_id
    }

    /// Updates the color tag shown in the tab and panel header when the profile is edited.
    pub fn set_connection_color(&mut self, color: Option<ConnectionColor>, cx: &mut Context<Self>) {
        if self.connection_color == color {
            return;
        }
        self.connection_color = color;
        cx.notify();
    }

    /// Updates the connection service kind used to gate Kubernetes-only actions.
    pub fn set_profile_kind(&mut self, profile_kind: Option<ServiceKind>, cx: &mut Context<Self>) {
        if self.profile_kind == profile_kind {
            return;
        }
        self.profile_kind = profile_kind;
        cx.notify();
    }

    /// Namespaced target path shown in the empty state.
    fn target_label(&self) -> String {
        let mut label = String::new();
        if let Some(namespace) = &self.source.target.namespace {
            label.push_str(namespace);
            label.push('/');
        }
        label.push_str(&self.source.target.name);
        if let Some(container) = &self.source.target.container {
            label.push('/');
            label.push_str(container);
        }
        label
    }

    /// Cancels the current stream, clears the buffer and opens a fresh one.
    fn start_stream(&mut self, cx: &mut Context<Self>) {
        self.stop_stream();
        self.dismiss_ai_analysis(cx);

        self.buffer.borrow_mut().clear();
        self.selected = None;
        self.notice = None;
        self.status = StreamStatus::Connecting;

        let cancel = CancellationToken::new();
        self.cancel = Some(cancel.clone());

        let provider = self.source.provider.clone();
        let target = self.source.target.clone();
        let follow = self.source.follow;
        let tail_lines = self.source.tail_lines;
        let opening = runtime::spawn_io(cx, async move {
            provider
                .stream_logs(LogRequest::new(target, follow, tail_lines, cancel))
                .await
        });

        self.reader = Some(cx.spawn(async move |this, cx| {
            let receiver = match opening.await {
                Ok(receiver) => receiver,
                Err(CoreError::Cancelled) => {
                    let _ = this.update(cx, |this, cx| {
                        if matches!(this.status, StreamStatus::Connecting) {
                            this.status = StreamStatus::Ended;
                        }
                        cx.notify();
                    });
                    return;
                }
                Err(error) => {
                    let message = error.to_string();
                    let _ = this.update(cx, |this, cx| {
                        this.status = StreamStatus::Error(message);
                        cx.notify();
                    });
                    return;
                }
            };
            let _ = this.update(cx, |this, cx| {
                this.status = StreamStatus::Streaming;
                cx.notify();
            });

            let mut receiver = receiver;
            let mut batch: Vec<CoreResult<LogLine>> = Vec::with_capacity(STREAM_BATCH_LIMIT);
            loop {
                let received = receiver.recv_many(&mut batch, STREAM_BATCH_LIMIT).await;
                if received == 0 {
                    let _ = this.update(cx, |this, cx| {
                        if matches!(
                            this.status,
                            StreamStatus::Connecting | StreamStatus::Streaming
                        ) {
                            this.status = StreamStatus::Ended;
                        }
                        cx.notify();
                    });
                    break;
                }

                // A batch may end on an error; the lines before it still belong on screen.
                let mut lines = Vec::with_capacity(received);
                let mut failure = None;
                let mut ended = false;
                for item in batch.drain(..) {
                    match item {
                        Ok(line) => lines.push(line),
                        Err(CoreError::Cancelled) => {
                            ended = true;
                            break;
                        }
                        Err(error) => {
                            failure = Some(error.to_string());
                            break;
                        }
                    }
                }
                let finished = failure.is_some() || ended;

                let updated = this.update(cx, |this, cx| {
                    let mut buffer = this.buffer.borrow_mut();
                    buffer.push_batch(lines);
                    let paused = buffer.is_paused();
                    let has_rows = buffer.visible_len() > 0;
                    drop(buffer);
                    if let Some(message) = failure {
                        this.status = StreamStatus::Error(message);
                    } else if ended {
                        this.status = StreamStatus::Ended;
                    }
                    if this.follow && !paused && has_rows {
                        this.scroll_handle.scroll_to_bottom();
                    }
                    cx.notify();
                });
                if updated.is_err() || finished {
                    break;
                }
                cx.background_executor().timer(STREAM_YIELD).await;
            }
        }));

        cx.notify();
    }

    /// Cancels the stream and drops the batch reader.
    fn stop_stream(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        let _ = self.reader.take();
        if matches!(
            self.status,
            StreamStatus::Connecting | StreamStatus::Streaming
        ) {
            self.status = StreamStatus::Ended;
        }
    }

    /// Cancels the in-flight AI analysis, if any.
    fn stop_ai_analysis(&mut self) {
        if let Some((token, task)) = self.ai_running.take() {
            token.cancel();
            drop(task);
        }
    }

    /// Dismisses the AI analysis card and cancels an in-flight request.
    fn dismiss_ai_analysis(&mut self, cx: &mut Context<Self>) {
        self.stop_ai_analysis();
        self.ai_analysis = None;
        self.ai_sent = None;
        cx.notify();
    }

    fn collect_analysis_lines(&self) -> Vec<String> {
        analysis_lines(&self.buffer.borrow(), self.selected)
    }

    /// Requests an AI root cause analysis of the selected line's context or the latest errors.
    ///
    /// The lines are picked and redacted right away. Outside Production they are sent directly;
    /// otherwise the user has to approve exactly these lines first.
    fn analyze(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.ai_running.is_some() {
            return;
        }
        let ai = AppServices::global(cx).ai.clone();
        if !ai.is_configured() {
            self.fail_analysis(
                "AI is not configured. Open AI settings from the title bar.",
                cx,
            );
            return;
        }
        let lines = self.collect_analysis_lines();
        if lines.is_empty() {
            self.fail_analysis("No log lines to analyze.", cx);
            return;
        }
        let upload = LogUpload::new(&self.source.title, &lines, AiDestination::new(&ai.config()));

        let profile = self.load_profile(cx);
        let handle = cx.spawn_in(window, async move |this, cx| {
            let profile = profile.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.ai_running = None;
                let environment = profile.as_ref().map(|profile| profile.environment);
                if needs_approval(this.opened_in, environment) {
                    let name = profile.map(|profile| profile.name);
                    this.ask_before_sending(upload, name, window, cx);
                } else {
                    this.send(upload, cx);
                }
                cx.notify();
            });
        });
        self.ai_running = Some((CancellationToken::new(), handle));
        cx.notify();
    }

    fn ask_before_sending(
        &mut self,
        upload: LogUpload,
        connection_name: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let panel = cx.entity().downgrade();
        open_send_logs_dialog(
            upload,
            connection_name,
            move |upload, cx| {
                let _ = panel.update(cx, |panel, cx| panel.send(upload, cx));
            },
            window,
            cx,
        );
    }

    /// Sends `upload` to the AI service and shows the answer.
    ///
    /// Nothing is sent when the AI settings changed since the lines were picked. The panel or the
    /// dialog named another service.
    fn send(&mut self, upload: LogUpload, cx: &mut Context<Self>) {
        if self.ai_running.is_some() {
            return;
        }
        let ai = AppServices::global(cx).ai.clone();
        if !ai.is_configured() || AiDestination::new(&ai.config()) != upload.destination {
            self.fail_analysis(
                "The AI settings changed, so nothing was sent. Press Analyze again.",
                cx,
            );
            return;
        }
        self.ai_sent = Some(
            format!(
                "{} sent to {}. Infradeck hides the secrets it recognises.",
                upload.size_label(),
                upload.destination.label()
            )
            .into(),
        );
        self.ai_analysis = Some(AiAnalysisState::Running);

        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let task = runtime::spawn_io(
            cx,
            async move { ai.analyze_logs(upload.request, token).await },
        );
        let handle = cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |this, cx| {
                this.ai_running = None;
                match outcome {
                    Ok(response) => {
                        this.ai_analysis = Some(AiAnalysisState::Ready(response));
                    }
                    Err(CoreError::Cancelled) => {}
                    Err(err) => {
                        this.ai_analysis = Some(AiAnalysisState::Failed(err.to_string()));
                    }
                }
                cx.notify();
            });
        });
        self.ai_running = Some((cancel, handle));
        cx.notify();
    }

    /// Shows why nothing was sent.
    fn fail_analysis(&mut self, reason: &str, cx: &mut Context<Self>) {
        self.ai_sent = None;
        self.ai_analysis = Some(AiAnalysisState::Failed(reason.to_string()));
        cx.notify();
    }

    /// Restarts the stream from scratch.
    fn restart(&mut self, cx: &mut Context<Self>) {
        self.buffer.borrow_mut().resume();
        self.start_stream(cx);
    }

    /// Runs the text filter whenever the filter input changes.
    fn on_filter_change(&mut self, cx: &mut Context<Self>) {
        let filter = self.filter_input.read(cx).value().to_string();
        let case_sensitive = self.buffer.borrow().case_sensitive();
        self.buffer.borrow_mut().set_filter(filter, case_sensitive);
        self.scroll_handle.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    /// Toggles the `Aa` case-sensitivity option.
    fn toggle_case_sensitive(&mut self, cx: &mut Context<Self>) {
        let (filter, case_sensitive) = {
            let buffer = self.buffer.borrow();
            (buffer.filter().to_string(), !buffer.case_sensitive())
        };
        self.buffer.borrow_mut().set_filter(filter, case_sensitive);
        self.scroll_handle.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    /// Enables or disables one level chip.
    fn toggle_level(&mut self, group: LevelGroup, cx: &mut Context<Self>) {
        let mut buffer = self.buffer.borrow_mut();
        let mut mask = buffer.level_mask();
        match group {
            LevelGroup::Error => mask.error = !mask.error,
            LevelGroup::Warn => mask.warn = !mask.warn,
            LevelGroup::Info => mask.info = !mask.info,
            LevelGroup::Debug => mask.debug = !mask.debug,
        }
        buffer.set_level_mask(mask);
        drop(buffer);
        cx.notify();
    }

    /// Freezes the visible lines, or resumes and jumps to the newest one.
    fn toggle_pause(&mut self, cx: &mut Context<Self>) {
        let resumed = {
            let mut buffer = self.buffer.borrow_mut();
            if buffer.is_paused() {
                buffer.resume();
                true
            } else {
                buffer.pause();
                false
            }
        };
        if resumed {
            self.scroll_handle.scroll_to_bottom();
        }
        cx.notify();
    }

    /// Toggles auto-scrolling to the newest line.
    fn toggle_follow(&mut self, cx: &mut Context<Self>) {
        self.follow = !self.follow;
        if self.follow {
            self.scroll_handle.scroll_to_bottom();
        }
        cx.notify();
    }

    /// Toggles the timestamp column.
    fn toggle_timestamps(&mut self, cx: &mut Context<Self>) {
        self.show_timestamps = !self.show_timestamps;
        cx.notify();
    }

    /// Drops every retained line.
    fn clear(&mut self, cx: &mut Context<Self>) {
        self.buffer.borrow_mut().clear();
        self.selected = None;
        self.dismiss_ai_analysis(cx);
        self.scroll_handle.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    /// Copies the selected line, or every visible line when nothing is selected.
    fn copy(&mut self, cx: &mut Context<Self>) {
        let text = {
            let buffer = self.buffer.borrow();
            match self.selected.and_then(|seq| buffer.entry(seq)) {
                Some(entry) => format_entry(entry),
                None => buffer.export_text(),
            }
        };
        if text.is_empty() {
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.set_notice("Copied to clipboard", false, cx);
    }

    /// Writes the visible lines to a file chosen by the user.
    fn export(&mut self, cx: &mut Context<Self>) {
        let text = self.buffer.borrow().export_text();
        if text.is_empty() {
            return;
        }
        let receiver = cx.prompt_for_new_path(&default_export_dir(), Some(EXPORT_FILE_NAME));

        cx.spawn(async move |this, cx| {
            let path = match receiver.await {
                Ok(Ok(Some(path))) => path,
                Ok(Ok(None)) | Err(_) => return,
                Ok(Err(error)) => {
                    let _ = this.update(cx, |this, cx| {
                        this.set_notice(
                            format!("Could not open the file picker: {error}"),
                            true,
                            cx,
                        );
                    });
                    return;
                }
            };

            let write = this.update(cx, |_, cx| {
                runtime::spawn_blocking_io(cx, move || write_export(&path, &text))
            });
            let Ok(write) = write else {
                return;
            };
            let outcome = write.await;
            let _ = this.update(cx, |this, cx| match outcome {
                Ok(()) => this.set_notice(format!("Exported {EXPORT_FILE_NAME}"), false, cx),
                Err(error) => this.set_notice(format!("Export failed: {error}"), true, cx),
            });
        })
        .detach();
    }

    /// Shows a short feedback message in the status strip.
    fn set_notice(
        &mut self,
        text: impl Into<SharedString>,
        is_error: bool,
        cx: &mut Context<Self>,
    ) {
        self.notice = Some(Notice {
            text: text.into(),
            is_error,
        });
        cx.notify();
    }

    fn render_toolbar(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let (paused, paused_new, case_sensitive, mask, visible, total) = {
            let buffer = self.buffer.borrow();
            (
                buffer.is_paused(),
                buffer.paused_new_count(),
                buffer.case_sensitive(),
                buffer.level_mask(),
                buffer.visible_len(),
                buffer.total_len(),
            )
        };

        let filter_group = h_flex()
            .flex_shrink_1()
            .min_w_0()
            .gap_1p5()
            .items_center()
            .child(
                Input::new(&self.filter_input)
                    .small()
                    .w(px(160.))
                    .cleanable(true)
                    .aria_label("Filter logs"),
            )
            .child(
                Button::new("log-case")
                    .ghost()
                    .xsmall()
                    .label("Aa")
                    .selected(case_sensitive)
                    .tooltip("Match case")
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_case_sensitive(cx))),
            );

        let level_chips = h_flex()
            .flex_shrink_0()
            .gap_1()
            .items_center()
            .child(self.render_level_chip(
                "log-level-error",
                "E",
                theme.danger,
                mask.error,
                LevelGroup::Error,
                &theme,
                cx,
            ))
            .child(self.render_level_chip(
                "log-level-warn",
                "W",
                theme.warning,
                mask.warn,
                LevelGroup::Warn,
                &theme,
                cx,
            ))
            .child(self.render_level_chip(
                "log-level-info",
                "I",
                theme.info,
                mask.info,
                LevelGroup::Info,
                &theme,
                cx,
            ))
            .child(self.render_level_chip(
                "log-level-debug",
                "D",
                theme.muted_foreground,
                mask.debug,
                LevelGroup::Debug,
                &theme,
                cx,
            ));

        let pause = h_flex()
            .flex_shrink_0()
            .gap_1()
            .items_center()
            .child(
                Button::new("log-pause")
                    .ghost()
                    .xsmall()
                    .label(if paused { "Resume" } else { "Pause" })
                    .selected(paused)
                    .tooltip(if paused {
                        "Show the new lines and follow the stream"
                    } else {
                        "Freeze the visible lines"
                    })
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_pause(cx))),
            )
            .when(paused && paused_new > 0, |this| {
                this.child(
                    div()
                        .flex_shrink_0()
                        .text_xs()
                        .font_semibold()
                        .text_color(theme.primary)
                        .child(format!("+{paused_new} new")),
                )
            });

        let toolbar_bg = self
            .connection_color
            .map(|color| connection_color::toolbar_tint(color, theme.is_dark()))
            .unwrap_or_else(|| theme.secondary.opacity(0.5));
        h_flex()
            .id("log-toolbar")
            .debug_selector(|| "log-toolbar".to_string())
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
            .child(filter_group)
            .child(toolbar_divider(&theme))
            .child(level_chips)
            .child(div().flex_1().min_w_0())
            .child(pause)
            .when(self.profile_kind == Some(ServiceKind::Kubernetes), |this| {
                this.child(
                    Button::new("log-terminal")
                        .ghost()
                        .xsmall()
                        .icon(Icon::from(Lucide::SquareTerminal))
                        .label("Terminal")
                        .tooltip("Open a Kubernetes terminal in this namespace")
                        .debug_selector(|| "log-terminal".to_string())
                        .on_click(cx.listener(|this, _, _, cx| {
                            cx.emit(LogPanelEvent::OpenTerminal {
                                connection_id: this.source.connection_id,
                                namespace: this.source.target.namespace.clone(),
                            });
                        })),
                )
            })
            .child(
                Button::new("log-follow")
                    .ghost()
                    .xsmall()
                    .label("Follow")
                    .selected(self.follow)
                    .tooltip("Auto-scroll to the newest line")
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_follow(cx))),
            )
            .child(
                Button::new("log-timestamps")
                    .ghost()
                    .xsmall()
                    .label("Ts")
                    .selected(self.show_timestamps)
                    .tooltip("Show timestamps")
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_timestamps(cx))),
            )
            .child(toolbar_divider(&theme))
            .child(
                Button::new("log-clear")
                    .ghost()
                    .xsmall()
                    .label("Clear")
                    .disabled(total == 0)
                    .tooltip("Clear the retained lines")
                    .on_click(cx.listener(|this, _, _, cx| this.clear(cx))),
            )
            .child(
                Button::new("log-copy")
                    .ghost()
                    .xsmall()
                    .label("Copy")
                    .disabled(visible == 0)
                    .tooltip(if self.selected.is_some() {
                        "Copy the selected line"
                    } else {
                        "Copy the visible lines"
                    })
                    .on_click(cx.listener(|this, _, _, cx| this.copy(cx))),
            )
            .child(
                Button::new("log-export")
                    .ghost()
                    .xsmall()
                    .label("Export")
                    .disabled(visible == 0)
                    .tooltip("Export the visible lines")
                    .on_click(cx.listener(|this, _, _, cx| this.export(cx))),
            )
            .child(toolbar_divider(&theme))
            .child(
                Button::new("log-analyze")
                    .ghost()
                    .xsmall()
                    .icon(Icon::from(Lucide::Sparkles))
                    .label("Analyze")
                    .selected(matches!(self.ai_analysis, Some(AiAnalysisState::Ready(_))))
                    .disabled(self.ai_running.is_some())
                    .tooltip(analyze_tooltip(cx))
                    .on_click(cx.listener(|this, _, window, cx| this.analyze(window, cx))),
            )
            .child(
                Button::new("log-restart")
                    .ghost()
                    .xsmall()
                    .label("Restart")
                    .tooltip("Reconnect and restart the stream")
                    .on_click(cx.listener(|this, _, _, cx| this.restart(cx))),
            )
            .into_any_element()
    }

    /// One `E`/`W`/`I`/`D` level chip.
    #[allow(clippy::too_many_arguments)]
    fn render_level_chip(
        &self,
        id: &'static str,
        label: &'static str,
        color: Hsla,
        enabled: bool,
        group: LevelGroup,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .id(id)
            .h(px(20.))
            .w(px(22.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(4.))
            .border_1()
            .border_color(if enabled {
                color.opacity(0.5)
            } else {
                theme.border
            })
            .bg(if enabled {
                color.opacity(0.14)
            } else {
                theme.transparent
            })
            .text_xs()
            .font_semibold()
            .text_color(if enabled {
                color
            } else {
                theme.muted_foreground.opacity(0.6)
            })
            .cursor_pointer()
            .hover(move |this| this.border_color(color.opacity(0.8)))
            .on_click(cx.listener(move |this, _, _, cx| this.toggle_level(group, cx)))
            .child(label)
            .test_support()
            .into_any_element()
    }

    fn render_body(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let (visible, total, paused_new) = {
            let buffer = self.buffer.borrow();
            (
                buffer.visible_len(),
                buffer.total_len(),
                buffer.paused_new_count(),
            )
        };

        if visible == 0 {
            let (title, detail) = if total == 0 {
                match &self.status {
                    StreamStatus::Connecting => (
                        format!("Connecting to {}…", self.target_label()),
                        "Waiting for the first lines".to_string(),
                    ),
                    StreamStatus::Streaming => {
                        ("Waiting for log lines…".to_string(), String::new())
                    }
                    StreamStatus::Ended => (
                        "The stream ended".to_string(),
                        "Press Restart to read the logs again".to_string(),
                    ),
                    StreamStatus::Error(error) => ("The stream failed".to_string(), error.clone()),
                }
            } else if paused_new > 0 {
                (
                    format!("Paused — {paused_new} new lines buffered"),
                    "Resume to show them".to_string(),
                )
            } else {
                (
                    "No lines match the filter".to_string(),
                    "Clear the filter or enable more levels".to_string(),
                )
            };

            return v_flex()
                .id("log-empty")
                .debug_selector(|| "log-empty".to_string())
                .size_full()
                .items_center()
                .justify_center()
                .gap_1()
                .child(
                    div()
                        .max_w(px(640.))
                        .min_w_0()
                        .px_4()
                        .text_center()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(title),
                )
                .when(!detail.is_empty(), |this| {
                    this.child(
                        div()
                            .max_w(px(640.))
                            .min_w_0()
                            .px_4()
                            .text_center()
                            .text_xs()
                            .text_color(theme.muted_foreground.opacity(0.7))
                            .child(detail),
                    )
                })
                .into_any_element();
        }

        // `uniform_list` only receives `&mut App`, so rows read the buffer through this shared
        // handle instead of the entity (which is already mutably leased while rendering).
        let buffer = self.buffer.clone();
        let show_timestamps = self.show_timestamps;
        let selected = self.selected;
        let entity = cx.entity().downgrade();
        uniform_list("log-rows", visible, move |range, _window, cx| {
            let buffer = buffer.borrow();
            range
                .filter_map(|index| {
                    buffer.visible(index).map(|entry| {
                        render_row(
                            entry,
                            selected == Some(entry.seq),
                            show_timestamps,
                            &entity,
                            cx,
                        )
                    })
                })
                .collect::<Vec<_>>()
        })
        .track_scroll(&self.scroll_handle)
        .size_full()
        .into_any_element()
    }

    fn render_ai_analysis(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let state = self.ai_analysis.as_ref()?;
        let theme = cx.theme().clone();
        let header = h_flex()
            .w_full()
            .items_center()
            .gap_1p5()
            .child(
                Icon::from(Lucide::Sparkles)
                    .small()
                    .text_color(theme.primary),
            )
            .child(
                div()
                    .text_xs()
                    .font_semibold()
                    .text_color(theme.primary)
                    .child("Root Cause Analysis"),
            )
            .child(div().flex_1())
            .child(
                Button::new("log-ai-dismiss")
                    .ghost()
                    .xsmall()
                    .label("Dismiss")
                    .tooltip("Dismiss the analysis")
                    .on_click(cx.listener(|this, _, _, cx| this.dismiss_ai_analysis(cx))),
            );

        let mut card = v_flex()
            .id("log-ai-card")
            .debug_selector(|| "log-ai-card".to_string())
            .w_full()
            .flex_shrink_0()
            .gap_1()
            .px_3()
            .py_2()
            .max_h(px(260.))
            .overflow_hidden()
            .bg(theme.primary.opacity(0.05))
            .border_t_1()
            .border_color(theme.border)
            .child(header)
            .when_some(self.ai_sent.clone(), |this, sent| {
                this.child(
                    div()
                        .id("log-ai-sent")
                        .test_support()
                        .role(Role::Label)
                        .aria_label(sent.clone())
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(sent),
                )
            });

        match state {
            AiAnalysisState::Running => {
                card = card.child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(Spinner::new().xsmall())
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("Analyzing logs…"),
                        ),
                );
            }
            AiAnalysisState::Failed(error) => {
                card = card.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_xs()
                        .text_color(theme.danger)
                        .child(error.clone()),
                );
            }
            AiAnalysisState::Ready(analysis) => {
                card = card
                    .child(analysis_section(
                        "Summary",
                        "log-ai-summary",
                        &analysis.summary,
                        &theme,
                    ))
                    .child(analysis_section(
                        "Root Cause",
                        "log-ai-root-cause",
                        &analysis.root_cause,
                        &theme,
                    ));
                if !analysis.suggested_actions.is_empty() {
                    let mut actions = v_flex().gap_0p5();
                    for action in &analysis.suggested_actions {
                        actions = actions.child(
                            div()
                                .text_xs()
                                .text_color(theme.foreground)
                                .child(format!("• {action}")),
                        );
                    }
                    card = card.child(
                        v_flex()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(theme.muted_foreground)
                                    .child("Suggested Actions"),
                            )
                            .child(actions),
                    );
                }
            }
        }
        Some(card.into_any_element())
    }

    fn render_status(&self, cx: &App) -> AnyElement {
        let theme = cx.theme().clone();
        let (paused, visible, total) = {
            let buffer = self.buffer.borrow();
            (buffer.is_paused(), buffer.visible_len(), buffer.total_len())
        };

        let (label, color, live) = if paused {
            ("Paused".to_string(), theme.warning, false)
        } else {
            match &self.status {
                StreamStatus::Connecting => {
                    ("Connecting…".to_string(), theme.muted_foreground, true)
                }
                StreamStatus::Streaming => ("Streaming".to_string(), theme.success, true),
                StreamStatus::Ended => ("Ended".to_string(), theme.muted_foreground, false),
                StreamStatus::Error(message) => (message.clone(), theme.danger, false),
            }
        };

        let strip = h_flex()
            .id("log-status")
            .debug_selector(|| "log-status".to_string())
            .min_h(STATUS_HEIGHT)
            .w_full()
            .min_w_0()
            .flex_shrink_0()
            .overflow_hidden()
            .px_2()
            .py_0p5()
            .gap_2()
            .items_center()
            .bg(theme.secondary.opacity(0.5))
            .border_t_1()
            .border_color(theme.border)
            .text_xs()
            .child(if live {
                pulse_dot("log-status-dot", color).into_any_element()
            } else {
                status_dot(color).into_any_element()
            })
            .child(
                div()
                    .min_w_0()
                    .max_w(px(480.))
                    .font_medium()
                    .text_color(color)
                    .child(label),
            )
            .when_some(self.notice.as_ref(), |this, notice| {
                this.child(
                    div()
                        .min_w_0()
                        .max_w(px(320.))
                        .text_color(if notice.is_error {
                            theme.danger
                        } else {
                            theme.muted_foreground
                        })
                        .child(notice.text.clone()),
                )
            });

        strip
            .child(div().flex_1().min_w_0())
            .child(
                div()
                    .flex_shrink_0()
                    .text_color(theme.muted_foreground)
                    .child(format!(
                        "{} / {} lines",
                        format_count(visible),
                        format_count(total)
                    )),
            )
            .into_any_element()
    }
}

impl Focusable for LogPanel {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl EventEmitter<PanelEvent> for LogPanel {}
impl EventEmitter<LogPanelEvent> for LogPanel {}

impl BasePanel for LogPanel {
    fn panel_name(&self) -> &'static str {
        "LogPanel"
    }

    /// The close hook of the dock. `PanelEvent` has no `Closed` variant, so this is the signal
    /// that the panel left the dock: cancel the provider stream before the entity is dropped.
    fn on_removed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.stop_stream();
        self.stop_ai_analysis();
        cx.notify();
    }
}

impl DockPanel for LogPanel {
    fn tab_name(&self, _: &App) -> Option<SharedString> {
        Some(self.source.title.clone())
    }

    fn title(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let paused = self.buffer.borrow().is_paused();
        let live = !paused
            && matches!(
                self.status,
                StreamStatus::Connecting | StreamStatus::Streaming
            );
        let color = if paused {
            theme.warning
        } else if live {
            theme.success
        } else {
            theme.muted_foreground
        };

        h_flex()
            .gap_2()
            .items_center()
            .when(live, |this| {
                this.child(div().size(px(6.)).rounded_full().flex_shrink_0().bg(color))
            })
            .when_some(self.connection_color, |this, color| {
                this.child(connection_color::swatch(color, theme.is_dark()))
            })
            .child(self.source.title.clone())
    }
}

impl Render for LogPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let toolbar = self.render_toolbar(cx);
        let body = self.render_body(cx);
        let analysis = self.render_ai_analysis(cx);
        let status = self.render_status(cx);

        v_flex()
            .id("log-panel")
            .debug_selector(|| "log-panel".to_string())
            .key_context("LogPanel")
            .track_focus(&self.focus_handle)
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .when_some(
                connection_color::accent_bar(self.connection_color, theme.is_dark()),
                |this, bar| this.child(bar),
            )
            .child(toolbar)
            .child(
                div()
                    .id("log-body")
                    .debug_selector(|| "log-body".to_string())
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(body),
            )
            .when_some(analysis, |this, card| this.child(card))
            .child(status)
    }
}

impl Drop for LogPanel {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        let _ = self.reader.take();
        self.stop_ai_analysis();
    }
}

/// Renders one fixed-height log row.
fn render_row(
    entry: &LogEntry,
    selected: bool,
    show_timestamps: bool,
    entity: &WeakEntity<LogPanel>,
    cx: &App,
) -> AnyElement {
    let theme = cx.theme();
    let selector = format!("log-row-{}", entry.seq);
    let error_row = entry.stderr || matches!(entry.level, LogLevel::Error | LogLevel::Fatal);
    let (badge, badge_color) = level_badge(entry.level, theme);

    let mut row = h_flex()
        .id(selector.clone())
        .debug_selector({
            let selector = selector.clone();
            move || selector.clone()
        })
        .w_full()
        .h(ROW_HEIGHT)
        .flex_shrink_0()
        .gap_2()
        .items_center()
        .px_2()
        .text_xs()
        .font_family(theme.mono_font_family.clone())
        .whitespace_nowrap()
        .cursor_pointer()
        .when(selected, |this| this.bg(theme.list_active))
        .when(!selected && error_row, |this| {
            this.bg(theme.danger.opacity(0.06))
        })
        .when(!selected, |this| {
            this.hover(|this| this.bg(theme.list_hover))
        });

    if show_timestamps && let Some(timestamp) = &entry.timestamp {
        row = row.child(
            div()
                .flex_shrink_0()
                .text_color(theme.muted_foreground)
                .child(timestamp.clone()),
        );
    }
    if let Some(source) = &entry.source {
        row = row.child(
            div()
                .flex_shrink_0()
                .px_1p5()
                .rounded(px(3.))
                .bg(theme.secondary)
                .text_color(theme.muted_foreground)
                .child(source.clone()),
        );
    }

    row = row
        .child(
            div()
                .w(px(26.))
                .flex_shrink_0()
                .font_semibold()
                .text_color(badge_color)
                .child(badge),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_color(if error_row {
                    theme.danger
                } else {
                    theme.foreground
                })
                .child(entry.message.clone()),
        );

    let seq = entry.seq;
    let entity = entity.clone();
    row.on_click(move |_, _, cx| {
        let _ = entity.update(cx, |panel, cx| {
            panel.selected = Some(seq);
            cx.notify();
        });
    })
    .into_any_element()
}

/// Badge text and color for a level.
fn level_badge(level: LogLevel, theme: &Theme) -> (&'static str, Hsla) {
    match level {
        LogLevel::Error => ("ERR", theme.danger),
        LogLevel::Fatal => ("FTL", theme.danger),
        LogLevel::Warn => ("WRN", theme.warning),
        LogLevel::Info => ("INF", theme.info),
        LogLevel::Debug => ("DBG", theme.muted_foreground),
        LogLevel::Trace => ("TRC", theme.muted_foreground),
        LogLevel::Unknown => ("", theme.muted_foreground),
    }
}

/// Says before the click that log lines leave the machine, and where they go.
fn analyze_tooltip(cx: &App) -> String {
    let ai = &AppServices::global(cx).ai;
    if !ai.is_configured() {
        return "AI root cause analysis".to_string();
    }
    format!(
        "AI root cause analysis. Sends up to {AI_ANALYSIS_MAX_LINES} redacted log lines to {}",
        AiDestination::new(&ai.config()).label()
    )
}

/// Picks the log lines sent to AI root cause analysis.
///
/// A selected row contributes itself and its surrounding visible context. Without a selection the
/// latest visible error/warn/stderr lines are used, capped at [`AI_ANALYSIS_MAX_LINES`]. When no
/// error/warn lines exist, the latest visible lines are sent instead so the action still works.
fn analysis_lines(buffer: &LogBuffer, selected: Option<u64>) -> Vec<String> {
    let visible_len = buffer.visible_len();
    if let Some(seq) = selected
        && let Some(index) = (0..visible_len)
            .find(|&index| buffer.visible(index).is_some_and(|entry| entry.seq == seq))
    {
        let start = index.saturating_sub(AI_SELECTION_CONTEXT);
        let end = (index + AI_SELECTION_CONTEXT + 1).min(visible_len);
        return (start..end)
            .filter_map(|index| buffer.visible(index).map(format_entry))
            .collect();
    }

    let mut critical: VecDeque<String> = VecDeque::new();
    for index in 0..visible_len {
        let Some(entry) = buffer.visible(index) else {
            continue;
        };
        if entry.stderr
            || matches!(
                entry.level,
                LogLevel::Error | LogLevel::Fatal | LogLevel::Warn
            )
        {
            if critical.len() == AI_ANALYSIS_MAX_LINES {
                critical.pop_front();
            }
            critical.push_back(format_entry(entry));
        }
    }
    if !critical.is_empty() {
        return critical.into_iter().collect();
    }

    let start = visible_len.saturating_sub(AI_ANALYSIS_MAX_LINES);
    (start..visible_len)
        .filter_map(|index| buffer.visible(index).map(format_entry))
        .collect()
}

fn analysis_section(
    title: &'static str,
    id: &'static str,
    body: &str,
    theme: &Theme,
) -> AnyElement {
    let selector = id.to_string();
    v_flex()
        .id(id)
        .debug_selector(move || selector.clone())
        .gap_0p5()
        .child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(theme.muted_foreground)
                .child(title),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.foreground)
                .child(body.to_string()),
        )
        .into_any_element()
}

/// A thin vertical separator between toolbar groups.
fn toolbar_divider(theme: &Theme) -> Div {
    div().w(px(1.)).h(px(18.)).flex_shrink_0().bg(theme.border)
}

/// Formats a count with thousands separators (`1,240`).
fn format_count(value: usize) -> String {
    let digits = value.to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// Where the export file picker starts.
fn default_export_dir() -> PathBuf {
    let Some(dirs) = directories::UserDirs::new() else {
        return PathBuf::from(".");
    };
    dirs.download_dir()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dirs.home_dir().to_path_buf())
}

/// Writes the exported text, reporting I/O errors as [`CoreError`].
fn write_export(path: &Path, text: &str) -> CoreResult<()> {
    std::fs::write(path, text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::time::Duration;

    use async_trait::async_trait;
    use gpui_kit::component::Root;
    use gpui_kit::component::dock::BasePanel as _;
    use gpui_kit::test::TestWindowExt as _;
    use gpui_kit::{AppContext as _, Entity, SharedString, TestAppContext, VisualTestContext, px};
    use infradeck_core::{
        AiAssistant as _, AuthMethod, CancellationToken, ConnectionProfile, CoreResult,
        Environment, InMemoryProfileStore, InMemorySecretStore, LogLine, LogRequest,
        LogStreamProvider, LogTarget, ProfileService, ProfileStore as _, ProviderRegistry,
        SecretStore, ServiceKind,
    };
    use tokio::sync::mpsc;
    use uuid::Uuid;

    use super::buffer::{LevelMask, LogBuffer};
    use super::{
        AiAnalysisState, LogPanel, LogPanelEvent, LogSource, StreamStatus, analysis_lines,
        format_count, write_export,
    };
    use crate::runtime::{self, TokioRuntime};
    use crate::state::AppServices;
    use crate::test_support::TestAiAssistant;

    /// A log provider whose lines arrive on demand.
    ///
    /// `initial` is sent as one batch; when `keep_open` is set the channel stays open until the
    /// panel cancels its token, so a test can push more lines with [`FakeLogs::send`].
    struct FakeLogs {
        initial: Vec<LogLine>,
        keep_open: bool,
        sender: Mutex<Option<mpsc::Sender<CoreResult<LogLine>>>>,
        token: Mutex<Option<CancellationToken>>,
    }

    impl FakeLogs {
        fn new(initial: Vec<LogLine>, keep_open: bool) -> Arc<Self> {
            Arc::new(Self {
                initial,
                keep_open,
                sender: Mutex::new(None),
                token: Mutex::new(None),
            })
        }

        fn token(&self) -> Option<CancellationToken> {
            self.token.lock().expect("token lock").clone()
        }

        fn send(&self, line: LogLine) {
            let sender = self.sender.lock().expect("sender lock");
            sender
                .as_ref()
                .expect("the panel started the stream")
                .try_send(Ok(line))
                .expect("the log channel is open");
        }
    }

    #[async_trait]
    impl LogStreamProvider for FakeLogs {
        async fn stream_logs(
            &self,
            request: LogRequest,
        ) -> CoreResult<mpsc::Receiver<CoreResult<LogLine>>> {
            let cancel = request.cancel;
            let (sender, receiver) = mpsc::channel(256);
            // Only keep a clone when the test pushes more lines later; a clone held for the
            // whole test would keep the channel open and the stream would never end.
            if self.keep_open {
                self.sender
                    .lock()
                    .expect("sender lock")
                    .replace(sender.clone());
            }
            self.token
                .lock()
                .expect("token lock")
                .replace(cancel.clone());

            let lines = self.initial.clone();
            let keep_open = self.keep_open;
            tokio::spawn(async move {
                for line in lines {
                    if sender.send(Ok(line)).await.is_err() {
                        return;
                    }
                }
                if keep_open {
                    cancel.cancelled().await;
                }
            });

            Ok(receiver)
        }
    }

    fn install_runtime(cx: &mut gpui_kit::App) -> Arc<TestAiAssistant> {
        gpui_kit::init(cx);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let profiles = Arc::new(ProfileService::new(
            Arc::new(InMemoryProfileStore::new()),
            secrets.clone(),
        ));
        let ai = Arc::new(TestAiAssistant::new());
        cx.set_global(TokioRuntime::new().expect("test I/O runtime"));
        cx.set_global(AppServices {
            profiles,
            secrets,
            providers: Arc::new(ProviderRegistry::new()),
            ai: ai.clone(),
            startup_warning: None,
        });
        ai
    }

    fn build_panel(
        cx: &mut TestAppContext,
        provider: Arc<FakeLogs>,
    ) -> (Entity<LogPanel>, &mut VisualTestContext) {
        let (panel, vcx, _ai) = build_panel_with_ai(cx, provider, Some(Environment::Dev));
        (panel, vcx)
    }

    fn build_panel_with_kind(
        cx: &mut TestAppContext,
        provider: Arc<FakeLogs>,
        kind: ServiceKind,
        namespace: Option<String>,
    ) -> (Entity<LogPanel>, &mut VisualTestContext) {
        cx.executor().allow_parking();
        cx.update(install_runtime);

        let captured: Rc<RefCell<Option<Entity<LogPanel>>>> = Rc::new(RefCell::new(None));
        let capture = captured.clone();
        let (_, vcx) = cx.add_window_view(move |window, cx| {
            let source = LogSource {
                connection_id: Uuid::new_v4(),
                title: SharedString::from("api-0"),
                provider: provider.clone(),
                target: LogTarget {
                    kind: None,
                    namespace,
                    name: "api-0".to_string(),
                    container: None,
                },
                follow: true,
                tail_lines: None,
            };
            let panel =
                cx.new(|cx| LogPanel::new_with_profile_kind(source, None, Some(kind), window, cx));
            capture.borrow_mut().replace(panel.clone());
            Root::new(panel, window, cx)
        });
        let panel = captured
            .borrow_mut()
            .take()
            .expect("the window builds the log panel");
        (panel, vcx)
    }

    /// Builds a panel for a stored connection in `environment`, or for one that is not stored.
    fn build_panel_with_ai(
        cx: &mut TestAppContext,
        provider: Arc<FakeLogs>,
        environment: Option<Environment>,
    ) -> (
        Entity<LogPanel>,
        &mut VisualTestContext,
        Arc<TestAiAssistant>,
    ) {
        cx.executor().allow_parking();
        let ai = cx.update(install_runtime);
        let connection_id = Uuid::new_v4();
        if let Some(environment) = environment {
            cx.update(|cx| save_profile(cx, connection_id, environment));
        }

        let captured: Rc<RefCell<Option<Entity<LogPanel>>>> = Rc::new(RefCell::new(None));
        let capture = captured.clone();
        let (_, vcx) = cx.add_window_view(move |window, cx| {
            let source = LogSource {
                connection_id,
                title: SharedString::from("api-0"),
                provider: provider.clone(),
                target: LogTarget::new("api-0"),
                follow: true,
                tail_lines: None,
            };
            let panel = cx.new(|cx| LogPanel::new(source, None, window, cx));
            capture.borrow_mut().replace(panel.clone());
            Root::new(panel, window, cx)
        });
        let panel = captured
            .borrow_mut()
            .take()
            .expect("the window builds the log panel");
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.opened_in == environment)
        });
        (panel, vcx, ai)
    }

    fn save_profile(cx: &mut gpui_kit::App, id: Uuid, environment: Environment) {
        let mut profile = ConnectionProfile::new(
            "payments cluster",
            ServiceKind::Kubernetes,
            environment,
            "cluster.internal",
            AuthMethod::Kubeconfig {
                path: None,
                context: "payments".to_string(),
            },
        );
        profile.id = id;
        AppServices::global(cx)
            .profiles
            .save(profile, None)
            .expect("the profile is stored in memory");
    }

    /// Only the start of the app and a change of the connections tell the user about a password
    /// that was moved. A log that moved it would keep that message to itself.
    #[gpui_kit::test]
    fn a_log_does_not_move_a_login_out_of_a_stored_address(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("ready")], false);
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider, Some(Environment::Dev));
        let mut old = ConnectionProfile::new(
            "ci",
            ServiceKind::Jenkins,
            Environment::Test,
            "ci.internal",
            AuthMethod::Kubeconfig {
                path: None,
                context: String::new(),
            },
        );
        old.host = "https://alice:hunter2@ci.internal".to_string();
        let store = Arc::new(InMemoryProfileStore::new());
        store.upsert(old.clone()).unwrap();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let profiles = Arc::new(ProfileService::new(store.clone(), secrets.clone()));

        vcx.update(|_, cx| {
            cx.set_global(AppServices {
                profiles: profiles.clone(),
                secrets,
                providers: Arc::new(ProviderRegistry::new()),
                ai,
                startup_warning: None,
            });
            panel.update(cx, |panel, cx| {
                panel.source.connection_id = old.id;
                panel.remember_environment(cx);
            });
        });
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.opened_in == Some(Environment::Test))
        });

        assert_eq!(store.load_all().unwrap(), vec![old]);
        assert!(profiles.take_notices().is_empty());
    }

    /// Presses Analyze once `count` lines arrived.
    fn click_analyze(panel: &Entity<LogPanel>, vcx: &mut VisualTestContext, count: usize) {
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == count)
        });
        vcx.update(|window, cx| window.render_frame(cx));
        vcx.update(|window, cx| window.click("log-analyze", cx));
    }

    fn approval_is_open(vcx: &mut VisualTestContext) -> bool {
        vcx.update(|window, cx| {
            window.render_frame(cx);
            window.try_find("log-send-confirm").is_some()
        })
    }

    /// Text shown by the element with the given id.
    fn shown_text(vcx: &mut VisualTestContext, id: impl Into<gpui_kit::ElementId>) -> String {
        vcx.update(|window, _| window.find(id).label().unwrap_or_default().to_string())
    }

    fn analysis_is_ready(panel: &Entity<LogPanel>, vcx: &mut VisualTestContext) -> bool {
        panel.read_with(vcx, |panel, _| {
            matches!(panel.ai_analysis, Some(AiAnalysisState::Ready(_)))
        })
    }

    /// Drives the test scheduler and the simulated clock until `ready` holds.
    fn settle(cx: &mut VisualTestContext, mut ready: impl FnMut(&mut VisualTestContext) -> bool) {
        for _ in 0..600 {
            cx.executor().advance_clock(Duration::from_millis(20));
            cx.run_until_parked();
            if ready(cx) {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        cx.run_until_parked();
        assert!(ready(cx), "the log stream did not settle");
    }

    fn line(message: &str) -> LogLine {
        LogLine::new(message)
    }

    #[gpui_kit::test]
    fn streams_batches_and_renders_virtualized_rows(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(
            vec![line("GET /health"), line("ERROR database down")],
            false,
        );
        let (panel, vcx) = build_panel(cx, provider);
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == 2)
        });
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.status == StreamStatus::Ended)
        });

        vcx.update(|window, cx| window.render_frame(cx));
        assert!(
            vcx.debug_bounds("log-row-0").is_some(),
            "the first streamed line renders"
        );
        assert!(
            vcx.debug_bounds("log-row-1").is_some(),
            "the second streamed line renders"
        );
        assert_eq!(
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().level_mask()),
            LevelMask::all()
        );
    }

    #[gpui_kit::test]
    fn typing_in_the_filter_input_narrows_the_rows(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(
            vec![
                line("GET /health"),
                line("ERROR database down"),
                line("get /users"),
            ],
            false,
        );
        let (panel, vcx) = build_panel(cx, provider);
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == 3)
        });
        assert_eq!(
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().filtered_len()),
            3
        );

        let filter = panel.read_with(vcx, |panel, _| panel.filter_input.clone());
        vcx.update(|window, cx| {
            window.activate_window();
            filter.update(cx, |state, cx| state.focus(window, cx));
            let _ = window.draw(cx);
        });
        vcx.run_until_parked();
        vcx.update(|window, cx| window.input("get", cx));
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().filtered_len()) == 2
        });

        vcx.update(|window, cx| window.click("log-case", cx));
        vcx.run_until_parked();
        assert_eq!(
            panel.read_with(vcx, |panel, _| {
                let buffer = panel.buffer.borrow();
                (buffer.filtered_len(), buffer.case_sensitive())
            }),
            (1, true),
            "Aa switches to a case-sensitive match"
        );
    }

    #[gpui_kit::test]
    fn level_chips_hide_and_restore_severities(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(
            vec![
                line("ERROR boom"),
                line("WARN slow"),
                line("INFO ready"),
                line("DEBUG detail"),
                line("plain server line"),
            ],
            false,
        );
        let (panel, vcx) = build_panel(cx, provider);
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == 5)
        });
        vcx.update(|window, cx| window.render_frame(cx));

        fn filtered(panel: &Entity<LogPanel>, vcx: &mut VisualTestContext) -> usize {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().filtered_len())
        }

        vcx.update(|window, cx| window.click("log-level-error", cx));
        vcx.run_until_parked();
        assert_eq!(filtered(&panel, vcx), 4);

        vcx.update(|window, cx| window.click("log-level-warn", cx));
        vcx.run_until_parked();
        assert_eq!(filtered(&panel, vcx), 3);

        vcx.update(|window, cx| window.click("log-level-info", cx));
        vcx.run_until_parked();
        assert_eq!(
            filtered(&panel, vcx),
            2,
            "the plain line stays while a chip is on"
        );

        vcx.update(|window, cx| window.click("log-level-debug", cx));
        vcx.run_until_parked();
        assert_eq!(
            filtered(&panel, vcx),
            0,
            "every chip off hides plain lines too"
        );

        vcx.update(|window, cx| window.click("log-level-info", cx));
        vcx.run_until_parked();
        assert_eq!(
            filtered(&panel, vcx),
            2,
            "INFO and the plain line are visible again"
        );
    }

    #[gpui_kit::test]
    fn pausing_freezes_the_list_and_resuming_jumps_to_the_newest_line(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("first"), line("second")], true);
        let (panel, vcx) = build_panel(cx, provider.clone());
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == 2)
        });

        vcx.update(|window, cx| window.render_frame(cx));
        vcx.update(|window, cx| window.click("log-pause", cx));
        vcx.run_until_parked();
        assert!(panel.read_with(vcx, |panel, _| panel.buffer.borrow().is_paused()));

        provider.send(line("third"));
        provider.send(line("fourth"));
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == 4)
        });

        let (visible, pending, matching) = panel.read_with(vcx, |panel, _| {
            let buffer = panel.buffer.borrow();
            (
                buffer.visible_len(),
                buffer.paused_new_count(),
                buffer.filtered_len(),
            )
        });
        assert_eq!((visible, pending, matching), (2, 2, 4));

        vcx.update(|window, cx| window.render_frame(cx));
        assert!(
            vcx.debug_bounds("log-row-2").is_none(),
            "paused rows stay out of the virtualized list"
        );

        vcx.update(|window, cx| window.click("log-pause", cx));
        vcx.run_until_parked();
        assert_eq!(
            panel.read_with(vcx, |panel, _| {
                let buffer = panel.buffer.borrow();
                (
                    buffer.visible_len(),
                    buffer.paused_new_count(),
                    buffer.is_paused(),
                )
            }),
            (4, 0, false)
        );
    }

    #[gpui_kit::test]
    fn closing_the_panel_cancels_the_stream(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(Vec::new(), true);
        let (panel, vcx) = build_panel(cx, provider.clone());
        settle(vcx, |_| provider.token().is_some());
        let token = provider.token().expect("the provider received a token");
        assert!(!token.is_cancelled());

        vcx.update(|window, cx| {
            panel.update(cx, |panel, cx| panel.on_removed(window, cx));
        });
        assert!(
            token.is_cancelled(),
            "leaving the dock cancels the provider stream"
        );
        assert_eq!(
            panel.read_with(vcx, |panel, _| panel.status.clone()),
            StreamStatus::Ended
        );
    }

    #[gpui_kit::test]
    fn dropping_the_panel_cancels_the_stream(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(Vec::new(), true);
        let (panel, vcx) = build_panel(cx, provider.clone());
        settle(vcx, |_| provider.token().is_some());
        let token = provider.token().expect("the provider received a token");

        // Close the window so the root releases the panel, then drop the last handle. GPUI
        // releases a dropped entity at the next app update, which is where `Drop` runs.
        vcx.update(|window, _cx| window.remove_window());
        drop(panel);
        vcx.cx.update(|_| {});

        assert!(
            token.is_cancelled(),
            "dropping the panel cancels the provider stream"
        );
    }

    #[gpui_kit::test]
    fn analyze_renders_and_dismisses_root_cause_card(cx: &mut TestAppContext) {
        let mut lines: Vec<LogLine> = (0..100)
            .map(|index| line(&format!("WARN upstream latency {index}")))
            .collect();
        lines.push(line("ERROR failed to capture charge"));
        let provider = FakeLogs::new(lines, false);
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider, Some(Environment::Dev));

        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == 101)
        });
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.status == StreamStatus::Ended)
        });

        vcx.update(|window, cx| window.render_frame(cx));
        vcx.update(|window, cx| window.click("log-analyze", cx));
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| {
                matches!(panel.ai_analysis, Some(AiAnalysisState::Ready(_)))
            })
        });

        let requests = ai.log_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].source_title, "api-0");
        assert_eq!(
            requests[0].lines.len(),
            80,
            "analysis lines are capped at 80"
        );
        assert!(
            requests[0]
                .lines
                .last()
                .is_some_and(|line| line.contains("ERROR failed to capture charge")),
            "the latest error is included"
        );
        assert_eq!(
            requests[0].lines.first().map(String::as_str),
            Some("WARN upstream latency 21"),
            "the oldest out-of-window warnings are dropped"
        );

        vcx.update(|window, cx| window.render_frame(cx));
        assert!(
            vcx.debug_bounds("log-ai-card").is_some(),
            "the root cause analysis card renders"
        );
        assert!(vcx.debug_bounds("log-ai-summary").is_some());
        assert!(vcx.debug_bounds("log-ai-root-cause").is_some());

        vcx.update(|window, cx| window.click("log-ai-dismiss", cx));
        vcx.run_until_parked();
        assert!(
            panel.read_with(vcx, |panel, _| panel.ai_analysis.is_none()),
            "Dismiss clears the analysis card"
        );
        vcx.update(|window, cx| window.render_frame(cx));
        assert!(vcx.debug_bounds("log-ai-card").is_none());
    }

    #[gpui_kit::test]
    fn outside_production_one_click_sends_redacted_lines_and_says_so(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("ERROR login password=hunter2 failed")], false);
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider, Some(Environment::Test));
        click_analyze(&panel, vcx, 1);
        settle(vcx, |vcx| analysis_is_ready(&panel, vcx));

        assert_eq!(
            ai.log_requests()[0].lines,
            ["ERROR login password=[REDACTED] failed"]
        );
        assert!(!approval_is_open(vcx));
        let note = shown_text(vcx, "log-ai-sent");
        assert!(
            note.starts_with("1 redacted log line sent to api.openai.com (model gpt-4o-mini)"),
            "{note}"
        );
    }

    #[gpui_kit::test]
    fn production_lines_are_sent_only_after_approval_and_exactly_as_shown(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(
            vec![
                line("ERROR login password=hunter2 failed"),
                line("WARN Authorization: Basic aHVudGVyMg=="),
            ],
            true,
        );
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider.clone(), Some(Environment::Prod));
        click_analyze(&panel, vcx, 2);
        settle(vcx, approval_is_open);

        let summary = shown_text(vcx, "log-send-summary");
        assert_eq!(
            summary,
            "2 redacted log lines will be sent to api.openai.com (model gpt-4o-mini)."
        );
        let shown = [
            shown_text(vcx, ("log-send-line", 0usize)),
            shown_text(vcx, ("log-send-line", 1usize)),
        ];
        assert_eq!(
            shown,
            [
                "ERROR login password=[REDACTED] failed",
                "WARN Authorization: Basic [REDACTED]",
            ]
        );

        provider.send(line("ERROR arrived while the dialog was open"));
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.buffer.borrow().total_len() == 3)
        });
        assert!(
            ai.log_requests().is_empty(),
            "nothing is sent before approval"
        );

        vcx.update(|window, cx| {
            window.render_frame(cx);
            window.click("log-send-confirm", cx);
        });
        settle(vcx, |vcx| analysis_is_ready(&panel, vcx));
        let requests = ai.log_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].lines, shown,
            "the shown lines are the sent lines"
        );
        settle(vcx, |vcx| !approval_is_open(vcx));
    }

    #[gpui_kit::test]
    fn cancelling_the_production_approval_sends_nothing(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("ERROR boom")], false);
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider, Some(Environment::Prod));
        for _ in 0..2 {
            click_analyze(&panel, vcx, 1);
            settle(vcx, approval_is_open);
            vcx.update(|window, cx| window.click("log-send-cancel", cx));
            settle(vcx, |vcx| !approval_is_open(vcx));
        }
        assert!(ai.log_requests().is_empty());
        panel.read_with(vcx, |panel, _| {
            assert!(panel.ai_analysis.is_none() && panel.ai_running.is_none());
        });
    }

    #[gpui_kit::test]
    fn an_unknown_connection_is_handled_as_production(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("ERROR boom")], false);
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider, None);
        click_analyze(&panel, vcx, 1);
        settle(vcx, approval_is_open);
        assert!(ai.log_requests().is_empty());
    }

    #[gpui_kit::test]
    fn a_stream_opened_on_production_still_asks_after_the_profile_moved(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("ERROR boom")], false);
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider, Some(Environment::Prod));
        let connection_id = panel.read_with(vcx, |panel, _| panel.connection_id());
        vcx.update(|_, cx| save_profile(cx, connection_id, Environment::Dev));
        click_analyze(&panel, vcx, 1);
        settle(vcx, approval_is_open);
        assert!(ai.log_requests().is_empty());
    }

    #[gpui_kit::test]
    fn an_approval_does_not_carry_over_to_another_ai_service(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("ERROR boom")], false);
        let (panel, vcx, ai) = build_panel_with_ai(cx, provider, Some(Environment::Prod));
        click_analyze(&panel, vcx, 1);
        settle(vcx, approval_is_open);

        let mut config = ai.config();
        config.endpoint_url = "https://other.example/v1".to_string();
        let update = ai.clone();
        vcx.update(|_, cx| {
            runtime::spawn_io(cx, async move { update.update_config(config, None).await }).detach();
        });
        settle(vcx, |_| ai.config().endpoint_url.contains("other.example"));

        vcx.update(|window, cx| window.click("log-send-confirm", cx));
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| {
                matches!(&panel.ai_analysis, Some(AiAnalysisState::Failed(reason)) if reason.contains("settings changed"))
            })
        });
        assert!(ai.log_requests().is_empty());
    }

    #[test]
    fn analysis_lines_use_selected_context_and_cap_error_lines() {
        let mut buffer = LogBuffer::new();
        buffer.push_batch((0..60).map(|index| line(&format!("INFO line {index}"))));
        let selected = analysis_lines(&buffer, Some(30));
        assert_eq!(selected.len(), 41);
        assert_eq!(selected.first().unwrap(), "INFO line 10");
        assert_eq!(selected.last().unwrap(), "INFO line 50");

        let mut warnings = LogBuffer::new();
        warnings.push_batch((0..100).map(|index| line(&format!("WARN retry {index}"))));
        let lines = analysis_lines(&warnings, None);
        assert_eq!(lines.len(), 80);
        assert_eq!(lines.first().unwrap(), "WARN retry 20");
        assert_eq!(lines.last().unwrap(), "WARN retry 99");

        let mut plain = LogBuffer::new();
        plain.push_batch((0..10).map(|index| line(&format!("plain {index}"))));
        let lines = analysis_lines(&plain, None);
        assert_eq!(lines.len(), 10);
        assert_eq!(lines.first().unwrap(), "plain 0");
    }

    #[gpui_kit::test]
    fn toolbar_and_status_stay_outside_the_virtualized_body(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("GET /health")], false);
        let (_panel, vcx) = build_panel(cx, provider);
        vcx.run_until_parked();
        vcx.update(|window, cx| window.render_frame(cx));

        let panel = vcx
            .debug_bounds("log-panel")
            .expect("the panel records its layout bounds");
        let toolbar = vcx
            .debug_bounds("log-toolbar")
            .expect("the toolbar records its layout bounds");
        let body = vcx
            .debug_bounds("log-body")
            .expect("the body records its layout bounds");
        let status = vcx
            .debug_bounds("log-status")
            .expect("the status strip records its layout bounds");

        assert!(
            toolbar.bottom() <= body.top() + px(1.),
            "toolbar bottom {:?} must not extend into body top {:?}",
            toolbar.bottom(),
            body.top()
        );
        assert!(
            toolbar.size.height <= px(44.),
            "the toolbar must stay a single 40px row, got {:?}",
            toolbar.size.height
        );
        assert!(
            body.bottom() <= status.top() + px(1.),
            "body bottom {:?} must not extend into status top {:?}",
            body.bottom(),
            status.top()
        );
        assert!(
            body.size.width >= panel.size.width * 0.95,
            "the log rows must take the full panel width, body {:?} vs panel {:?}",
            body.size.width,
            panel.size.width
        );
        assert!(
            body.size.height > px(40.),
            "the virtualized body needs real height, got {:?}",
            body.size.height
        );
    }

    #[gpui_kit::test]
    fn terminal_button_is_kubernetes_only_and_emits_the_target_namespace(cx: &mut TestAppContext) {
        let provider = FakeLogs::new(vec![line("started")], false);
        let (panel, vcx) = build_panel_with_kind(
            cx,
            provider,
            ServiceKind::Kubernetes,
            Some("payments".into()),
        );
        settle(vcx, |vcx| {
            panel.read_with(vcx, |panel, _| panel.status == StreamStatus::Ended)
        });
        let events = Rc::new(RefCell::new(Vec::new()));
        let events_for_subscription = events.clone();
        let _subscription = vcx.update(|_, cx| {
            cx.subscribe(&panel, move |_, event: &LogPanelEvent, _| {
                events_for_subscription.borrow_mut().push(event.clone());
            })
        });
        let connection_id = panel.read_with(vcx, |panel, _| panel.connection_id());

        vcx.update(|window, cx| window.render_frame(cx));
        assert!(
            vcx.debug_bounds("log-terminal").is_some(),
            "Kubernetes log panels show the Terminal toolbar button"
        );
        vcx.update(|window, cx| window.click("log-terminal", cx));
        assert_eq!(
            events.borrow().clone(),
            vec![LogPanelEvent::OpenTerminal {
                connection_id,
                namespace: Some("payments".to_string()),
            }]
        );

        panel.update(vcx, |panel, cx| {
            panel.set_profile_kind(Some(ServiceKind::Jenkins), cx)
        });
        vcx.update(|window, cx| window.render_frame(cx));
        assert!(
            vcx.debug_bounds("log-terminal").is_none(),
            "Jenkins log panels must not show the Kubernetes terminal button"
        );
    }

    #[test]
    fn counts_are_grouped_with_thousands_separators() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(1_240), "1,240");
        assert_eq!(format_count(50_000), "50,000");
        assert_eq!(format_count(1_234_567), "1,234,567");
    }

    #[test]
    fn export_writes_the_text_and_reports_missing_directories() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("logs.txt");
        write_export(&path, "one\ntwo\n").expect("export");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read export"),
            "one\ntwo\n"
        );

        let missing = directory.path().join("missing").join("logs.txt");
        assert!(write_export(&missing, "x").is_err());
    }
}
