//! What the log panel sends to the AI service, and the dialog that asks before Production lines
//! are sent.
//!
//! A [`LogUpload`] is built once, already redacted. The dialog shows it and hands the same value
//! back, so lines that arrive while the dialog is open can never be sent unseen.

use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dialog::{DialogFooter, DialogId};
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _, StyledExt as _, WindowExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::*;
use infradeck_core::redact::{redact_lines, redact_secrets};
use infradeck_core::{AiConfig, Environment, LogAnalysisRequest};

use crate::env_style;
use crate::icons::Lucide;

/// The AI service a request goes to. It has no `Debug`, because the address can hold a password.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AiDestination {
    endpoint_url: String,
    model: String,
}

impl AiDestination {
    pub(super) fn new(config: &AiConfig) -> Self {
        Self {
            endpoint_url: config.endpoint_url.clone(),
            model: config.model.clone(),
        }
    }

    /// Host and port of the endpoint. A user name or password in the address is left out.
    fn host(&self) -> &str {
        let url = self.endpoint_url.trim();
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host)
    }

    /// Text such as `api.openai.com (model gpt-4o-mini)`.
    pub(super) fn label(&self) -> String {
        format!("{} (model {})", self.host(), self.model.trim())
    }
}

/// One log analysis request: the exact text that is sent, and where it goes.
#[derive(Clone)]
pub(super) struct LogUpload {
    /// Redacted request. The AI crate redacts it again, which does not change it.
    pub(super) request: LogAnalysisRequest,
    pub(super) destination: AiDestination,
}

impl LogUpload {
    pub(super) fn new(source_title: &str, lines: &[String], destination: AiDestination) -> Self {
        Self {
            request: LogAnalysisRequest {
                source_title: redact_secrets(source_title),
                lines: redact_lines(lines),
            },
            destination,
        }
    }

    /// Text such as `80 redacted log lines`.
    pub(super) fn size_label(&self) -> String {
        match self.request.lines.len() {
            1 => "1 redacted log line".to_string(),
            count => format!("{count} redacted log lines"),
        }
    }
}

/// Whether sending logs of a connection needs an approval.
///
/// The panel keeps its provider when the profile is edited, so both the environment the stream was
/// opened in and the current one have to be known and harmless.
pub(super) fn needs_approval(opened_in: Option<Environment>, current: Option<Environment>) -> bool {
    [opened_in, current]
        .iter()
        .any(|environment| !matches!(environment, Some(Environment::Dev | Environment::Test)))
}

type SendCallback = Rc<dyn Fn(LogUpload, &mut App)>;

/// Shows the log lines that are about to be sent and waits for a decision.
pub(super) struct SendLogsDialogView {
    upload: LogUpload,
    /// Name of the connection, or `None` when its profile could not be read.
    connection_name: Option<String>,
    on_send: SendCallback,
    dialog_id: Option<DialogId>,
}

impl SendLogsDialogView {
    fn close(&self, window: &mut Window, cx: &mut Context<Self>) {
        match self.dialog_id {
            Some(id) => window.close_dialog_by_id(id, cx),
            None => window.close_dialog(cx),
        }
    }

    fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.close(window, cx);
        (self.on_send)(self.upload.clone(), cx);
    }

    fn render_target(&self, cx: &App) -> impl IntoElement {
        let theme = cx.theme();
        let connection = self
            .connection_name
            .clone()
            .unwrap_or_else(|| "Unknown connection, handled as Production".to_string());
        h_flex()
            .w_full()
            .min_w_0()
            .gap_2()
            .items_center()
            .p_3()
            .rounded(theme.radius)
            .border_1()
            .border_color(theme.danger.opacity(0.5))
            .bg(theme.danger.opacity(0.06))
            .child(env_style::tag(Environment::Prod))
            .child(
                div()
                    .text_sm()
                    .font_semibold()
                    .text_color(theme.foreground)
                    .child(connection),
            )
            .child(
                div()
                    .min_w_0()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(self.upload.request.source_title.clone()),
            )
    }

    /// The complete text, one element per line. Long lines wrap, so nothing is cut off.
    fn render_lines(&self, cx: &App) -> impl IntoElement {
        let theme = cx.theme();
        v_flex()
            .id("log-send-text")
            .debug_selector(|| "log-send-text".to_string())
            .w_full()
            .min_w_0()
            .max_h(px(340.))
            .overflow_y_scroll()
            .p_3()
            .rounded(theme.radius)
            .border_1()
            .border_color(theme.border)
            .bg(theme.secondary.opacity(0.35))
            .font_family(theme.mono_font_family.clone())
            .text_xs()
            .children(
                self.upload
                    .request
                    .lines
                    .iter()
                    .enumerate()
                    .map(|(index, line)| {
                        let line = SharedString::from(line.clone());
                        div()
                            .id(("log-send-line", index))
                            .test_support()
                            .role(Role::ListItem)
                            .aria_label(line.clone())
                            .w_full()
                            .min_h(px(16.))
                            .flex_shrink_0()
                            .child(line)
                    }),
            )
    }
}

impl Render for SendLogsDialogView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let summary = SharedString::from(format!(
            "{} will be sent to {}.",
            self.upload.size_label(),
            self.upload.destination.label()
        ));

        v_flex()
            .id("log-send-dialog")
            .debug_selector(|| "log-send-dialog".to_string())
            .w_full()
            .min_w_0()
            .gap_3()
            .child(self.render_target(cx))
            .child(
                div()
                    .id("log-send-summary")
                    .test_support()
                    .role(Role::Label)
                    .aria_label(summary.clone())
                    .text_sm()
                    .text_color(theme.foreground)
                    .child(summary),
            )
            .child(self.render_lines(cx))
            .child(div().text_xs().text_color(theme.muted_foreground).child(
                "This is the exact text. Infradeck hides the secrets it recognises, so check \
                         for anything else that must stay private.",
            ))
            .child(
                DialogFooter::new()
                    .child(
                        Button::new("log-send-cancel")
                            .debug_selector(|| "log-send-cancel".to_string())
                            .label("Cancel")
                            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx))),
                    )
                    .child(
                        Button::new("log-send-confirm")
                            .debug_selector(|| "log-send-confirm".to_string())
                            .danger()
                            .label("Send to AI")
                            .on_click(cx.listener(|this, _, window, cx| this.send(window, cx))),
                    ),
            )
    }
}

/// Asks before `upload` is sent. Closing the dialog in any other way sends nothing.
pub(super) fn open_send_logs_dialog(
    upload: LogUpload,
    connection_name: Option<String>,
    on_send: impl Fn(LogUpload, &mut App) + 'static,
    window: &mut Window,
    cx: &mut App,
) {
    let view = cx.new(|_| SendLogsDialogView {
        upload,
        connection_name,
        on_send: Rc::new(on_send),
        dialog_id: None,
    });
    let dialog_view = view.clone();
    let dialog_id = window.open_dialog(cx, move |dialog, _window, cx| {
        let danger = cx.theme().danger;
        dialog
            .title(
                h_flex()
                    .gap_2()
                    .items_center()
                    .font_semibold()
                    .text_color(danger)
                    .child(Icon::from(Lucide::TriangleAlert).small())
                    .child("Send Production Logs to AI"),
            )
            .w(px(640.))
            .child(dialog_view.clone())
    });
    view.update(cx, |this, _| this.dialog_id = Some(dialog_id));
}

#[cfg(test)]
mod tests {
    use infradeck_core::{AiConfig, Environment};

    use super::{AiDestination, LogUpload, needs_approval};

    fn destination(endpoint_url: &str) -> AiDestination {
        AiDestination::new(&AiConfig {
            endpoint_url: endpoint_url.to_string(),
            model: "m1".to_string(),
            ..AiConfig::default()
        })
    }

    #[test]
    fn only_a_connection_known_to_be_harmless_needs_no_approval() {
        use Environment::{Dev, Prod, Test};
        for (opened_in, current) in [
            (Some(Dev), Some(Dev)),
            (Some(Test), Some(Test)),
            (Some(Test), Some(Dev)),
        ] {
            assert!(
                !needs_approval(opened_in, current),
                "{opened_in:?} {current:?}"
            );
        }
        for (opened_in, current) in [
            (Some(Prod), Some(Prod)),
            (Some(Prod), Some(Dev)),
            (Some(Dev), Some(Prod)),
            (None, Some(Dev)),
            (Some(Dev), None),
            (None, None),
        ] {
            assert!(
                needs_approval(opened_in, current),
                "{opened_in:?} {current:?}"
            );
        }
    }

    #[test]
    fn destination_label_shows_the_host_without_path_or_credentials() {
        for (url, host) in [
            ("https://api.openai.com/v1", "api.openai.com"),
            ("http://localhost:11434/v1", "localhost:11434"),
            ("https://user:pass@gateway.internal?x=1", "gateway.internal"),
            ("http://[::1]:8080", "[::1]:8080"),
        ] {
            assert_eq!(destination(url).label(), format!("{host} (model m1)"));
        }
    }

    #[test]
    fn an_upload_is_redacted_when_it_is_built() {
        let upload = LogUpload::new(
            "api token=abc123",
            &["login password=hunter2 ok".to_string()],
            destination("https://a"),
        );
        assert_eq!(upload.request.source_title, "api token=[REDACTED]");
        assert_eq!(upload.request.lines, ["login password=[REDACTED] ok"]);
        assert_eq!(upload.size_label(), "1 redacted log line");
    }
}
