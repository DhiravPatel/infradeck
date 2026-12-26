//! Shared gate for writes started from the service panels.
//!
//! The Redis, RabbitMQ, object storage and Jenkins panels send every write through
//! [`confirm_write`]. On a writable Production connection it opens the Production dialog with the
//! exact change; elsewhere it runs the write directly or asks the panel's own plain question.
//! Whatever was asked, the target is checked again after the answer: the connection, the reviewed
//! change and the read-only switch must all be what the user saw, or nothing is sent.

use std::cell::Cell;
use std::rc::Rc;

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui_kit::component::dialog::DialogFooter;
use gpui_kit::prelude::*;
use gpui_kit::{App, Context, Entity, SharedString, Window};
use infradeck_core::ConnectionProfile;

use crate::connections::ConnectionManager;
use crate::dialogs::{ProdConfirmLabels, open_prod_write_confirm_dialog_with_labels};
use crate::env_style;
use crate::state::ProfilesModel;

/// Longest name quoted in full by [`short_name`].
const MAX_NAME_CHARS: usize = 120;

/// What the gate needs to know about the connection of a panel.
pub struct WriteSession<'a> {
    /// Profile snapshot shown by the panel.
    pub profile: &'a ConnectionProfile,
    /// Whether the panel blocks writes.
    pub read_only: bool,
    /// Live profile list, which can be newer than the panel's snapshot.
    pub profiles: &'a Entity<ProfilesModel>,
    /// Shared sessions, used to check that the connection is still open.
    pub connections: &'a Entity<ConnectionManager>,
}

/// A panel whose writes go through [`confirm_write`].
pub trait WritePanel: Sized + 'static {
    /// The connection this panel writes to.
    fn write_session(&self) -> WriteSession<'_>;

    /// Tells the user why a write was not started.
    fn write_blocked(&mut self, reason: &str, cx: &mut Context<Self>);
}

/// Something about to be written, together with the connection it was reviewed on.
#[derive(Clone, PartialEq)]
pub struct WriteTarget<T> {
    connection: ConnectionProfile,
    change: T,
}

impl<T: PartialEq> WriteTarget<T> {
    /// Captures `change` on the connection `panel` shows right now.
    pub fn new(panel: &impl WritePanel, change: T) -> Self {
        Self {
            connection: write_identity(panel.write_session().profile),
            change,
        }
    }

    /// The captured change.
    pub fn change(&self) -> &T {
        &self.change
    }

    /// Checks that the write is still the one the user asked for.
    ///
    /// `current` is the same change read from the panel again. The error says what differs.
    pub fn check(
        &self,
        panel: &impl WritePanel,
        current: Option<&T>,
        cx: &App,
    ) -> Result<(), &'static str> {
        check_writable(panel, cx)?;
        let session = panel.write_session();
        let live = session.profiles.read(cx).profile(self.connection.id);
        if write_identity(session.profile) != self.connection
            || live.is_none_or(|live| write_identity(live) != self.connection)
        {
            return Err("Connection changed — nothing was sent");
        }
        if current != Some(&self.change) {
            return Err("The target or its content changed — nothing was sent");
        }
        Ok(())
    }
}

/// How a write is described to the user before it runs.
pub struct WriteReview {
    /// Database, virtual host, bucket or folder the write goes to.
    pub scope: String,
    /// The exact change as plain text. The dialog cuts very long previews and says so.
    pub preview: String,
    /// Consequence that deserves its own highlighted line.
    pub warning: Option<String>,
    /// Title and button of the Production dialog.
    pub labels: ProdConfirmLabels,
    /// Question asked outside Production; without one the write runs directly there.
    pub question: Option<PlainQuestion>,
}

/// A plain yes/no question for writes that cannot be undone.
pub struct PlainQuestion {
    /// Alert title.
    pub title: &'static str,
    /// Alert text.
    pub description: String,
    /// Label of the confirming button.
    pub ok_text: &'static str,
}

/// The parts of a profile that decide where a write lands and how strictly it is guarded.
///
/// Renaming or recolouring a connection must not cancel a write, so presentation is left out.
/// Everything else counts, including fields added to the profile later.
fn write_identity(profile: &ConnectionProfile) -> ConnectionProfile {
    let mut identity = profile.clone();
    identity.name.clear();
    identity.color = None;
    identity.visible_databases = None;
    identity
}

/// Whether both profiles reach the same server with the same account.
///
/// Panels drop their selection when this turns false, because a key or object picked on one server
/// says nothing about the next one.
pub fn same_server(left: &ConnectionProfile, right: &ConnectionProfile) -> bool {
    left.host == right.host
        && left.port == right.port
        && left.database == right.database
        && left.auth == right.auth
        && left.tls == right.tls
}

/// Checks that `panel` may write at all right now.
pub fn check_writable(panel: &impl WritePanel, cx: &App) -> Result<(), &'static str> {
    let session = panel.write_session();
    let Some(live) = session.profiles.read(cx).profile(session.profile.id) else {
        return Err("The connection was deleted — nothing was sent");
    };
    if session.read_only || session.profile.read_only || live.read_only {
        return Err("Connection is read-only — writes are blocked");
    }
    if !session
        .connections
        .read(cx)
        .is_connected(session.profile.id)
    {
        return Err("Not connected — nothing was sent");
    }
    Ok(())
}

/// Whether writes of `panel` need the Production dialog.
///
/// Reads the panel's snapshot, which [`WriteTarget::check`] has compared with the saved profile.
pub fn needs_production_review(panel: &impl WritePanel) -> bool {
    env_style::requires_write_confirmation(panel.write_session().profile.environment, false)
}

/// Asks for whatever confirmation the connection requires, then starts the write with `run`.
///
/// `current` reads the change from the panel again. It is compared with `target` before anything
/// is asked and once more after the answer, so a write never lands on a connection, key or
/// content the user did not review. Read-only and closed connections are refused before a dialog
/// opens.
pub fn confirm_write<P: WritePanel, T: PartialEq + 'static>(
    panel: &mut P,
    target: WriteTarget<T>,
    current: impl Fn(&P, &App) -> Option<T> + 'static,
    review: WriteReview,
    run: impl FnOnce(&mut P, WriteTarget<T>, &mut Window, &mut Context<P>) + 'static,
    window: &mut Window,
    cx: &mut Context<P>,
) {
    if let Err(reason) = target.check(panel, current(panel, cx).as_ref(), cx) {
        panel.write_blocked(reason, cx);
        return;
    }
    let production = needs_production_review(panel);
    if !production && review.question.is_none() {
        run(panel, target, window, cx);
        return;
    }

    let name = panel.write_session().profile.name.clone();
    // The dialog keeps the panel, so a confirmed write is not lost with a tab closed meanwhile.
    let entity = cx.entity();
    // Taken by the first answer, so one confirmation can never start two writes.
    let pending = Cell::new(Some((target, run)));
    let on_confirm = move |window: &mut Window, cx: &mut App| {
        let Some((target, run)) = pending.take() else {
            return;
        };
        entity.update(cx, |panel, cx| {
            match target.check(panel, current(panel, cx).as_ref(), cx) {
                Ok(()) => run(panel, target, window, cx),
                Err(reason) => panel.write_blocked(reason, cx),
            }
        });
    };

    match review.question {
        Some(question) if !production => {
            let on_confirm = Rc::new(on_confirm);
            window.open_alert_dialog(cx, move |alert, _window, _cx| {
                let on_confirm = on_confirm.clone();
                alert
                    .confirm()
                    .title(question.title)
                    .description(question.description.clone())
                    .ok_text(question.ok_text)
                    .ok_variant(ButtonVariant::Danger)
                    .on_ok(move |_, window, cx| {
                        on_confirm(window, cx);
                        true
                    })
            });
        }
        _ => {
            open_prod_write_confirm_dialog_with_labels(
                name,
                Some(short_name(&review.scope)),
                review.preview,
                None,
                review.warning,
                review.labels,
                on_confirm,
                window,
                cx,
            );
        }
    }
    cx.notify();
}

type AnswerHandler<P> = Box<dyn FnOnce(&mut P, &mut Window, &mut Context<P>)>;

/// One button of the dialog opened by [`ask`].
pub struct Answer<P> {
    id: &'static str,
    label: &'static str,
    danger: bool,
    run: Rc<Cell<Option<AnswerHandler<P>>>>,
}

impl<P: 'static> Answer<P> {
    /// An answer that is safe to pick.
    pub fn new(
        id: &'static str,
        label: &'static str,
        run: impl FnOnce(&mut P, &mut Window, &mut Context<P>) + 'static,
    ) -> Self {
        let run: AnswerHandler<P> = Box::new(run);
        Self {
            id,
            label,
            danger: false,
            run: Rc::new(Cell::new(Some(run))),
        }
    }

    /// Paints the button as destructive.
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
}

/// Asks a question with more than one way forward. Cancel and Esc change nothing.
pub fn ask<P: 'static>(
    title: impl Into<SharedString>,
    description: String,
    answers: Vec<Answer<P>>,
    window: &mut Window,
    cx: &mut Context<P>,
) {
    let title = title.into();
    let entity = cx.entity();
    window.open_alert_dialog(cx, move |alert, _window, _cx| {
        let mut footer = DialogFooter::new().child(
            Button::new("write-ask-cancel")
                .label("Cancel")
                .on_click(|_, window, cx| window.close_dialog(cx)),
        );
        for answer in &answers {
            let run = answer.run.clone();
            let entity = entity.clone();
            footer = footer.child(
                Button::new(answer.id)
                    .label(answer.label)
                    .when(answer.danger, |this| this.danger())
                    .on_click(move |_, window, cx| {
                        // Closed first: the answer may open the next dialog.
                        window.close_dialog(cx);
                        if let Some(run) = run.take() {
                            entity.update(cx, |panel, cx| run(panel, window, cx));
                        }
                    }),
            );
        }
        alert
            .title(title.clone())
            .description(description.clone())
            .footer(footer)
    });
    cx.notify();
}

/// Writes invisible characters of `name` as escapes, so a key that contains a line break or a
/// text direction mark cannot fake a line of a preview.
pub fn visible_name(name: &str) -> String {
    let mut visible = String::with_capacity(name.len());
    for character in name.chars() {
        let hidden = character.is_control()
            || matches!(character, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if hidden {
            visible.extend(character.escape_default());
        } else {
            visible.push(character);
        }
    }
    visible
}

/// [`visible_name`] cut to a length that fits a dialog.
pub fn short_name(name: &str) -> String {
    let cut = name.char_indices().nth(MAX_NAME_CHARS);
    match cut {
        Some((end, _)) => format!("{}…", visible_name(&name[..end])),
        None => visible_name(name),
    }
}

#[cfg(test)]
mod tests {
    use infradeck_core::{
        AuthMethod, ConnectionColor, ConnectionProfile, Environment, SecretKey, ServiceKind,
    };
    use uuid::Uuid;

    use super::{MAX_NAME_CHARS, short_name, visible_name, write_identity};

    fn profile() -> ConnectionProfile {
        ConnectionProfile::new(
            "cache",
            ServiceKind::Redis,
            Environment::Prod,
            "redis.test",
            AuthMethod::Credentials {
                username: "infradeck".to_string(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        )
    }

    #[test]
    fn only_presentation_changes_keep_a_reviewed_connection_valid() {
        let reviewed = profile();
        let mut renamed = reviewed.clone();
        renamed.name = "cache (EU)".to_string();
        renamed.color = Some(ConnectionColor::ALL[0]);
        assert!(write_identity(&renamed) == write_identity(&reviewed));

        let edits: [fn(&mut ConnectionProfile); 7] = [
            |profile| profile.host = "other.test".to_string(),
            |profile| profile.port = Some(6380),
            |profile| profile.database = Some("4".to_string()),
            |profile| profile.environment = Environment::Dev,
            |profile| profile.read_only = !profile.read_only,
            |profile| profile.tags = vec!["region:eu-west-1".to_string()],
            |profile| profile.id = Uuid::new_v4(),
        ];
        for (index, edit) in edits.into_iter().enumerate() {
            let mut edited = reviewed.clone();
            edit(&mut edited);
            assert!(
                write_identity(&edited) != write_identity(&reviewed),
                "edit {index} must cancel a pending write"
            );
        }
    }

    #[test]
    fn names_cannot_fake_extra_lines_or_flood_a_dialog() {
        assert_eq!(visible_name("user:é 1"), "user:é 1");
        assert_eq!(visible_name("a\r\nTTL: 1\u{1b}"), "a\\r\\nTTL: 1\\u{1b}");
        assert_eq!(visible_name("txt.\u{202e}exe"), "txt.\\u{202e}exe");

        let long = "é".repeat(MAX_NAME_CHARS + 1);
        assert_eq!(
            short_name(&long),
            format!("{}…", "é".repeat(MAX_NAME_CHARS))
        );
        let fitting = "é".repeat(MAX_NAME_CHARS);
        assert_eq!(short_name(&fitting), fitting);
    }
}

/// Shared scaffolding for the write tests of the service panels.
#[cfg(test)]
pub(crate) mod testing {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use gpui_kit::component::{Root, WindowExt as _};
    use gpui_kit::prelude::*;
    use gpui_kit::test::TestWindowExt as _;
    use gpui_kit::{Entity, TestAppContext, VisualTestContext, Window};
    use infradeck_core::{
        AuthMethod, ConnectionProfile, ConnectionProvider, CoreResult, Environment,
        ProviderFactory, SecretKey, SecretStore, ServiceKind,
    };
    use uuid::Uuid;

    use super::WritePanel;
    use crate::connections::ConnectionManager;
    use crate::panels::test_support;
    use crate::state::ProfilesModel;

    type Connect = Box<dyn Fn(&ConnectionProfile) -> Arc<dyn ConnectionProvider> + Send + Sync>;

    struct TestFactory {
        kind: ServiceKind,
        connect: Connect,
    }

    #[async_trait]
    impl ProviderFactory for TestFactory {
        fn kind(&self) -> ServiceKind {
            self.kind
        }

        async fn connect(
            &self,
            profile: &ConnectionProfile,
            _secrets: Arc<dyn SecretStore>,
        ) -> CoreResult<Arc<dyn ConnectionProvider>> {
            Ok((self.connect)(profile))
        }
    }

    /// A writable profile. New Production profiles are read-only until the user changes that.
    pub fn writable_profile(kind: ServiceKind, environment: Environment) -> ConnectionProfile {
        let mut profile = ConnectionProfile::new(
            "orders",
            kind,
            environment,
            "127.0.0.1",
            AuthMethod::Credentials {
                username: "infradeck".to_string(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        );
        profile.read_only = false;
        profile
    }

    /// Opens a panel on `profile`, whose sessions come from `connect`.
    pub fn open_panel<P: WritePanel + Render>(
        cx: &mut TestAppContext,
        profile: ConnectionProfile,
        connect: impl Fn(&ConnectionProfile) -> Arc<dyn ConnectionProvider> + Send + Sync + 'static,
        build: impl FnOnce(
            ConnectionProfile,
            Entity<ProfilesModel>,
            Entity<ConnectionManager>,
            &mut Window,
            &mut Context<P>,
        ) -> P
        + 'static,
    ) -> (Entity<P>, &mut VisualTestContext) {
        let factory = TestFactory {
            kind: profile.kind,
            connect: Box::new(connect),
        };
        cx.executor().allow_parking();
        cx.update(|cx| test_support::install_services(cx, Arc::new(factory)));

        let captured: Rc<RefCell<Option<Entity<P>>>> = Rc::default();
        let capture = captured.clone();
        let (_, vcx) = cx.add_window_view(move |window, cx| {
            let profiles = cx.new(|_| ProfilesModel::new(vec![profile.clone()], None));
            let connections = cx.new(|_| ConnectionManager::new(profiles.clone()));
            let panel = cx.new(|cx| build(profile, profiles, connections, window, cx));
            capture.borrow_mut().replace(panel.clone());
            Root::new(panel, window, cx)
        });
        let panel = captured
            .borrow_mut()
            .take()
            .expect("the window builds the panel");
        (panel, vcx)
    }

    /// Runs the app until `ready` holds.
    pub fn settle(
        cx: &mut VisualTestContext,
        mut ready: impl FnMut(&mut VisualTestContext) -> bool,
    ) {
        for _ in 0..600 {
            cx.run_until_parked();
            if ready(cx) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the panel did not settle");
    }

    /// Clicks a visible element.
    pub fn click(cx: &mut VisualTestContext, id: &'static str) {
        cx.update(|window, cx| {
            window.render_frame(cx);
            window.click(id, cx);
        });
        cx.run_until_parked();
    }

    /// Presses and releases one key on whatever has the focus.
    pub fn press(cx: &mut VisualTestContext, key: &str) {
        cx.update(|window, cx| window.press(key, cx));
        cx.run_until_parked();
    }

    /// Whether any dialog is open.
    pub fn dialog_open(cx: &mut VisualTestContext) -> bool {
        cx.run_until_parked();
        cx.update(|window, cx| {
            window.render_frame(cx);
            window.has_active_dialog(cx)
        })
    }

    /// Whether the open dialog is the Production one.
    pub fn production_dialog_open(cx: &mut VisualTestContext) -> bool {
        dialog_open(cx) && cx.debug_bounds("prod-query-confirm-dialog").is_some()
    }

    /// Ticks the box of the Production dialog and confirms it.
    pub fn accept_production(cx: &mut VisualTestContext) {
        assert!(
            production_dialog_open(cx),
            "the Production dialog must be open"
        );
        click(cx, "prod-query-confirm");
        click(cx, "prod-query-execute");
    }

    /// Edits the saved profile, as the connection dialog does while a panel stays open.
    pub fn edit_profile<P: WritePanel>(
        cx: &mut VisualTestContext,
        panel: &Entity<P>,
        edit: impl FnOnce(&mut ConnectionProfile),
    ) {
        let profiles = panel.read_with(cx, |panel, _| panel.write_session().profiles.clone());
        profiles.update(cx, |model, _| edit(&mut model.profiles[0]));
    }

    /// Closes the session behind an open panel.
    pub fn disconnect<P: WritePanel>(cx: &mut VisualTestContext, panel: &Entity<P>) {
        let (id, connections) = panel.read_with(cx, |panel, _| {
            let session = panel.write_session();
            (session.profile.id, session.connections.clone())
        });
        connections.update(cx, |connections, cx| connections.disconnect(id, cx));
    }
}
