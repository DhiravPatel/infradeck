//! GPUI user interface shell for Infradeck.

use gpui_kit::component::dialog::Confirm;
use gpui_kit::{App, KeyBinding, NoAction};

use crate::panels::mongo_panel::{RunMongoQuery, StopMongoQuery};
use crate::panels::result_table::{CancelCellEdit, CopyCell, CopyRow, SetCellNull, StartCellEdit};
use crate::panels::sql_panel::{
    CancelQuery, ExpandSnippet, PreviewForeignKeyRow, ResultNavigateBack, ResultNavigateForward,
    RunQuery, ShowCompletions, ShowObjectInfo,
};

gpui_kit::actions!(infradeck, [NewQueryConsole]);

pub mod connection_color;
pub mod connections;
pub mod consoles;
pub mod copilot;
pub mod dialogs;
pub mod dock_skin;
pub mod env_style;
pub mod explorer;
pub mod graph;
pub mod icons;
pub mod islands;
pub mod motion;
pub mod panels;
pub mod runtime;
pub mod service_menu;
pub mod session;
pub mod state;
pub mod status_bar;
pub mod syntax;
#[cfg(test)]
pub mod test_support;
pub mod theme;
pub mod workspace_view;

pub use panels::k8s_terminal_panel::{
    K8sTerminalEvent, K8sTerminalPanel, K8sTerminalState, TerminalServices,
};
pub use workspace_view::{NewConnection, ToggleCopilot, ToggleSidebar, ToggleTheme, WorkspaceView};

/// Registers global UI behavior (keybindings and the saved theme).
pub fn init(cx: &mut App) {
    syntax::ensure_languages_registered();
    cx.bind_keys([
        KeyBinding::new("ctrl-n", NewConnection, None),
        KeyBinding::new("ctrl-shift-q", NewQueryConsole, None),
        KeyBinding::new("ctrl-shift-t", ToggleTheme, None),
        KeyBinding::new("ctrl-b", ToggleSidebar, None),
        KeyBinding::new("ctrl-shift-i", ToggleCopilot, None),
        KeyBinding::new("ctrl-enter", RunQuery, Some("SqlPanel")),
        KeyBinding::new("escape", CancelQuery, Some("SqlPanel")),
        KeyBinding::new("ctrl-enter", RunMongoQuery, Some("MongoPanel")),
        KeyBinding::new("escape", StopMongoQuery, Some("MongoPanel")),
        KeyBinding::new("ctrl-c", CopyCell, Some("SqlResultGrid")),
        KeyBinding::new("ctrl-shift-c", CopyRow, Some("SqlResultGrid")),
        KeyBinding::new("f2", StartCellEdit, Some("SqlResultGrid")),
        KeyBinding::new("ctrl-delete", SetCellNull, Some("SqlResultGrid")),
        KeyBinding::new("alt-left", ResultNavigateBack, Some("SqlResultGrid")),
        KeyBinding::new("alt-right", ResultNavigateForward, Some("SqlResultGrid")),
        KeyBinding::new("ctrl-q", PreviewForeignKeyRow, Some("SqlResultGrid")),
        KeyBinding::new("escape", CancelCellEdit, Some("ResultCellEditor > Input")),
        KeyBinding::new("tab", ExpandSnippet, Some("SqlEditor > Input")),
        KeyBinding::new("ctrl-space", ShowCompletions, Some("SqlEditor > Input")),
        KeyBinding::new("alt-f1", ShowObjectInfo, Some("SqlEditor > Input")),
        KeyBinding::new("alt-f1", ShowObjectInfo, Some("SqlEditor")),
        // Keep terminal control keys out of the global shortcuts while the terminal is focused.
        KeyBinding::new("tab", NoAction {}, Some("KubeTerminal")),
        KeyBinding::new("shift-tab", NoAction {}, Some("KubeTerminal")),
        KeyBinding::new("ctrl-n", NoAction {}, Some("KubeTerminal")),
        KeyBinding::new("ctrl-b", NoAction {}, Some("KubeTerminal")),
        // Enter belongs to the focused control of a dialog. The dialog library would answer for
        // the whole dialog instead: close it without doing anything, or confirm it while Cancel
        // has the focus.
        KeyBinding::new("enter", NoAction {}, Some("Dialog")),
        KeyBinding::new(
            "enter",
            Confirm { secondary: false },
            Some("ServicePickerDialog"),
        ),
    ]);
    theme::restore_theme(cx);
}
