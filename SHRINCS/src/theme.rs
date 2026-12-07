// SPDX-License-Identifier: MIT
use foundation_themes::ColorScheme;
use slint_keyos_platform::slint::ComponentHandle;
foundation_themes::include_theme!(app_theme);
pub fn init(ui: &crate::AppWindow) {
    foundation_themes::apply_theme!(ui, app_theme::theme(), ColorScheme::Dark);
}
