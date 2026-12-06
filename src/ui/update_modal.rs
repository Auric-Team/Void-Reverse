use gpui::{
    AnyElement, App, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, StatefulInteractiveElement, Styled, Window, div, prelude::*, px,
};

use crate::ui::modals::{
    PRIMARY_CTA_BG, end_truncate, middle_truncate, modal_footer_bar, modal_primary_btn,
    modal_secondary_btn, render_check_glyph, render_spinner_glyph, render_vector_checkbox,
    strip_inline_backticks,
};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::updater::{
    ReleaseInfo, UpdateProgress, UpdateReason, UpdateStatus, format_unix_rfc3339,
};

#[allow(dead_code)]
pub fn render_update_modal(
    ws: &VoidWorkspace,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    render_update_modal_with_budget(ws, 540.0, cx)
}

pub(crate) fn render_update_modal_with_budget(
    ws: &VoidWorkspace,
    body_budget_h: f32,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let cfg = &ws.state.updater_config;
    let status = ws.state.update_status.clone();
    let busy = ws.state.update_busy;
    let armed_on_exit = ws.state.update_apply_on_exit_armed;
    let current_ver = ws.current_update_version();

    let repo_label = format!("{}/{}", cfg.repo_owner, cfg.repo_name);
    let channel_label = if cfg.channel.trim().is_empty() {
        "win".to_string()
    } else {
        cfg.channel.clone()
    };

    let skipped_ver = cfg.skipped_version.clone();
    let auto_check = cfg.auto_check_on_startup;
    let auto_download = cfg.auto_download;
    let allow_prereleases = cfg.allow_prereleases;

    let notes_max_h = (body_budget_h - 335.0).clamp(84.0, 175.0);

    let (status_section, footer): (AnyElement, AnyElement) = match status {
        UpdateStatus::Idle => (
            render_idle_card(&current_ver, cfg.last_checked_unix).into_any_element(),
            modal_footer_bar()
                .justify_end()
                .gap(px(8.0))
                .child(modal_secondary_btn(
                    "upd-idle-close",
                    "Close",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .child(modal_primary_btn(
                    "upd-idle-check",
                    if busy { "Checking..." } else { "Check Now" },
                    !busy,
                    cx.listener(|this, _ev, _w, cx| {
                        this.start_update_check(true, cx);
                    }),
                ))
                .into_any_element(),
        ),

        UpdateStatus::Checking => (
            render_checking_card(&repo_label, &channel_label).into_any_element(),
            modal_footer_bar()
                .justify_end()
                .gap(px(8.0))
                .child(modal_secondary_btn(
                    "upd-checking-hide",
                    "Hide",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .into_any_element(),
        ),

        UpdateStatus::UpToDate {
            checked_at,
            current_version,
        } => (
            render_up_to_date_card(&current_version, checked_at).into_any_element(),
            modal_footer_bar()
                .justify_end()
                .gap(px(8.0))
                .child(modal_secondary_btn(
                    "upd-ok-check",
                    if busy { "Checking..." } else { "Check Now" },
                    !busy,
                    cx.listener(|this, _ev, _w, cx| {
                        this.start_update_check(true, cx);
                    }),
                ))
                .child(modal_primary_btn(
                    "upd-ok-close",
                    "Done",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .into_any_element(),
        ),

        UpdateStatus::Available(info) => (
            render_available_section(&current_ver, &info, notes_max_h).into_any_element(),
            modal_footer_bar()
                .justify_between()
                .gap(px(8.0))
                .child(modal_secondary_btn(
                    "upd-avail-skip",
                    "Skip Version",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.skip_available_update(window, cx);
                    }),
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(modal_secondary_btn(
                            "upd-avail-later",
                            "Later",
                            true,
                            cx.listener(|this, _ev, window, cx| {
                                this.close_modal(window, cx);
                            }),
                        ))
                        .child(modal_primary_btn(
                            "upd-avail-download",
                            if busy {
                                "Working..."
                            } else {
                                "Download & Stage"
                            },
                            !busy,
                            cx.listener(|this, _ev, _w, cx| {
                                this.start_update_download(cx);
                            }),
                        )),
                )
                .into_any_element(),
        ),

        UpdateStatus::Downloading { info, progress } => (
            render_downloading_card(&info, &progress).into_any_element(),
            modal_footer_bar()
                .justify_end()
                .child(modal_secondary_btn(
                    "upd-dl-hide",
                    "Hide in Background",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .into_any_element(),
        ),

        UpdateStatus::ReadyToApply { info, staged_path } => (
            render_ready_section(
                &current_ver,
                &info,
                &staged_path,
                armed_on_exit,
                (notes_max_h * 0.72).clamp(72.0, 130.0),
            )
            .into_any_element(),
            modal_footer_bar()
                .justify_end()
                .gap(px(8.0))
                .child(modal_secondary_btn(
                    "upd-ready-later",
                    "Later",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .children((!armed_on_exit).then(|| {
                    modal_secondary_btn(
                        "upd-ready-onexit",
                        "Apply on Exit",
                        true,
                        cx.listener(|this, _ev, _w, cx| {
                            this.apply_staged_update(false, cx);
                        }),
                    )
                }))
                .child(modal_primary_btn(
                    "upd-ready-restart",
                    if armed_on_exit {
                        "Quit Now to Install"
                    } else {
                        "Install & Restart"
                    },
                    true,
                    cx.listener(|this, _ev, _w, cx| {
                        this.apply_staged_update(true, cx);
                    }),
                ))
                .into_any_element(),
        ),

        UpdateStatus::Error {
            message,
            retryable,
            rate_limit_reset_unix,
        } => (
            render_error_card(&message, rate_limit_reset_unix).into_any_element(),
            modal_footer_bar()
                .justify_end()
                .gap(px(8.0))
                .child(modal_secondary_btn(
                    "upd-err-close",
                    "Close",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .child(modal_primary_btn(
                    "upd-err-retry",
                    if busy {
                        "Checking..."
                    } else if retryable {
                        "Retry"
                    } else {
                        "Check Again"
                    },
                    !busy,
                    cx.listener(|this, _ev, _w, cx| {
                        this.start_update_check(true, cx);
                    }),
                ))
                .into_any_element(),
        ),
    };

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        // Scrollable body containing metadata, active state, and preferences (ABOVE footer)
        .child(
            div()
                .id("update-modal-body-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .px(px(16.0))
                .py(px(14.0))
                .flex()
                .flex_col()
                .gap(px(12.0))
                // Compact metadata row
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(16.0))
                        .px(px(12.0))
                        .py(px(8.0))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .rounded(px(4.0))
                        .child(meta_pair("Installed", &format!("v{current_ver}"), t.text_primary))
                        .child(meta_divider())
                        .child(meta_pair(
                            "Source",
                            &end_truncate(&repo_label, 30),
                            t.text_secondary,
                        ))
                        .child(meta_divider())
                        .child(meta_pair("Channel", &channel_label, t.text_secondary)),
                )
                // Active status card (+ release notes when applicable)
                .child(status_section)
                // Unified grouped preferences card with hairline dividers & vector checkboxes
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::MEDIUM)
                                .text_size(px(10.5))
                                .text_color(c(t.text_muted))
                                .child("Preferences"),
                        )
                        .child(
                            div()
                                .bg(c(t.bg_base))
                                .border_1()
                                .border_color(c(t.border_subtle))
                                .rounded(px(4.0))
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .child(pref_row(
                                    "upd-pref-autocheck",
                                    "Auto-check on startup",
                                    "Check GitHub Releases when opening and periodically in background",
                                    auto_check,
                                    false,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.toggle_auto_check_updates(cx);
                                    }),
                                ))
                                .child(pref_row(
                                    "upd-pref-autodownload",
                                    "Auto-download updates",
                                    "Download and verify release packages automatically without interrupting work",
                                    auto_download,
                                    true,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.toggle_auto_download_updates(cx);
                                    }),
                                ))
                                .child(pref_row(
                                    "upd-pref-prerelease",
                                    "Include pre-releases",
                                    "Track alpha, beta, and release-candidate builds",
                                    allow_prereleases,
                                    true,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.toggle_update_prereleases(cx);
                                    }),
                                )),
                        ),
                )
                // Optional skipped-version banner
                .children(skipped_ver.map(|sv| {
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .px(px(12.0))
                        .py(px(7.0))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .rounded(px(4.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .font_family(theme::FONT_UI)
                                        .text_size(px(11.0))
                                        .text_color(c(t.text_muted))
                                        .child("Skipped release:"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .text_color(c(t.text_secondary))
                                        .child(sv),
                                ),
                        )
                        .child(
                            div()
                                .id("upd-clear-skip")
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(c(t.bg_elevated))
                                .border_1()
                                .border_color(c(t.border))
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::MEDIUM)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.clear_skipped_version(cx);
                                    }),
                                )
                                .child("Clear"),
                        )
                })),
        )
        // Pinned action footer at bottom of modal
        .child(footer)
}

fn render_idle_card(current_ver: &str, last_checked_unix: u64) -> impl IntoElement {
    let t = theme::p();
    let checked_str = if last_checked_unix > 0 {
        format!(
            "Last checked {}",
            format_human_timestamp(&format_unix_rfc3339(last_checked_unix))
        )
    } else {
        "No update check has run yet this session.".to_string()
    };

    div()
        .px(px(12.0))
        .py(px(11.0))
        .bg(c(t.bg_base))
        .border_1()
        .border_color(c(t.border_subtle))
        .rounded(px(4.0))
        .flex()
        .flex_col()
        .gap(px(3.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(12.5))
                        .text_color(c(t.text_primary))
                        .child("Void-Reverse"),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(c(t.text_secondary))
                        .child(format!("v{current_ver}")),
                ),
        )
        .child(
            div()
                .font_family(theme::FONT_UI)
                .text_size(px(11.0))
                .text_color(c(t.text_muted))
                .child(checked_str),
        )
}

fn render_checking_card(repo_label: &str, channel: &str) -> impl IntoElement {
    let t = theme::p();
    div()
        .px(px(12.0))
        .py(px(12.0))
        .bg(ca(PRIMARY_CTA_BG, 0x14))
        .border_1()
        .border_color(ca(PRIMARY_CTA_BG, 0x55))
        .rounded(px(4.0))
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(render_spinner_glyph(PRIMARY_CTA_BG, 18.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(12.0))
                        .text_color(c(t.text_primary))
                        .child("Checking for updates..."),
                )
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.0))
                        .text_color(c(t.text_secondary))
                        .child(format!(
                            "Querying GitHub Releases for {repo_label} ({channel} channel)"
                        )),
                ),
        )
}

fn render_up_to_date_card(current_ver: &str, checked_at: u64) -> impl IntoElement {
    let t = theme::p();
    let checked_str = if checked_at > 0 {
        format!(
            "Last checked {}",
            format_human_timestamp(&format_unix_rfc3339(checked_at))
        )
    } else {
        "Checked just now".to_string()
    };

    div()
        .px(px(12.0))
        .py(px(11.0))
        .bg(ca(t.status_ok, 0x14))
        .border_1()
        .border_color(ca(t.status_ok, 0x55))
        .rounded(px(4.0))
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(render_check_circle_badge(t.status_ok))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(12.0))
                        .text_color(c(t.text_primary))
                        .child(format!("Void-Reverse v{current_ver} is up to date")),
                )
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.0))
                        .text_color(c(t.text_secondary))
                        .child(checked_str),
                ),
        )
}

fn render_available_section(
    current_ver: &str,
    info: &ReleaseInfo,
    notes_max_h: f32,
) -> impl IntoElement {
    let t = theme::p();
    let reason_label = match info.reason {
        UpdateReason::NewerVersion => "New version",
        UpdateReason::NewerReleaseDate => "Newer build",
        UpdateReason::DowngradeAllowed => "Downgrade",
    };
    let size_label = info
        .download_size
        .map(format_bytes)
        .unwrap_or_else(|| "Size unknown".to_string());
    let published = if info.published_at.is_empty() {
        "—".to_string()
    } else {
        format_human_timestamp(&info.published_at)
    };
    let delivery = if info.is_delta {
        format!("{} (Delta)", info.backend.label())
    } else {
        info.backend.label().to_string()
    };

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .px(px(12.0))
                .py(px(11.0))
                .bg(ca(PRIMARY_CTA_BG, 0x14))
                .border_1()
                .border_color(ca(PRIMARY_CTA_BG, 0x66))
                .rounded(px(4.0))
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.5))
                                        .text_color(c(t.text_secondary))
                                        .child(format!("v{current_ver}")),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_UI)
                                        .text_size(px(11.5))
                                        .text_color(c(t.text_muted))
                                        .child("\u{2192}"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(12.5))
                                        .text_color(c(t.text_primary))
                                        .child(format!("v{}", info.version)),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .children(info.is_prerelease.then(|| {
                                    status_chip("Pre-release", t.status_warn)
                                }))
                                .child(status_chip(reason_label, PRIMARY_CTA_BG)),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.0))
                        .text_color(c(t.text_secondary))
                        .child(format!(
                            "Tag {}  \u{00B7}  Published {}  \u{00B7}  {}",
                            info.tag_name, published, delivery
                        )),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!(
                                    "{} ({})",
                                    end_truncate(&info.asset_name, 38),
                                    size_label
                                )),
                        )
                        .children(info.sha256.is_some().then(|| {
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::MEDIUM)
                                .text_size(px(10.0))
                                .text_color(c(t.status_ok))
                                .child("SHA-256 checksum")
                        })),
                ),
        )
        .child(render_release_notes_box(&info.release_notes, notes_max_h))
}

fn render_downloading_card(info: &ReleaseInfo, progress: &UpdateProgress) -> impl IntoElement {
    let t = theme::p();
    let pct = progress.percent.clamp(0.0, 100.0);
    let byte_label = match progress.total_bytes {
        Some(tot) if tot > 0 => format!(
            "{} / {}",
            format_bytes(progress.bytes_downloaded),
            format_bytes(tot)
        ),
        _ if progress.bytes_downloaded > 0 => format_bytes(progress.bytes_downloaded),
        _ => String::new(),
    };
    let subtitle = if progress.message.is_empty() {
        format!("Staging v{} ({})...", info.version, info.asset_name)
    } else {
        progress.message.clone()
    };

    div()
        .px(px(12.0))
        .py(px(12.0))
        .bg(c(t.bg_base))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(4.0))
        .flex()
        .flex_col()
        .gap(px(9.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(render_spinner_glyph(PRIMARY_CTA_BG, 13.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(12.0))
                                .text_color(c(t.text_primary))
                                .child(progress.stage.label()),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(11.0))
                        .text_color(c(t.text_primary))
                        .child(format!("{pct:.0}%")),
                ),
        )
        // Responsive 4px rounded progress bar (zero hardcoded track width)
        .child(
            div()
                .w_full()
                .h(px(4.0))
                .rounded(px(999.0))
                .bg(c(t.bg_elevated))
                .overflow_hidden()
                .child(
                    div()
                        .h_full()
                        .rounded(px(999.0))
                        .w(gpui::relative(pct / 100.0))
                        .bg(c(PRIMARY_CTA_BG)),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family(theme::FONT_UI)
                        .text_size(px(10.5))
                        .text_color(c(t.text_secondary))
                        .child(end_truncate(&subtitle, 52)),
                )
                .children((!byte_label.is_empty()).then(|| {
                    div()
                        .flex_shrink_0()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(byte_label)
                })),
        )
}

fn render_ready_section(
    current_ver: &str,
    info: &ReleaseInfo,
    staged_path: &std::path::Path,
    armed_on_exit: bool,
    notes_max_h: f32,
) -> impl IntoElement {
    let t = theme::p();
    let badge_col = if armed_on_exit {
        PRIMARY_CTA_BG
    } else {
        t.status_ok
    };
    let headline = if armed_on_exit {
        format!("Update v{} armed for exit", info.version)
    } else {
        format!("Update v{current_ver} \u{2192} v{} ready to install", info.version)
    };
    let subline = if armed_on_exit {
        "Will extract and apply automatically when you close Void-Reverse.".to_string()
    } else {
        "Verified and staged. Restart to apply immediately or apply on exit.".to_string()
    };
    let staged_display = middle_truncate(&staged_path.display().to_string(), 54);

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .px(px(12.0))
                .py(px(11.0))
                .bg(ca(badge_col, 0x14))
                .border_1()
                .border_color(ca(badge_col, 0x55))
                .rounded(px(4.0))
                .flex()
                .items_start()
                .gap(px(12.0))
                .child(div().pt(px(1.0)).child(render_check_circle_badge(badge_col)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(12.0))
                                .text_color(c(t.text_primary))
                                .child(headline),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(11.0))
                                .text_color(c(t.text_secondary))
                                .child(subline),
                        )
                        .child(
                            div()
                                .pt(px(2.0))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(format!("Staged: {staged_display}")),
                        ),
                ),
        )
        .children(
            (!info.release_notes.trim().is_empty())
                .then(|| render_release_notes_box(&info.release_notes, notes_max_h)),
        )
}

fn render_error_card(message: &str, rate_limit_reset_unix: Option<u64>) -> impl IntoElement {
    let t = theme::p();
    let rate_hint = rate_limit_reset_unix.map(|ts| {
        format!(
            "GitHub API rate limit resets at {}. Set GITHUB_TOKEN or VOID_REVERSE_GITHUB_TOKEN to raise quota.",
            format_human_timestamp(&format_unix_rfc3339(ts))
        )
    });

    div()
        .px(px(12.0))
        .py(px(11.0))
        .bg(ca(t.status_err, 0x16))
        .border_1()
        .border_color(ca(t.status_err, 0x66))
        .border_l_2()
        .rounded(px(4.0))
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(
            div()
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::SEMIBOLD)
                .text_size(px(11.0))
                .text_color(c(t.status_err))
                .child("Update Check Failed"),
        )
        .child(
            div()
                .font_family(theme::FONT_UI)
                .text_size(px(11.5))
                .text_color(c(t.text_primary))
                .child(strip_inline_backticks(message)),
        )
        .children(rate_hint.map(|hint| {
            div()
                .pt(px(2.0))
                .font_family(theme::FONT_UI)
                .text_size(px(10.5))
                .text_color(c(t.status_warn))
                .child(hint)
        }))
}

fn render_release_notes_box(notes: &str, max_height: f32) -> impl IntoElement {
    let t = theme::p();
    let trimmed = notes.trim();
    let raw_lines: Vec<String> = if trimmed.is_empty() {
        vec!["No release notes provided for this release.".to_string()]
    } else {
        trimmed.lines().take(120).map(str::to_string).collect()
    };

    div()
        .flex()
        .flex_col()
        .gap(px(5.0))
        .child(
            div()
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(10.5))
                .text_color(c(t.text_muted))
                .child("Release Notes"),
        )
        .child(
            div()
                .id("update-notes-scroll")
                .max_h(px(max_height))
                .overflow_y_scroll()
                .px(px(11.0))
                .py(px(9.0))
                .bg(c(t.bg_base))
                .border_1()
                .border_color(c(t.border_subtle))
                .rounded(px(4.0))
                .flex()
                .flex_col()
                .gap(px(3.0))
                .children(raw_lines.into_iter().map(|line| {
                    let s = line.trim();
                    if s.is_empty() {
                        return div().h(px(4.0)).into_any_element();
                    }
                    if s.starts_with('#') {
                        let heading = strip_inline_backticks(s.trim_start_matches('#').trim());
                        return div()
                            .pt(px(2.0))
                            .font_family(theme::FONT_UI)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(11.5))
                            .text_color(c(t.text_primary))
                            .child(heading)
                            .into_any_element();
                    }
                    if let Some(item) = s.strip_prefix("- ").or_else(|| s.strip_prefix("* ")) {
                        return div()
                            .flex()
                            .items_start()
                            .gap(px(6.0))
                            .pl(px(2.0))
                            .child(
                                div()
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(11.0))
                                    .text_color(c(t.text_muted))
                                    .child("\u{2022}"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(11.0))
                                    .text_color(c(t.text_secondary))
                                    .child(strip_inline_backticks(item)),
                            )
                            .into_any_element();
                    }
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.0))
                        .text_color(c(t.text_secondary))
                        .child(strip_inline_backticks(s))
                        .into_any_element()
                })),
        )
}

fn pref_row(
    id: &'static str,
    label: &'static str,
    description: &'static str,
    checked: bool,
    top_divider: bool,
    on_click: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    div()
        .id(id)
        .min_h(px(36.0))
        .px(px(12.0))
        .py(px(7.0))
        .when(top_divider, |d| {
            d.border_t_1().border_color(c(t.border_subtle))
        })
        .flex()
        .items_center()
        .gap(px(10.0))
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(render_vector_checkbox(checked))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(1.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(11.5))
                        .text_color(if checked {
                            c(t.text_primary)
                        } else {
                            c(t.text_secondary)
                        })
                        .child(label),
                )
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(description),
                ),
        )
}

fn meta_pair(label: &'static str, value: &str, val_color: u32) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .child(
            div()
                .font_family(theme::FONT_UI)
                .text_size(px(10.5))
                .text_color(c(t.text_muted))
                .child(label),
        )
        .child(
            div()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .text_color(c(val_color))
                .whitespace_nowrap()
                .child(value.to_string()),
        )
}

fn meta_divider() -> impl IntoElement {
    div()
        .w(px(1.0))
        .h(px(12.0))
        .bg(c(theme::p().border_subtle))
}

fn status_chip(text: &str, color_hex: u32) -> impl IntoElement {
    div()
        .px(px(6.0))
        .py(px(1.5))
        .rounded(px(4.0))
        .bg(ca(color_hex, 0x20))
        .border_1()
        .border_color(ca(color_hex, 0x60))
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(9.5))
        .text_color(c(color_hex))
        .whitespace_nowrap()
        .child(text.to_string())
}

fn render_check_circle_badge(color_hex: u32) -> impl IntoElement {
    div()
        .w(px(26.0))
        .h(px(26.0))
        .flex_shrink_0()
        .rounded(px(999.0))
        .bg(ca(color_hex, 0x22))
        .border_1()
        .border_color(ca(color_hex, 0x66))
        .flex()
        .items_center()
        .justify_center()
        .child(render_check_glyph(color_hex, 12.0, 1.8))
}

fn format_human_timestamp(rfc3339: &str) -> String {
    if let Some((date, rest)) = rfc3339.split_once('T') {
        let time = rest.trim_end_matches('Z');
        let hm = if time.len() >= 5 { &time[..5] } else { time };
        format!("{date} {hm} UTC")
    } else {
        rfc3339.to_string()
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
