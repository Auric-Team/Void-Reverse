use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::updater::{
    ReleaseInfo, UpdateReason, UpdateStatus, format_unix_rfc3339,
};

const PROGRESS_BAR_TRACK_WIDTH: f32 = 528.0;

pub fn render_update_modal(
    ws: &VoidWorkspace,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let cfg = &ws.state.updater_config;
    let backend = ws.state.update_backend;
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

    let state_body: gpui::AnyElement = match status {
        UpdateStatus::Idle => render_idle_panel(&current_ver, cfg.last_checked_unix, busy, cx)
            .into_any_element(),
        UpdateStatus::Checking => render_checking_panel(&repo_label, &channel_label, cx)
            .into_any_element(),
        UpdateStatus::UpToDate {
            checked_at,
            current_version,
        } => render_up_to_date_panel(&current_version, checked_at, busy, cx).into_any_element(),
        UpdateStatus::Available(info) => {
            render_available_panel(&current_ver, &info, busy, cx).into_any_element()
        }
        UpdateStatus::Downloading { info, progress } => {
            render_downloading_panel(&info, &progress, cx).into_any_element()
        }
        UpdateStatus::ReadyToApply { info, staged_path } => {
            render_ready_panel(&current_ver, &info, &staged_path, armed_on_exit, cx)
                .into_any_element()
        }
        UpdateStatus::Error {
            message,
            retryable,
            rate_limit_reset_unix,
        } => render_error_panel(&message, retryable, rate_limit_reset_unix, busy, cx)
            .into_any_element(),
    };

    let skipped_ver = cfg.skipped_version.clone();
    let auto_check = cfg.auto_check_on_startup;
    let auto_download = cfg.auto_download;
    let allow_prereleases = cfg.allow_prereleases;

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        // Metadata strip: current version, repository/channel, detected delivery backend
        .child(
            div()
                .px(px(10.0))
                .py(px(7.0))
                .bg(c(t.bg_base))
                .border_1()
                .border_color(c(t.border_subtle))
                .rounded(px(2.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .min_w_0()
                        .child(meta_kv("INSTALLED", &format!("v{current_ver}"), t.text_primary))
                        .child(meta_kv("SOURCE", &repo_label, t.text_secondary))
                        .child(meta_kv("CHANNEL", &channel_label, t.text_secondary)),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(2.0))
                        .bg(c(t.bg_elevated))
                        .border_1()
                        .border_color(c(t.border))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.accent))
                        .child(backend.label()),
                ),
        )
        // Active update state panel
        .child(state_body)
        // Compact persistent preferences strip
        .child(
            div()
                .pt(px(8.0))
                .border_t_1()
                .border_color(c(t.border_subtle))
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
                                .child(pref_toggle(
                                    "upd-pref-autocheck",
                                    "Auto-check on startup",
                                    auto_check,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.toggle_auto_check_updates(cx);
                                    }),
                                ))
                                .child(pref_toggle(
                                    "upd-pref-autodownload",
                                    "Auto-download",
                                    auto_download,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.toggle_auto_download_updates(cx);
                                    }),
                                ))
                                .child(pref_toggle(
                                    "upd-pref-prerelease",
                                    "Include pre-releases",
                                    allow_prereleases,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.toggle_update_prereleases(cx);
                                    }),
                                )),
                        ),
                )
                .children(skipped_ver.map(|sv| {
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(8.0))
                        .py(px(4.0))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .rounded(px(2.0))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!("Skipped release: {sv}")),
                        )
                        .child(
                            div()
                                .id("upd-clear-skip")
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(px(2.0))
                                .bg(c(t.bg_elevated))
                                .border_1()
                                .border_color(c(t.border))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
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
}

fn render_idle_panel(
    current_ver: &str,
    last_checked_unix: u64,
    busy: bool,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let checked_str = if last_checked_unix > 0 {
        format!("Last checked: {}", format_unix_rfc3339(last_checked_unix))
    } else {
        "No update check has completed yet.".to_string()
    };

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .p(px(10.0))
                .bg(c(t.bg_base))
                .border_1()
                .border_color(c(t.border_subtle))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(c(t.text_primary))
                        .child(format!("Void-Reverse v{current_ver}")),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(checked_str),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(6.0))
                .child(secondary_btn(
                    "upd-idle-close",
                    "Close (Esc)",
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .child(primary_btn(
                    "upd-idle-check",
                    if busy { "Checking..." } else { "Check Now" },
                    !busy,
                    cx.listener(|this, _ev, _w, cx| {
                        this.start_update_check(true, cx);
                    }),
                )),
        )
}

fn render_checking_panel(
    repo_label: &str,
    channel: &str,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .p(px(12.0))
                .bg(ca(t.accent, 0x14))
                .border_1()
                .border_color(c(t.accent))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.accent))
                        .child("CHECKING FOR UPDATES"),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(c(t.text_primary))
                        .child(format!(
                            "Querying GitHub Releases for {repo_label} (channel: {channel})..."
                        )),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .child(secondary_btn(
                    "upd-checking-hide",
                    "Hide (Esc)",
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                )),
        )
}

fn render_up_to_date_panel(
    current_ver: &str,
    checked_at: u64,
    busy: bool,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let checked_str = if checked_at > 0 {
        format!("Last checked: {}", format_unix_rfc3339(checked_at))
    } else {
        "Checked just now".to_string()
    };

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .p(px(10.0))
                .bg(ca(t.status_ok, 0x16))
                .border_1()
                .border_color(c(t.status_ok))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.status_ok))
                        .child("UP TO DATE"),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(c(t.text_primary))
                        .child(format!(
                            "Void-Reverse v{current_ver} is the latest available release."
                        )),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_secondary))
                        .child(checked_str),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(6.0))
                .child(secondary_btn(
                    "upd-ok-check",
                    if busy { "Checking..." } else { "Check Now" },
                    cx.listener(|this, _ev, _w, cx| {
                        this.start_update_check(true, cx);
                    }),
                ))
                .child(primary_btn(
                    "upd-ok-close",
                    "Close (Esc)",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                )),
        )
}

fn render_available_panel(
    current_ver: &str,
    info: &ReleaseInfo,
    busy: bool,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let reason_label = match info.reason {
        UpdateReason::NewerVersion => "Newer Version",
        UpdateReason::NewerReleaseDate => "Newer Release Date",
        UpdateReason::DowngradeAllowed => "Downgrade",
    };
    let size_label = info
        .download_size
        .map(format_bytes)
        .unwrap_or_else(|| "Unknown size".to_string());
    let published = if info.published_at.is_empty() {
        "-".to_string()
    } else {
        info.published_at.clone()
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
        // Update headline card
        .child(
            div()
                .p(px(10.0))
                .bg(ca(t.accent, 0x14))
                .border_1()
                .border_color(c(t.accent))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(12.0))
                                .text_color(c(t.text_primary))
                                .child(format!("v{current_ver}  ->  v{}", info.version)),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .children(info.is_prerelease.then(|| {
                                    badge("PRE-RELEASE", t.status_warn, ca(t.status_warn, 0x18))
                                }))
                                .child(badge(reason_label, t.accent, ca(t.accent, 0x18))),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_secondary))
                        .child(format!(
                            "Tag: {}  |  Published: {}  |  {}",
                            info.tag_name, published, delivery
                        )),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(format!(
                            "Asset: {} ({}){}",
                            info.asset_name,
                            size_label,
                            if info.sha256.is_some() {
                                "  |  SHA-256 verified"
                            } else {
                                ""
                            }
                        )),
                ),
        )
        // Release notes viewer
        .child(render_release_notes_box(&info.release_notes, 190.0))
        // Footer buttons
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(secondary_btn(
                    "upd-avail-skip",
                    "Skip Version",
                    cx.listener(|this, _ev, window, cx| {
                        this.skip_available_update(window, cx);
                    }),
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(secondary_btn(
                            "upd-avail-later",
                            "Later",
                            cx.listener(|this, _ev, window, cx| {
                                this.close_modal(window, cx);
                            }),
                        ))
                        .child(primary_btn(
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
                ),
        )
}

fn render_downloading_panel(
    info: &ReleaseInfo,
    progress: &void_reverse::updater::UpdateProgress,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let pct = progress.percent.clamp(0.0, 100.0);
    let fill_w = (PROGRESS_BAR_TRACK_WIDTH * (pct / 100.0)).clamp(0.0, PROGRESS_BAR_TRACK_WIDTH);
    let byte_label = match progress.total_bytes {
        Some(tot) if tot > 0 => format!(
            "{} / {}",
            format_bytes(progress.bytes_downloaded),
            format_bytes(tot)
        ),
        _ if progress.bytes_downloaded > 0 => format_bytes(progress.bytes_downloaded),
        _ => String::new(),
    };

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .p(px(10.0))
                .bg(c(t.bg_surface))
                .border_1()
                .border_color(c(t.border))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.accent))
                                .child(progress.stage.label().to_ascii_uppercase()),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(t.text_primary))
                                .child(format!("{pct:.0}%")),
                        ),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(4.0))
                        .bg(c(t.bg_base))
                        .overflow_hidden()
                        .child(div().h_full().w(px(fill_w)).bg(c(t.accent))),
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
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .child(if progress.message.is_empty() {
                                    format!("Staging v{} ({})...", info.version, info.asset_name)
                                } else {
                                    progress.message.clone()
                                }),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(byte_label),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .child(secondary_btn(
                    "upd-dl-hide",
                    "Hide in Background (Esc)",
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                )),
        )
}

fn render_ready_panel(
    current_ver: &str,
    info: &ReleaseInfo,
    staged_path: &std::path::Path,
    armed_on_exit: bool,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let header_tag = if armed_on_exit {
        "ARMED FOR EXIT"
    } else {
        "READY TO INSTALL"
    };
    let headline = if armed_on_exit {
        format!(
            "Update v{} is armed and will install automatically when Void-Reverse exits.",
            info.version
        )
    } else {
        format!(
            "Update v{current_ver} -> v{} verified and staged. Ready to install.",
            info.version
        )
    };

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .p(px(10.0))
                .bg(ca(t.status_ok, 0x16))
                .border_1()
                .border_color(c(t.status_ok))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.status_ok))
                                .child(header_tag),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(info.backend.label()),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(c(t.text_primary))
                        .child(headline),
                )
                .child(
                    div()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child(format!("Staged: {}", staged_path.display())),
                ),
        )
        .children(
            (!info.release_notes.trim().is_empty())
                .then(|| render_release_notes_box(&info.release_notes, 130.0)),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(6.0))
                .child(secondary_btn(
                    "upd-ready-later",
                    "Later",
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .children((!armed_on_exit).then(|| {
                    secondary_btn(
                        "upd-ready-onexit",
                        "Apply on Exit",
                        cx.listener(|this, _ev, _w, cx| {
                            this.apply_staged_update(false, cx);
                        }),
                    )
                }))
                .child(primary_btn(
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
                )),
        )
}

fn render_error_panel(
    message: &str,
    retryable: bool,
    rate_limit_reset_unix: Option<u64>,
    busy: bool,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let rate_hint = rate_limit_reset_unix.map(|ts| {
        format!(
            "GitHub API rate limit resets at {}. Set GITHUB_TOKEN or VOID_REVERSE_GITHUB_TOKEN to increase quota.",
            format_unix_rfc3339(ts)
        )
    });

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .p(px(10.0))
                .bg(ca(t.status_err, 0x18))
                .border_1()
                .border_color(c(t.status_err))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.status_err))
                        .child("UPDATE ERROR"),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(c(t.text_primary))
                        .child(message.to_string()),
                )
                .children(rate_hint.map(|hint| {
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.status_warn))
                        .child(hint)
                })),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(6.0))
                .child(secondary_btn(
                    "upd-err-close",
                    "Close (Esc)",
                    cx.listener(|this, _ev, window, cx| {
                        this.close_modal(window, cx);
                    }),
                ))
                .child(primary_btn(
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
                )),
        )
}

fn render_release_notes_box(notes: &str, max_height: f32) -> impl IntoElement {
    let t = theme::p();
    let trimmed = notes.trim();
    let lines: Vec<String> = if trimmed.is_empty() {
        vec!["No release notes provided for this release.".to_string()]
    } else {
        trimmed.lines().take(120).map(str::to_string).collect()
    };

    div()
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(
            div()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_muted))
                .child("RELEASE NOTES"),
        )
        .child(
            div()
                .id("update-notes-scroll")
                .max_h(px(max_height))
                .overflow_y_scroll()
                .p(px(9.0))
                .bg(c(t.bg_base))
                .border_1()
                .border_color(c(t.border_subtle))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(2.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .children(lines.into_iter().map(|line| {
                    div()
                        .text_color(if line.starts_with('#') {
                            c(t.text_primary)
                        } else {
                            c(t.text_secondary)
                        })
                        .child(if line.is_empty() { " ".to_string() } else { line })
                })),
        )
}

fn meta_kv(label: &'static str, value: &str, val_color: u32) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex()
        .items_center()
        .gap(px(4.0))
        .font_family(theme::FONT_MONO)
        .text_size(px(10.0))
        .child(div().text_color(c(t.text_muted)).child(label))
        .child(div().text_color(c(val_color)).child(value.to_string()))
}

fn badge(text: &str, fg: u32, bg_col: gpui::Rgba) -> impl IntoElement {
    div()
        .px(px(5.0))
        .py(px(1.5))
        .rounded(px(2.0))
        .bg(bg_col)
        .border_1()
        .border_color(c(fg))
        .font_family(theme::FONT_MONO)
        .text_size(px(9.0))
        .text_color(c(fg))
        .child(text.to_string())
}

fn pref_toggle(
    id: &'static str,
    label: &'static str,
    checked: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    div()
        .id(id)
        .px(px(7.0))
        .py(px(3.5))
        .rounded(px(2.0))
        .bg(if checked { c(t.bg_elevated) } else { c(t.bg_base) })
        .border_1()
        .border_color(if checked { c(t.border_active) } else { c(t.border_subtle) })
        .flex()
        .items_center()
        .gap(px(5.0))
        .font_family(theme::FONT_MONO)
        .text_size(px(10.0))
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(
            div()
                .text_color(if checked { c(t.accent) } else { c(t.text_muted) })
                .child(if checked { "[x]" } else { "[ ]" }),
        )
        .child(
            div()
                .text_color(if checked {
                    c(t.text_primary)
                } else {
                    c(t.text_secondary)
                })
                .child(label),
        )
}

fn secondary_btn(
    id: &'static str,
    label: &'static str,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    div()
        .id(id)
        .px(px(10.0))
        .py(px(4.5))
        .rounded(px(2.0))
        .bg(c(t.bg_elevated))
        .border_1()
        .border_color(c(t.border))
        .font_family(theme::FONT_MONO)
        .text_size(px(10.5))
        .text_color(c(t.text_secondary))
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}

fn primary_btn(
    id: &'static str,
    label: &'static str,
    enabled: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    let base = div()
        .id(id)
        .px(px(12.0))
        .py(px(4.5))
        .rounded(px(2.0))
        .bg(if enabled {
            c(t.accent_dim)
        } else {
            c(t.bg_elevated)
        })
        .border_1()
        .border_color(if enabled { c(t.accent) } else { c(t.border) })
        .font_family(theme::FONT_MONO)
        .text_size(px(10.5))
        .text_color(if enabled {
            c(t.accent)
        } else {
            c(t.text_muted)
        })
        .child(label);

    if enabled {
        base.cursor_pointer()
            .hover(|s| s.bg(c(t.bg_hover)))
            .on_mouse_down(MouseButton::Left, on_click)
    } else {
        base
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
