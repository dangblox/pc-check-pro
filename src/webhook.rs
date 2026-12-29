use crate::models::{
    AppConfig, DeepScanResult, MacroSpamAlert, MouseAuditReport, ProcessInfo, ScanSnapshot,
    Severity, WebhookHealthState, WebhookLogEntry, WebhookStatus,
};
use crate::win_api::{get_computer_and_user, set_thread_low_priority, to_wide_null};
use chrono::Local;
use crossbeam_channel::{Receiver, Sender};
use serde_json::{json, Value};
use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Networking::WinHttp::{
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
    WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE,
    WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

const MAX_LOGS: usize = 80;

pub enum WebhookCommand {
    UpdateConfig(AppConfig),
    CheckNow,
    SendTest,
    NotifyProcessesOpened(Vec<ProcessInfo>),
    NotifyProcessesClosed(Vec<ProcessInfo>),
    NotifyThreat(ProcessInfo),
    NotifyDeepScan(DeepScanResult),
    NotifyMouseAlert(MouseAuditReport),
    NotifyMacroSpam(MacroSpamAlert),
    NotifySession {
        started: bool,
        is_admin: bool,
        game: Option<String>,
    },
    SendFullReport {
        snapshot: ScanSnapshot,
        deep: Option<DeepScanResult>,
        mouse: Option<MouseAuditReport>,
    },
    Shutdown {
        send_close_notice: bool,
        is_admin: bool,
    },
}

pub struct WebhookController {
    tx: Sender<WebhookCommand>,
    pub status: Arc<Mutex<WebhookStatus>>,
    pub logs: Arc<Mutex<Vec<WebhookLogEntry>>>,
}

impl WebhookController {
    pub fn spawn(initial_config: AppConfig) -> Self {
        let (tx, rx) = crossbeam_channel::bounded::<WebhookCommand>(256);
        let status = Arc::new(Mutex::new(WebhookStatus::default()));
        let logs = Arc::new(Mutex::new(Vec::new()));

        let status_bg = Arc::clone(&status);
        let logs_bg = Arc::clone(&logs);

        thread::Builder::new()
            .name("discord-webhook-worker".to_string())
            .spawn(move || {
                set_thread_low_priority();
                worker_loop(initial_config, rx, status_bg, logs_bg);
            })
            .expect("Failed to spawn webhook worker");

        Self { tx, status, logs }
    }

    pub fn send(&self, cmd: WebhookCommand) {
        let _ = self.tx.try_send(cmd);
    }

    pub fn sender(&self) -> Sender<WebhookCommand> {
        self.tx.clone()
    }

    pub fn get_status(&self) -> WebhookStatus {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn get_logs(&self) -> Vec<WebhookLogEntry> {
        self.logs.lock().map(|l| l.clone()).unwrap_or_default()
    }

    pub fn clear_logs(&self) {
        if let Ok(mut l) = self.logs.lock() {
            l.clear();
        }
    }
}

fn worker_loop(
    mut cfg: AppConfig,
    rx: Receiver<WebhookCommand>,
    status: Arc<Mutex<WebhookStatus>>,
    logs: Arc<Mutex<Vec<WebhookLogEntry>>>,
) {
    let mut last_health_check = Instant::now() - Duration::from_secs(999);
    let mut pending_debounce_check: Option<Instant> = None;

    // Initial check on startup if URL is already configured
    if !cfg.webhook_url.trim().is_empty() {
        run_health_check(&cfg.webhook_url, &status, &logs, false);
        last_health_check = Instant::now();
    }

    loop {
        let wait_ms = if pending_debounce_check.is_some() {
            250
        } else {
            1000
        };

        match rx.recv_timeout(Duration::from_millis(wait_ms)) {
            Ok(cmd) => match cmd {
                WebhookCommand::UpdateConfig(new_cfg) => {
                    let url_changed = new_cfg.webhook_url.trim() != cfg.webhook_url.trim();
                    cfg = new_cfg;
                    if cfg.webhook_url.trim().is_empty() {
                        pending_debounce_check = None;
                        if let Ok(mut st) = status.lock() {
                            st.state = WebhookHealthState::Unconfigured;
                            st.webhook_name.clear();
                            st.channel_id.clear();
                            st.message = "Chưa dán link Discord Webhook.".to_string();
                        }
                    } else if url_changed {
                        if let Ok(mut st) = status.lock() {
                            st.state = WebhookHealthState::Checking;
                            st.message = "Đang kiểm tra kết nối Webhook...".to_string();
                        }
                        // Debounce 500ms while user pastes/edits URL
                        pending_debounce_check = Some(Instant::now() + Duration::from_millis(500));
                    }
                }
                WebhookCommand::CheckNow => {
                    pending_debounce_check = None;
                    run_health_check(&cfg.webhook_url, &status, &logs, true);
                    last_health_check = Instant::now();
                }
                WebhookCommand::SendTest => {
                    let payload = build_test_embed(&cfg);
                    send_discord_payload(&cfg, "Test Kết Nối", "Gửi tin nhắn thử nghiệm", &payload, &status, &logs);
                }
                WebhookCommand::NotifyProcessesOpened(procs) => {
                    if cfg.webhook_enabled && !procs.is_empty() && !cfg.webhook_url.is_empty() {
                        let payload = build_opened_apps_embed(&cfg, &procs);
                        let summary = format!(
                            "Mở {} app mới: {}",
                            procs.len(),
                            procs
                                .iter()
                                .take(3)
                                .map(|p| p.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        send_discord_payload(&cfg, "Mở App Mới", &summary, &payload, &status, &logs);
                    }
                }
                WebhookCommand::NotifyProcessesClosed(procs) => {
                    if cfg.webhook_enabled && cfg.notify_app_closed && !procs.is_empty() && !cfg.webhook_url.is_empty() {
                        let payload = build_closed_apps_embed(&cfg, &procs);
                        let summary = format!(
                            "Đóng {} app: {}",
                            procs.len(),
                            procs
                                .iter()
                                .take(3)
                                .map(|p| p.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        send_discord_payload(&cfg, "Đóng App", &summary, &payload, &status, &logs);
                    }
                }
                WebhookCommand::NotifyThreat(proc_info) => {
                    if cfg.webhook_enabled && cfg.notify_high_risk_threats && !cfg.webhook_url.is_empty() {
                        let payload = build_threat_embed(&cfg, &proc_info);
                        let summary = format!(
                            "Cảnh báo {} (PID {} | Score {}/100)",
                            proc_info.name, proc_info.pid, proc_info.risk_score
                        );
                        send_discord_payload(&cfg, "Cảnh Báo Nguy Hiểm", &summary, &payload, &status, &logs);
                    }
                }
                WebhookCommand::NotifyDeepScan(deep) => {
                    if cfg.webhook_enabled && cfg.notify_deep_scan_findings && !cfg.webhook_url.is_empty() {
                        if !deep.handle_threats.is_empty()
                            || !deep.suspicious_drivers.is_empty()
                            || !deep.process_findings.is_empty()
                            || deep.system_integrity.test_signing_enabled
                            || deep.system_integrity.debug_mode_enabled
                        {
                            let payload = build_deep_scan_embed(&cfg, &deep);
                            let summary = format!(
                                "Quét sâu: {} handle, {} driver, {} PE/RAM",
                                deep.handle_threats.len(),
                                deep.suspicious_drivers.len(),
                                deep.process_findings.len()
                            );
                            send_discord_payload(&cfg, "Cảnh Báo Quét Sâu", &summary, &payload, &status, &logs);
                        }
                    }
                }
                WebhookCommand::NotifyMouseAlert(mouse) => {
                    if cfg.webhook_enabled && cfg.notify_high_risk_threats && !cfg.webhook_url.is_empty() {
                        let payload = build_mouse_alert_embed(&cfg, &mouse);
                        let summary = format!(
                            "Chuột/Macro: {} app, {} driver ảo, {} chuột lạ",
                            mouse.running_mouse_apps.len(),
                            mouse.virtual_input_drivers.len(),
                            mouse.total_virtual_or_spoof_mice
                        );
                        send_discord_payload(&cfg, "Cảnh Báo Chuột/Macro", &summary, &payload, &status, &logs);
                    }
                }
                WebhookCommand::NotifyMacroSpam(alert) => {
                    if cfg.webhook_enabled && cfg.notify_high_risk_threats && !cfg.webhook_url.is_empty() {
                        let payload = build_macro_spam_embed(&cfg, &alert);
                        let summary = format!(
                            "Macro Spam {}: {:.1}/s (±{:.1}ms) — {}",
                            alert.key_name,
                            alert.peak_rate_per_sec,
                            alert.stddev_ms,
                            alert.trigger_kind.label_vi()
                        );
                        send_discord_payload(&cfg, "Phát Hiện Macro Spam", &summary, &payload, &status, &logs);
                    }
                }
                WebhookCommand::NotifySession {
                    started,
                    is_admin,
                    game,
                } => {
                    if cfg.webhook_enabled && cfg.notify_session_events && !cfg.webhook_url.is_empty() {
                        let payload = build_session_embed(&cfg, started, is_admin, game.as_deref());
                        let ev = if started { "Mở PC Check" } else { "Đóng PC Check" };
                        send_discord_payload(&cfg, ev, ev, &payload, &status, &logs);
                    }
                }
                WebhookCommand::SendFullReport { snapshot, deep, mouse } => {
                    if !cfg.webhook_url.is_empty() {
                        let payload = build_full_report_embed(&cfg, &snapshot, deep.as_ref(), mouse.as_ref());
                        send_discord_payload(
                            &cfg,
                            "Báo Cáo Tổng Hợp",
                            "Gửi báo cáo PC Check đầy đủ",
                            &payload,
                            &status,
                            &logs,
                        );
                    }
                }
                WebhookCommand::Shutdown {
                    send_close_notice,
                    is_admin,
                } => {
                    if send_close_notice
                        && cfg.webhook_enabled
                        && cfg.notify_session_events
                        && !cfg.webhook_url.is_empty()
                    {
                        let payload = build_session_embed(&cfg, false, is_admin, None);
                        send_discord_payload(
                            &cfg,
                            "Đóng PC Check",
                            "Người dùng đã tắt PC Check Pro",
                            &payload,
                            &status,
                            &logs,
                        );
                    }
                    break;
                }
            },
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }

        // Handle debounced URL edit check
        if let Some(due) = pending_debounce_check {
            if Instant::now() >= due {
                pending_debounce_check = None;
                run_health_check(&cfg.webhook_url, &status, &logs, true);
                last_health_check = Instant::now();
            }
        }

        // Continuous periodic Webhook Health Check (non-spammy HTTP GET!)
        let interval = Duration::from_secs(cfg.webhook_check_interval_secs.clamp(5, 300));
        if !cfg.webhook_url.trim().is_empty() && last_health_check.elapsed() >= interval {
            run_health_check(&cfg.webhook_url, &status, &logs, false);
            last_health_check = Instant::now();
        }
    }
}

/// Validates URL format and performs an HTTP GET to verify the Discord Webhook is alive
pub fn check_webhook_once(url: &str) -> WebhookStatus {
    let mut st = WebhookStatus::default();
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return st;
    }

    let Some(parsed) = parse_https_url(trimmed) else {
        st.state = WebhookHealthState::InvalidUrl;
        st.last_checked = now_hms();
        st.message = "URL không hợp lệ! Hãy dán link dạng https://discord.com/api/webhooks/..."
            .to_string();
        return st;
    };

    if !is_discord_webhook_path(&parsed.host, &parsed.path) {
        st.state = WebhookHealthState::InvalidUrl;
        st.last_checked = now_hms();
        st.message =
            "Link không đúng định dạng Discord Webhook (/api/webhooks/<id>/<token>).".to_string();
        return st;
    }

    let started = Instant::now();
    match winhttp_request("GET", &parsed, None) {
        Ok((code, body)) => {
            let latency = started.elapsed().as_millis() as u64;
            st.latency_ms = latency;
            st.last_http_code = code;
            st.last_checked = now_hms();

            match code {
                200 => {
                    st.state = WebhookHealthState::Online;
                    if let Ok(val) = serde_json::from_str::<Value>(&body) {
                        st.webhook_name = val
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Discord Webhook")
                            .to_string();
                        st.channel_id = val
                            .get("channel_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                    }
                    st.message = format!(
                        "Hoạt động tốt ({}) — Ping {} ms",
                        if st.webhook_name.is_empty() {
                            "OK"
                        } else {
                            &st.webhook_name
                        },
                        latency
                    );
                }
                404 => {
                    st.state = WebhookHealthState::Error;
                    st.message = "Lỗi 404: Webhook không tồn tại hoặc đã bị xóa!".to_string();
                }
                401 | 403 => {
                    st.state = WebhookHealthState::Error;
                    st.message = format!("Lỗi {}: Token Webhook sai hoặc không có quyền!", code);
                }
                429 => {
                    st.state = WebhookHealthState::Online;
                    st.message = "Webhook còn sống nhưng đang tạm bị Rate-Limit (429).".to_string();
                }
                _ => {
                    st.state = WebhookHealthState::Error;
                    st.message = format!("Discord trả về mã HTTP {}", code);
                }
            }
        }
        Err(e) => {
            st.state = WebhookHealthState::Error;
            st.last_checked = now_hms();
            st.message = format!("Lỗi kết nối mạng: {}", e);
        }
    }

    st
}

fn run_health_check(
    url: &str,
    status: &Arc<Mutex<WebhookStatus>>,
    logs: &Arc<Mutex<Vec<WebhookLogEntry>>>,
    log_entry: bool,
) {
    if let Ok(mut st) = status.lock() {
        if st.state == WebhookHealthState::Unconfigured && !url.trim().is_empty() {
            st.state = WebhookHealthState::Checking;
        }
    }

    let fresh = check_webhook_once(url);
    let was_online = status
        .lock()
        .map(|s| s.state == WebhookHealthState::Online)
        .unwrap_or(false);

    if let Ok(mut st) = status.lock() {
        let prev_sent = st.total_sent;
        let prev_failed = st.total_failed;
        let prev_fails = st.consecutive_failures;
        *st = fresh.clone();
        st.total_sent = prev_sent;
        st.total_failed = prev_failed;
        if fresh.state == WebhookHealthState::Online {
            st.consecutive_failures = 0;
        } else {
            st.consecutive_failures = prev_fails + 1;
        }
    }

    // Log manual check or state transitions (Online <-> Error)
    let state_changed = (fresh.state == WebhookHealthState::Online) != was_online;
    if log_entry || state_changed {
        push_log(
            logs,
            WebhookLogEntry {
                timestamp: now_hms(),
                event_type: "Health Check".to_string(),
                summary: fresh.message.clone(),
                success: fresh.state == WebhookHealthState::Online,
                http_code: fresh.last_http_code,
                detail: if fresh.webhook_name.is_empty() {
                    String::new()
                } else {
                    format!("Bot: {} | {} ms", fresh.webhook_name, fresh.latency_ms)
                },
            },
        );
    }
}

fn send_discord_payload(
    cfg: &AppConfig,
    event_type: &str,
    summary: &str,
    payload: &Value,
    status: &Arc<Mutex<WebhookStatus>>,
    logs: &Arc<Mutex<Vec<WebhookLogEntry>>>,
) {
    let Some(parsed) = parse_https_url(cfg.webhook_url.trim()) else {
        push_log(
            logs,
            WebhookLogEntry {
                timestamp: now_hms(),
                event_type: event_type.to_string(),
                summary: summary.to_string(),
                success: false,
                http_code: 0,
                detail: "URL Webhook không hợp lệ".to_string(),
            },
        );
        return;
    };

    let body_str = match serde_json::to_string(payload) {
        Ok(s) => s,
        Err(e) => {
            push_log(
                logs,
                WebhookLogEntry {
                    timestamp: now_hms(),
                    event_type: event_type.to_string(),
                    summary: summary.to_string(),
                    success: false,
                    http_code: 0,
                    detail: format!("Lỗi JSON: {e}"),
                },
            );
            return;
        }
    };

    let mut attempt = 0;
    loop {
        attempt += 1;
        match winhttp_request("POST", &parsed, Some(body_str.as_bytes())) {
            Ok((code, resp_body)) => {
                if code == 200 || code == 204 {
                    if let Ok(mut st) = status.lock() {
                        st.total_sent += 1;
                        st.consecutive_failures = 0;
                        st.state = WebhookHealthState::Online;
                        st.last_http_code = code;
                    }
                    push_log(
                        logs,
                        WebhookLogEntry {
                            timestamp: now_hms(),
                            event_type: event_type.to_string(),
                            summary: summary.to_string(),
                            success: true,
                            http_code: code,
                            detail: "Đã gửi về Discord thành công".to_string(),
                        },
                    );
                    return;
                } else if code == 429 && attempt == 1 {
                    let retry_ms = serde_json::from_str::<Value>(&resp_body)
                        .ok()
                        .and_then(|v| v.get("retry_after").and_then(|r| r.as_f64()))
                        .map(|s| ((s * 1000.0) as u64).clamp(500, 6000))
                        .unwrap_or(1500);
                    thread::sleep(Duration::from_millis(retry_ms));
                    continue;
                } else {
                    if let Ok(mut st) = status.lock() {
                        st.total_failed += 1;
                        st.last_http_code = code;
                        if code == 404 || code == 401 || code == 403 {
                            st.state = WebhookHealthState::Error;
                            st.message = format!("Gửi thất bại (HTTP {}) — kiểm tra lại Webhook!", code);
                        }
                    }
                    push_log(
                        logs,
                        WebhookLogEntry {
                            timestamp: now_hms(),
                            event_type: event_type.to_string(),
                            summary: summary.to_string(),
                            success: false,
                            http_code: code,
                            detail: truncate(&resp_body, 140),
                        },
                    );
                    return;
                }
            }
            Err(e) => {
                if let Ok(mut st) = status.lock() {
                    st.total_failed += 1;
                    st.consecutive_failures += 1;
                }
                push_log(
                    logs,
                    WebhookLogEntry {
                        timestamp: now_hms(),
                        event_type: event_type.to_string(),
                        summary: summary.to_string(),
                        success: false,
                        http_code: 0,
                        detail: e,
                    },
                );
                return;
            }
        }
    }
}

fn push_log(logs: &Arc<Mutex<Vec<WebhookLogEntry>>>, entry: WebhookLogEntry) {
    if let Ok(mut l) = logs.lock() {
        l.insert(0, entry);
        if l.len() > MAX_LOGS {
            l.truncate(MAX_LOGS);
        }
    }
}

fn player_header(cfg: &AppConfig) -> String {
    let (pc, user) = get_computer_and_user();
    let hwid = crate::anticheat_guard::collect_hwid();
    let hwid_short = &hwid.composite_hwid[..hwid.composite_hwid.len().min(16)];
    if cfg.player_tag.trim().is_empty() {
        format!("🖥️ `{}` | 👤 `{}` | 🔑 HWID `{}`", pc, user, hwid_short)
    } else {
        format!(
            "🎮 **{}** | 🖥️ `{}` | 👤 `{}` | 🔑 HWID `{}`",
            cfg.player_tag.trim(),
            pc,
            user,
            hwid_short
        )
    }
}

fn build_test_embed(cfg: &AppConfig) -> Value {
    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": "✅ Kết nối Discord Webhook thành công!",
            "description": format!(
                "{}\n\nPC Check Pro đang giám sát mở app mới, phân tích PE Rewrite-Memory & kiểm tra Webhook liên tục mỗi **{} giây**.",
                player_header(cfg),
                cfg.webhook_check_interval_secs
            ),
            "color": 0x22C55E,
            "footer": { "text": format!("PC Check Pro v2.0 • {}", now_full()) }
        }]
    })
}

fn build_session_embed(cfg: &AppConfig, started: bool, is_admin: bool, game: Option<&str>) -> Value {
    let (title, color, desc) = if started {
        (
            "🟢 BẮT ĐẦU GIÁM SÁT — PC Check Pro đã mở",
            0x3B82F6,
            format!(
                "{}\n🛡️ Quyền chạy: **{}**\n🎮 Game đang mở: **{}**\n⚡ Chế độ mượt chơi game: **{}**",
                player_header(cfg),
                if is_admin { "Administrator (Quét sâu)" } else { "User thường" },
                game.unwrap_or("Chưa phát hiện"),
                if cfg.game_mode { "BẬT (Siêu mượt)" } else { "Tiêu chuẩn" }
            ),
        )
    } else {
        (
            "🔴 CẢNH BÁO — Người dùng đã ĐÓNG PC Check Pro!",
            0xEF4444,
            format!(
                "{}\n⚠️ Phần mềm PC Check Pro vừa bị tắt. Nếu đang trong trận đấu, hãy yêu cầu người chơi mở lại ngay!",
                player_header(cfg)
            ),
        )
    };

    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": title,
            "description": desc,
            "color": color,
            "footer": { "text": format!("PC Check Pro v2.0 • {}", now_full()) }
        }]
    })
}

fn build_opened_apps_embed(cfg: &AppConfig, procs: &[ProcessInfo]) -> Value {
    let max_sev = procs
        .iter()
        .map(|p| p.max_severity)
        .max()
        .unwrap_or(Severity::Clean);
    let has_mem_rewrite = procs.iter().any(|p| {
        p.pe_analysis
            .as_ref()
            .map(|pe| pe.has_memory_rewrite())
            .unwrap_or(false)
    });

    let (title, color) = if has_mem_rewrite || max_sev == Severity::Critical {
        ("🚨 CẢNH BÁO: MỞ APP NGHI VẤN HACK / SỬA RAM!", 0xDC2626)
    } else if max_sev == Severity::High {
        ("⚠️ Phát hiện mở thêm ứng dụng NGHI VẤN CAO", 0xF97316)
    } else if max_sev == Severity::Medium {
        ("🟡 Mở thêm ứng dụng mới (Chưa ký số / Chú ý)", 0xEAB308)
    } else {
        ("📌 Mở thêm ứng dụng mới", 0x06B6D4)
    };

    let mut fields = Vec::new();
    for p in procs.iter().take(10) {
        let pe_badges = p
            .pe_analysis
            .as_ref()
            .map(|pe| {
                if pe.capabilities.is_empty() {
                    String::new()
                } else {
                    format!(
                        "\n🔬 **PE:** `{}`",
                        pe.capabilities
                            .iter()
                            .map(|c| c.badge())
                            .collect::<Vec<_>>()
                            .join("`, `")
                    )
                }
            })
            .unwrap_or_default();

        let top_flag = p
            .flags
            .first()
            .map(|f| format!("\n🚩 **Dấu hiệu:** {}", truncate(&f.label, 90)))
            .unwrap_or_default();

        let path_disp = if p.path.is_empty() {
            "<Không đọc được đường dẫn>".to_string()
        } else {
            truncate(&p.path, 160)
        };

        let identity_note = p
            .pe_identity
            .as_ref()
            .and_then(|id| {
                if id.is_renamed && !id.original_filename.is_empty() {
                    Some(format!("\n🎭 **BỊ ĐỔI TÊN! Tên gốc PE:** `{}`", id.original_filename))
                } else if !id.pdb_path.is_empty() {
                    Some(format!("\n🧩 **PDB:** `{}`", truncate(&id.pdb_path, 90)))
                } else {
                    None
                }
            })
            .unwrap_or_default();

        let signer_txt = if !p.signer_name.is_empty() {
            format!("{} ({})", p.signature.label_vi(), p.signer_name)
        } else {
            p.signature.label_vi().to_string()
        };

        fields.push(json!({
            "name": format!("{} (PID {} • Risk {}/100)", p.name, p.pid, p.risk_score),
            "value": format!(
                "📁 `{}`\n✍️ Chữ ký: **{}**{}{}{}",
                path_disp,
                signer_txt,
                identity_note,
                pe_badges,
                top_flag
            ),
            "inline": false
        }));
    }

    if procs.len() > 10 {
        fields.push(json!({
            "name": "… và các tiến trình khác",
            "value": format!("Còn thêm **{}** ứng dụng mở cùng lúc.", procs.len() - 10),
            "inline": false
        }));
    }

    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": title,
            "description": player_header(cfg),
            "color": color,
            "fields": fields,
            "footer": { "text": format!("PC Check Pro v2.0 • {}", now_full()) }
        }]
    })
}

fn build_closed_apps_embed(cfg: &AppConfig, procs: &[ProcessInfo]) -> Value {
    let lines: Vec<String> = procs
        .iter()
        .take(12)
        .map(|p| {
            let tag = if p.max_severity >= Severity::High {
                "🔴 [NGHI VẤN]"
            } else {
                "⚪"
            };
            format!("{} **{}** (PID {}) — Risk `{}/100`", tag, p.name, p.pid, p.risk_score)
        })
        .collect();

    let any_high = procs.iter().any(|p| p.max_severity >= Severity::High);
    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": if any_high { "⚠️ Ứng dụng NGHI VẤN vừa bị ĐÓNG!" } else { "📴 Ứng dụng vừa đóng" },
            "description": format!("{}\n\n{}", player_header(cfg), lines.join("\n")),
            "color": if any_high { 0xF59E0B } else { 0x64748B },
            "footer": { "text": format!("PC Check Pro v2.0 • {}", now_full()) }
        }]
    })
}

fn build_threat_embed(cfg: &AppConfig, p: &ProcessInfo) -> Value {
    let flag_lines: Vec<String> = p
        .flags
        .iter()
        .take(6)
        .map(|f| format!("• **[{}]** {} — {}", f.severity.label_vi(), f.label, truncate(&f.detail, 120)))
        .collect();

    let mut desc = format!(
        "{}\n\n**Ứng dụng:** `{}` (PID `{}`)\n**Đường dẫn:** `{}`\n**Chữ ký số:** {}\n**Điểm rủi ro:** **{}/100**",
        player_header(cfg),
        p.name,
        p.pid,
        if p.path.is_empty() { "<Ẩn>" } else { &p.path },
        p.signature.label_vi(),
        p.risk_score
    );

    if let Some(ref pe) = p.pe_analysis {
        if !pe.matched_apis.is_empty() {
            desc.push_str(&format!(
                "\n**API Nguy Hiểm:** `{}`",
                pe.matched_apis.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        if !pe.matched_strings.is_empty() {
            desc.push_str(&format!(
                "\n**Chuỗi Hack:** `{}`",
                pe.matched_strings.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }

    if !flag_lines.is_empty() {
        desc.push_str(&format!("\n\n**Chi tiết phát hiện:**\n{}", flag_lines.join("\n")));
    }

    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": format!("🚨 PHÁT HIỆN MỐI ĐE DỌA: {}", p.name),
            "description": truncate(&desc, 3800),
            "color": 0xDC2626,
            "footer": { "text": format!("PC Check Pro v2.0 • {}", now_full()) }
        }]
    })
}

fn build_deep_scan_embed(cfg: &AppConfig, deep: &DeepScanResult) -> Value {
    let mut fields = Vec::new();

    if !deep.handle_threats.is_empty() {
        let txt: Vec<String> = deep
            .handle_threats
            .iter()
            .take(5)
            .map(|h| {
                format!(
                    "• `{}` (PID {}) ➡️ `{}` (PID {}) `[{}]`",
                    h.source_name,
                    h.source_pid,
                    h.target_name,
                    h.target_pid,
                    h.access_labels.join(", ")
                )
            })
            .collect();
        fields.push(json!({
            "name": format!("🎯 Handle Đọc/Ghi RAM trực tiếp ({})", deep.handle_threats.len()),
            "value": truncate(&txt.join("\n"), 950),
            "inline": false
        }));
    }

    if !deep.suspicious_drivers.is_empty() {
        let txt: Vec<String> = deep
            .suspicious_drivers
            .iter()
            .take(5)
            .map(|d| format!("• `{}` — {}", d.name, d.suspicious_reasons.join("; ")))
            .collect();
        fields.push(json!({
            "name": format!("🧬 Kernel Driver / BYOVD nghi vấn ({})", deep.suspicious_drivers.len()),
            "value": truncate(&txt.join("\n"), 950),
            "inline": false
        }));
    }

    if !deep.process_findings.is_empty() {
        let txt: Vec<String> = deep
            .process_findings
            .iter()
            .take(6)
            .map(|f| format!("• **[{}]** `{}` — {}", f.category, f.name, truncate(&f.detail, 110)))
            .collect();
        fields.push(json!({
            "name": format!("🔬 PE Rewrite-Memory / Manual-Map ({})", deep.process_findings.len()),
            "value": truncate(&txt.join("\n"), 950),
            "inline": false
        }));
    }

    if !deep.system_integrity.notes.is_empty() {
        fields.push(json!({
            "name": "🛡️ Toàn vẹn hệ thống Windows",
            "value": truncate(&deep.system_integrity.notes.join("\n"), 950),
            "inline": false
        }));
    }

    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": "🔥 KẾT QUẢ QUÉT CỰC SÂU (DEEP ANTI-CHEAT)",
            "description": format!(
                "{}\nThời gian quét sâu: **{} ms** | Đã kiểm tra **{}** kernel drivers.",
                player_header(cfg),
                deep.duration_ms,
                deep.total_drivers_checked
            ),
            "color": 0xB91C1C,
            "fields": fields,
            "footer": { "text": format!("PC Check Pro v2.0 • {}", deep.scanned_at) }
        }]
    })
}

fn build_mouse_alert_embed(cfg: &AppConfig, m: &MouseAuditReport) -> Value {
    let mut fields = Vec::new();
    if !m.running_mouse_apps.is_empty() {
        let lines: Vec<String> = m
            .running_mouse_apps
            .iter()
            .take(6)
            .map(|a| format!("• **{}** (`{}`) — {}", a.brand_or_tool, a.process_name, truncate(&a.risk_note, 90)))
            .collect();
        fields.push(json!({
            "name": format!("🖱️ Phần mềm Chuột / Macro đang chạy ({})", m.running_mouse_apps.len()),
            "value": truncate(&lines.join("\n"), 950),
            "inline": false
        }));
    }
    if !m.virtual_input_drivers.is_empty() {
        let lines: Vec<String> = m
            .virtual_input_drivers
            .iter()
            .take(5)
            .map(|d| format!("• **{}** (`{}`) — {}", d.label, d.name, truncate(&d.detail, 90)))
            .collect();
        fields.push(json!({
            "name": format!("⚙️ Driver Chuột Ảo / Kernel Input ({})", m.virtual_input_drivers.len()),
            "value": truncate(&lines.join("\n"), 950),
            "inline": false
        }));
    }
    let bad_mice: Vec<String> = m
        .connected_mice
        .iter()
        .filter(|x| x.is_hardware_spoof_risk || x.is_virtual || x.is_onboard_macro_brand)
        .take(5)
        .map(|x| format!("• **{}** (`VID:{} PID:{}`) — {}", x.vendor_name, x.vid, x.pid_hex, truncate(&x.note, 90)))
        .collect();
    if !bad_mice.is_empty() {
        fields.push(json!({
            "name": "🔌 Thiết bị Chuột phần cứng / ảo đáng chú ý",
            "value": truncate(&bad_mice.join("\n"), 950),
            "inline": false
        }));
    }

    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": "🖱️ CẢNH BÁO PHẦN MỀM CHUỘT / MACRO / INPUT ẢO!",
            "description": player_header(cfg),
            "color": 0xF97316,
            "fields": fields,
            "footer": { "text": format!("PC Check Pro v2.3 • {}", m.scanned_at) }
        }]
    })
}

fn build_macro_spam_embed(cfg: &AppConfig, a: &MacroSpamAlert) -> Value {
    let color = if a.severity == Severity::Critical {
        0xEF4444u32
    } else {
        0xF97316u32
    };
    let hold_str = match (a.avg_hold_ms, a.hold_stddev_ms) {
        (Some(hm), Some(hs)) => format!("{:.1} ms (±{:.2} ms)", hm, hs),
        _ => "Không đo".to_string(),
    };
    let src_str = if a.is_software_injected {
        "GIẢ LẬP PHẦN MỀM (`SendInput / AHK`, hDevice=0)"
    } else {
        "Thiết bị phần cứng HID (Macro onboard / Driver)"
    };
    let bars_txt = a
        .recent_intervals_ms
        .iter()
        .take(12)
        .map(|v| format!("{:.0}ms", v))
        .collect::<Vec<_>>()
        .join(", ");

    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": format!("⌨️ PHÁT HIỆN MACRO SPAM: {}!", a.key_name),
            "description": format!("{}\n**Lý do:** {}", player_header(cfg), truncate(&a.detail, 400)),
            "color": color,
            "fields": [
                { "name": "Loại vi phạm", "value": format!("**{}** (lần #{})", a.trigger_kind.label_vi(), a.repeat_hits), "inline": true },
                { "name": "Tốc độ đỉnh", "value": format!("**{:.1} lần/giây**", a.peak_rate_per_sec), "inline": true },
                { "name": "Khoảng cách nhịp", "value": format!("TB **{:.1} ms** | StdDev **±{:.2} ms** | MAD **±{:.2} ms** | Entropy **{:.2} bit**", a.avg_interval_ms, a.stddev_ms, a.mad_ms, a.entropy_bits), "inline": false },
                { "name": "Thời gian giữ phím", "value": hold_str, "inline": true },
                { "name": "Nguồn tín hiệu", "value": src_str, "inline": true },
                { "name": "Chuỗi nhịp gần nhất", "value": if bars_txt.is_empty() { "N/A".to_string() } else { format!("`{}`", truncate(&bars_txt, 250)) }, "inline": false }
            ],
            "footer": { "text": format!("PC Check Pro v2.3 • {}", a.detected_at) }
        }]
    })
}

fn build_full_report_embed(
    cfg: &AppConfig,
    snap: &ScanSnapshot,
    deep: Option<&DeepScanResult>,
    mouse: Option<&MouseAuditReport>,
) -> Value {
    let mut fields = vec![json!({
        "name": "📊 Tổng quan tiến trình đang chạy",
        "value": format!(
            "• Tổng tiến trình: **{}**\n• Cảnh báo cao: **{}**\n• Sửa RAM / Tiêm Code: **{}**\n• Chống quay màn hình: **{}** | Overlay ESP: **{}**\n• File tự xóa khi đang chạy: **{}**",
            snap.total_processes,
            snap.high_risk_count,
            snap.memory_rewrite_count,
            snap.stream_proof_count,
            snap.overlay_count,
            snap.deleted_exe_count
        ),
        "inline": false
    })];

    let top_procs: Vec<String> = snap
        .processes
        .iter()
        .filter(|p| p.max_severity >= Severity::Medium)
        .take(6)
        .map(|p| {
            let first = p.flags.first().map(|f| f.label.as_str()).unwrap_or("Nghi vấn");
            format!("• `{}` (PID {}, Risk {}/100) — {}", p.name, p.pid, p.risk_score, truncate(first, 70))
        })
        .collect();

    if !top_procs.is_empty() {
        fields.push(json!({
            "name": "🚨 Top ứng dụng rủi ro cao",
            "value": truncate(&top_procs.join("\n"), 950),
            "inline": false
        }));
    }

    if let Some(d) = deep {
        fields.push(json!({
            "name": "🔬 Quét sâu hệ thống (Trực tiếp)",
            "value": format!(
                "• Handle mở vào Game/RAM: **{}**\n• Driver BYOVD/lạ: **{}**\n• Ứng dụng Sửa RAM / DLL lạ: **{}**\n• Test-Signing: **{}**",
                d.handle_threats.len(),
                d.suspicious_drivers.len(),
                d.process_findings.len(),
                if d.system_integrity.test_signing_enabled { "BẬT (Nguy hiểm!)" } else { "Tắt (An toàn)" }
            ),
            "inline": false
        }));
    }

    if let Some(m) = mouse {
        let apps_txt = if m.running_mouse_apps.is_empty() {
            "Không có".to_string()
        } else {
            m.running_mouse_apps
                .iter()
                .take(4)
                .map(|a| a.brand_or_tool.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        fields.push(json!({
            "name": "🖱️ Kiểm tra Chuột & Macro",
            "value": format!(
                "• App chuột/macro: **{}** ({})\n• Driver chuột ảo: **{}** | Chuột vật lý: **{}** | Chuột ảo/Spoof: **{}**",
                m.running_mouse_apps.len(),
                apps_txt,
                m.virtual_input_drivers.len(),
                m.total_physical_mice,
                m.total_virtual_or_spoof_mice
            ),
            "inline": false
        }));
    }

    let is_clean = snap.high_risk_count == 0
        && snap.deleted_exe_count == 0
        && snap.stream_proof_count == 0
        && deep.map(|d| d.handle_threats.is_empty() && d.suspicious_drivers.is_empty()).unwrap_or(true);

    json!({
        "username": "PC Check Pro • Anti-Cheat",
        "embeds": [{
            "title": if is_clean { "✅ BÁO CÁO PC CHECK — SẠCH" } else { "🚨 BÁO CÁO PC CHECK — PHÁT HIỆN NGHI VẤN!" },
            "description": format!(
                "{}\n🛡️ Quyền: **{}** | 🎮 Game: **{}**",
                player_header(cfg),
                if snap.is_admin { "Administrator" } else { "User thường" },
                snap.game_detected.as_deref().unwrap_or("Không có")
            ),
            "color": if is_clean { 0x22C55E } else { 0xDC2626 },
            "fields": fields,
            "footer": { "text": format!("PC Check Pro v2.1 • Quét lúc {}", snap.scanned_at) }
        }]
    })
}

struct ParsedHttpsUrl {
    host: String,
    port: u16,
    path: String,
    is_https: bool,
}

fn parse_https_url(raw: &str) -> Option<ParsedHttpsUrl> {
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };

    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() {
        return None;
    }

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (host_port.to_string(), if is_https { 443 } else { 80 }),
    };

    Some(ParsedHttpsUrl {
        host,
        port,
        path: path.to_string(),
        is_https,
    })
}

fn is_discord_webhook_path(host: &str, path: &str) -> bool {
    let h = host.to_lowercase();
    let is_discord_host = h == "discord.com"
        || h == "discordapp.com"
        || h.ends_with(".discord.com")
        || h.ends_with(".discordapp.com")
        || h == "localhost"
        || h == "127.0.0.1";
    let p = path.to_lowercase();
    let has_webhook_segments = p.contains("/api/webhooks/") || p.contains("/webhooks/");
    is_discord_host && has_webhook_segments
}

/// Pure native Windows WinHTTP client (0 external TLS bloat, fast, timeout-protected)
fn winhttp_request(
    method: &str,
    url: &ParsedHttpsUrl,
    json_body: Option<&[u8]>,
) -> Result<(u16, String), String> {
    unsafe {
        let ua = to_wide_null("PC-Check-Pro/2.0");
        let h_session = WinHttpOpen(
            PCWSTR(ua.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if h_session.is_null() {
            return Err("WinHttpOpen thất bại".to_string());
        }

        let _ = WinHttpSetTimeouts(h_session, 4500, 4500, 6000, 7500);

        let host_w = to_wide_null(&url.host);
        let h_connect = WinHttpConnect(h_session, PCWSTR(host_w.as_ptr()), url.port, 0);
        if h_connect.is_null() {
            let _ = WinHttpCloseHandle(h_session);
            return Err("Không kết nối được tới máy chủ Discord".to_string());
        }

        let method_w = to_wide_null(method);
        let path_w = to_wide_null(&url.path);
        let flags = if url.is_https {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let h_request = WinHttpOpenRequest(
            h_connect,
            PCWSTR(method_w.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        );
        if h_request.is_null() {
            let _ = WinHttpCloseHandle(h_connect);
            let _ = WinHttpCloseHandle(h_session);
            return Err("WinHttpOpenRequest thất bại".to_string());
        }

        if json_body.is_some() {
            let hdr = to_wide_null("Content-Type: application/json; charset=utf-8\r\n");
            let _ = WinHttpAddRequestHeaders(
                h_request,
                &hdr[..hdr.len() - 1],
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );
        }

        let (body_ptr, body_len) = match json_body {
            Some(b) => (Some(b.as_ptr() as *const c_void), b.len() as u32),
            None => (None, 0),
        };

        let send_ok = WinHttpSendRequest(h_request, None, body_ptr, body_len, body_len, 0).is_ok();
        if !send_ok {
            let _ = WinHttpCloseHandle(h_request);
            let _ = WinHttpCloseHandle(h_connect);
            let _ = WinHttpCloseHandle(h_session);
            return Err("Không gửi được request tới Discord (kiểm tra mạng/VPN/Firewall)".to_string());
        }

        if WinHttpReceiveResponse(h_request, std::ptr::null_mut()).is_err() {
            let _ = WinHttpCloseHandle(h_request);
            let _ = WinHttpCloseHandle(h_connect);
            let _ = WinHttpCloseHandle(h_session);
            return Err("Không nhận được phản hồi từ Discord (timeout)".to_string());
        }

        let mut status_code: u32 = 0;
        let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
        let _ = WinHttpQueryHeaders(
            h_request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status_code as *mut u32 as *mut c_void),
            &mut status_size,
            std::ptr::null_mut(),
        );

        let mut response_bytes = Vec::new();
        loop {
            let mut avail: u32 = 0;
            if WinHttpQueryDataAvailable(h_request, &mut avail).is_err() || avail == 0 {
                break;
            }
            let to_read = avail.min(16384) as usize;
            let mut chunk = vec![0u8; to_read];
            let mut read: u32 = 0;
            if WinHttpReadData(
                h_request,
                chunk.as_mut_ptr() as *mut c_void,
                to_read as u32,
                &mut read,
            )
            .is_err()
                || read == 0
            {
                break;
            }
            response_bytes.extend_from_slice(&chunk[..read as usize]);
            if response_bytes.len() > 65536 {
                break;
            }
        }

        let _ = WinHttpCloseHandle(h_request);
        let _ = WinHttpCloseHandle(h_connect);
        let _ = WinHttpCloseHandle(h_session);

        Ok((
            status_code as u16,
            String::from_utf8_lossy(&response_bytes).to_string(),
        ))
    }
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

fn now_full() -> String {
    Local::now().format("%H:%M:%S %d/%m/%Y").to_string()
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
