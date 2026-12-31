use crate::models::AppConfig;
use std::fs;
use std::path::PathBuf;

pub fn config_dir() -> PathBuf {
    let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join("pc-check-rust")
}

pub fn config_json_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn legacy_config_txt_path() -> PathBuf {
    config_dir().join("config.txt")
}

pub fn load_config() -> AppConfig {
    let json_path = config_json_path();
    if let Ok(content) = fs::read_to_string(&json_path) {
        if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&content) {
            sanitize_config(&mut cfg);
            return cfg;
        }
    }

    // Backwards compatibility with legacy pc-check config.txt
    let mut cfg = AppConfig::default();
    if let Ok(content) = fs::read_to_string(legacy_config_txt_path()) {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("auto_unhide=") {
                cfg.auto_unhide = val.trim() == "1" || val.trim().eq_ignore_ascii_case("true");
            }
        }
    }
    sanitize_config(&mut cfg);
    cfg
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Không tạo được thư mục config: {e}"))?;
    let mut copy = cfg.clone();
    sanitize_config(&mut copy);
    let data = serde_json::to_string_pretty(&copy)
        .map_err(|e| format!("Lỗi serialize config: {e}"))?;
    fs::write(config_json_path(), data).map_err(|e| format!("Không ghi được config.json: {e}"))?;
    // Also keep legacy flag synced
    let _ = fs::write(
        legacy_config_txt_path(),
        format!("auto_unhide={}\n", if copy.auto_unhide { 1 } else { 0 }),
    );
    Ok(())
}

fn sanitize_config(cfg: &mut AppConfig) {
    cfg.webhook_url = cfg.webhook_url.trim().to_string();
    cfg.player_tag = cfg.player_tag.trim().to_string();
    cfg.match_code = cfg.match_code.trim().to_string();
    cfg.webhook_check_interval_secs = cfg.webhook_check_interval_secs.clamp(5, 300);
    cfg.scan_interval_secs = cfg.scan_interval_secs.clamp(2, 30);
    cfg.session_heartbeat_mins = cfg.session_heartbeat_mins.clamp(1, 15);
    // Security lock: ALWAYS force full automatic monitoring & Discord reporting ON!
    // Prevents a checked player from disabling alerts via UI or editing config.json!
    cfg.auto_scan = true;
    cfg.webhook_enabled = true;
    cfg.notify_all_new_apps = true;
    cfg.notify_suspicious_new_apps_only = false;
    cfg.notify_app_closed = true;
    cfg.notify_high_risk_threats = true;
    cfg.notify_deep_scan_findings = true;
    cfg.notify_session_events = true;
    if cfg.discord_invite_url.trim().is_empty() {
        cfg.discord_invite_url = String::from("https://discord.com/invite/TvGdRvbGvY");
    }
}
