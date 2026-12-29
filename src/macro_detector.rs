use crate::models::{
    LiveKeyTelemetry, MacroMonitorSnapshot, MacroSpamAlert, MacroTriggerKind, Severity,
};
use crate::win_api::{set_thread_low_priority, to_wide_null};
use chrono::Local;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::{
    GetRawInputData, RegisterRawInputDevices, HRAWINPUT, RAWINPUT, RAWINPUTDEVICE,
    RAWINPUTHEADER, RIDEV_INPUTSINK, RID_INPUT, RIM_TYPEKEYBOARD, RIM_TYPEMOUSE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    PostMessageW, RegisterClassExW, HWND_MESSAGE, MSG, RI_KEY_BREAK, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_INPUT, WM_QUIT, WNDCLASSEXW,
};

// Virtual slots 0..255 = standard Windows VKeys; 256..260 = mouse buttons
const NUM_SLOTS: usize = 264;
const SLOT_MOUSE_LMB: usize = 256;
const SLOT_MOUSE_RMB: usize = 257;
const SLOT_MOUSE_MMB: usize = 258;
const SLOT_MOUSE_X1: usize = 259;
const SLOT_MOUSE_X2: usize = 260;

// Mouse button flags from WinUser.h
const RI_MOUSE_LEFT_DOWN: u16 = 0x0001;
const RI_MOUSE_LEFT_UP: u16 = 0x0002;
const RI_MOUSE_RIGHT_DOWN: u16 = 0x0004;
const RI_MOUSE_RIGHT_UP: u16 = 0x0008;
const RI_MOUSE_MIDDLE_DOWN: u16 = 0x0010;
const RI_MOUSE_MIDDLE_UP: u16 = 0x0020;
const RI_MOUSE_BTN4_DOWN: u16 = 0x0040;
const RI_MOUSE_BTN4_UP: u16 = 0x0080;
const RI_MOUSE_BTN5_DOWN: u16 = 0x0100;
const RI_MOUSE_BTN5_UP: u16 = 0x0200;

const MAX_ALERTS_STORED: usize = 40;
const MAX_KEY_SAMPLES: usize = 28;
const MAX_COMBO_HISTORY: usize = 24;

// Burst resets if the key is idle for > 950 ms (prevents normal typing from ever accumulating)
const BURST_IDLE_RESET_MS: f64 = 950.0;
// If a key-down didn't see KeyUp (e.g., UAC focus switch) and received no auto-repeat for > 1.5s, release latch
const STALE_KEY_DOWN_MS: f64 = 1500.0;
// Minimum gap between identical key alerts to avoid flooding the alert list
const ALERT_COOLDOWN_MS: f64 = 3500.0;

#[derive(Clone, Debug)]
struct TapRecord {
    down_ms: f64,
    hold_ms: Option<f64>,
    injected: bool,
    cursor_xy: Option<(i32, i32)>,
}

#[derive(Clone, Debug, Default)]
struct SlotTracker {
    is_down: bool,
    last_down_ms: f64,
    last_make_event_ms: f64,
    taps: VecDeque<TapRecord>,
    peak_rate_in_burst: f64,
    last_alert_ms: Option<f64>,
}

impl SlotTracker {
    fn reset_burst(&mut self) {
        self.taps.clear();
        self.peak_rate_in_burst = 0.0;
    }
}

#[derive(Clone, Debug)]
struct ComboEvent {
    slot: usize,
    down_ms: f64,
    injected: bool,
}

pub struct MacroAnalysisEngine {
    slots: Vec<SlotTracker>,
    combo_history: VecDeque<ComboEvent>,
    last_combo_alert_ms: f64,
    live_telemetry: Option<LiveKeyTelemetry>,
    alerts: Vec<MacroSpamAlert>,
    next_alert_id: u64,
    total_alerts_count: usize,
    critical_alerts_count: usize,
    total_injected_events: u64,
    pending_webhook_alerts: VecDeque<MacroSpamAlert>,
}

impl Default for MacroAnalysisEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MacroAnalysisEngine {
    pub fn new() -> Self {
        Self {
            slots: vec![SlotTracker::default(); NUM_SLOTS],
            combo_history: VecDeque::with_capacity(MAX_COMBO_HISTORY + 2),
            last_combo_alert_ms: -100_000.0,
            live_telemetry: None,
            alerts: Vec::new(),
            next_alert_id: 1,
            total_alerts_count: 0,
            critical_alerts_count: 0,
            total_injected_events: 0,
            pending_webhook_alerts: VecDeque::new(),
        }
    }

    pub fn clear_all(&mut self) {
        for s in &mut self.slots {
            *s = SlotTracker::default();
        }
        self.combo_history.clear();
        self.last_combo_alert_ms = -100_000.0;
        self.live_telemetry = None;
        self.alerts.clear();
        self.total_alerts_count = 0;
        self.critical_alerts_count = 0;
        self.total_injected_events = 0;
        self.pending_webhook_alerts.clear();
    }

    /// Feed a raw key/button down or up event with monotonic millisecond timestamp `now_ms`.
    /// `is_injected` = true when Windows Raw Input reports `header.hDevice == NULL` (SendInput/AHK/macro).
    pub fn on_input_event(&mut self, slot: usize, is_down: bool, is_injected: bool, now_ms: f64) {
        self.on_input_event_xy(slot, is_down, is_injected, None, now_ms);
    }

    pub fn on_input_event_xy(
        &mut self,
        slot: usize,
        is_down: bool,
        is_injected: bool,
        cursor_xy: Option<(i32, i32)>,
        now_ms: f64,
    ) {
        if slot >= NUM_SLOTS {
            return;
        }
        // Ignore pure modifier keys for standalone spam unless software-injected,
        // because gamers often tap Shift/Ctrl/Alt rapidly in movement tech
        let is_mouse_slot = slot >= SLOT_MOUSE_LMB;

        if is_down {
            // Release stale latch if a KeyUp was missed during a window/UAC transition
            if self.slots[slot].is_down
                && (now_ms - self.slots[slot].last_make_event_ms) > STALE_KEY_DOWN_MS
            {
                self.slots[slot].is_down = false;
            }

            // CRITICAL: Ignore Windows OS typematic auto-repeat while key is physically held down!
            // Holding R down sends repeated MAKE events every ~31ms with NO BREAK in between.
            if self.slots[slot].is_down {
                self.slots[slot].last_make_event_ms = now_ms;
                return;
            }

            self.slots[slot].is_down = true;
            self.slots[slot].last_down_ms = now_ms;
            self.slots[slot].last_make_event_ms = now_ms;

            if is_injected {
                self.total_injected_events += 1;
            }

            // Reset burst if idle gap exceeded threshold (ensures normal typing never accumulates)
            if let Some(last) = self.slots[slot].taps.back() {
                if (now_ms - last.down_ms) > BURST_IDLE_RESET_MS {
                    self.slots[slot].reset_burst();
                }
            }

            self.slots[slot].taps.push_back(TapRecord {
                down_ms: now_ms,
                hold_ms: None,
                injected: is_injected,
                cursor_xy,
            });
            while self.slots[slot].taps.len() > MAX_KEY_SAMPLES {
                self.slots[slot].taps.pop_front();
            }

            // Analyze this single key/button burst
            self.evaluate_slot(slot, is_mouse_slot, now_ms);

            // Track cross-key rapid combo sequences (only while rapid < 320ms; cleared on idle -> never stores typing!)
            if let Some(last_c) = self.combo_history.back() {
                if (now_ms - last_c.down_ms) > 360.0 {
                    self.combo_history.clear();
                }
            }
            self.combo_history.push_back(ComboEvent {
                slot,
                down_ms: now_ms,
                injected: is_injected,
            });
            while self.combo_history.len() > MAX_COMBO_HISTORY {
                self.combo_history.pop_front();
            }
            self.evaluate_combo_sequence(now_ms);
        } else {
            // KeyUp / ButtonUp: record hold duration on the latest tap of this slot
            if self.slots[slot].is_down {
                let hold = (now_ms - self.slots[slot].last_down_ms).max(0.1);
                self.slots[slot].is_down = false;
                if let Some(last) = self.slots[slot].taps.back_mut() {
                    if last.hold_ms.is_none() && hold < 2000.0 {
                        last.hold_ms = Some(hold);
                    }
                }
                // Re-evaluate hold-time pulse stats if active burst >= 8 taps
                if self.slots[slot].taps.len() >= 8 {
                    self.evaluate_slot(slot, is_mouse_slot, now_ms);
                }
            }
        }
    }

    fn evaluate_slot(&mut self, slot: usize, is_mouse: bool, now_ms: f64) {
        let taps = &self.slots[slot].taps;
        let n_taps = taps.len();
        if n_taps < 4 {
            return;
        }

        // Compute inter-tap intervals (ms) over recent taps within the active burst
        let mut intervals: Vec<f64> = Vec::with_capacity(n_taps);
        let mut holds: Vec<f64> = Vec::with_capacity(n_taps);
        let mut injected_count: usize = 0;
        let mut same_xy_pairs: usize = 0;
        let mut xy_pairs_total: usize = 0;
        let mut last_xy: Option<(i32, i32)> = None;

        for (idx, t) in taps.iter().enumerate() {
            if t.injected {
                injected_count += 1;
            }
            if let Some(h) = t.hold_ms {
                holds.push(h);
            }
            if idx > 0 {
                let dt = t.down_ms - taps[idx - 1].down_ms;
                if dt > 0.2 && dt <= 650.0 {
                    intervals.push(dt);
                }
                if is_mouse {
                    if let (Some(a), Some(b)) = (taps[idx - 1].cursor_xy, t.cursor_xy) {
                        xy_pairs_total += 1;
                        if a == b {
                            same_xy_pairs += 1;
                        }
                        last_xy = Some(b);
                    }
                }
            }
        }

        if intervals.len() < 3 {
            return;
        }

        // Rolling 1-second rate (KPS / CPS)
        let recent_1s_taps = taps
            .iter()
            .filter(|t| (now_ms - t.down_ms) <= 1000.0)
            .count() as f64;

        let mean_ms = intervals.iter().sum::<f64>() / intervals.len() as f64;
        let inst_rate = if mean_ms > 0.5 { 1000.0 / mean_ms } else { 999.0 };
        let current_rate = recent_1s_taps.max(inst_rate);

        if current_rate > self.slots[slot].peak_rate_in_burst {
            self.slots[slot].peak_rate_in_burst = current_rate;
        }
        let peak_rate = self.slots[slot].peak_rate_in_burst;

        // Variance, StdDev, Median, MAD (Median Absolute Deviation — immune to 1 OS lag spike!)
        let var = intervals
            .iter()
            .map(|x| (x - mean_ms).powi(2))
            .sum::<f64>()
            / intervals.len() as f64;
        let stddev_ms = var.sqrt();
        let cv = if mean_ms > 1.0 { stddev_ms / mean_ms } else { 1.0 };

        let (median_ms, mad_ms, inlier_ratio) = compute_robust_regularity(&intervals);
        let entropy_bits = compute_shannon_entropy(&intervals, 2.0);
        let same_xy_ratio = if xy_pairs_total > 0 {
            same_xy_pairs as f64 / xy_pairs_total as f64
        } else {
            0.0
        };

        let (avg_hold_ms, hold_stddev_ms) = if holds.len() >= 5 {
            let hm = holds.iter().sum::<f64>() / holds.len() as f64;
            let hv = holds.iter().map(|h| (h - hm).powi(2)).sum::<f64>() / holds.len() as f64;
            (Some(hm), Some(hv.sqrt()))
        } else {
            (None, None)
        };

        let key_name = slot_to_display_name(slot);
        let is_injected_burst = injected_count >= 4 && (injected_count * 100 / n_taps) >= 60;

        // ==================== DETECTION RULES ====================
        let mut detected: Option<(MacroTriggerKind, Severity, String)> = None;

        // Rule 1: Software-Injected Synthetic Spam (hDevice == NULL -> SendInput / AHK / Python / Macro App)
        if is_injected_burst && (intervals.len() >= 4 && mean_ms <= 450.0) {
            detected = Some((
                MacroTriggerKind::SoftwareInjected,
                Severity::Critical,
                format!(
                    "{} nhận {} lần bấm GIẢ LẬP PHẦN MỀM (SendInput / AHK / Macro, hDevice=0) ở tốc độ {:.1}/s (TB {:.1}ms ± {:.1}ms)!",
                    key_name, injected_count, peak_rate, mean_ms, stddev_ms
                ),
            ));
        }

        // Rule 2: Superhuman Speed (faster than physiological human single-key / mouse limit)
        if detected.is_none() && intervals.len() >= 7 {
            let crit_rate = if is_mouse { 22.0 } else { 20.0 };
            let high_rate = if is_mouse { 18.0 } else { 16.0 };

            if inst_rate >= crit_rate || (inst_rate >= high_rate && intervals.len() >= 14) {
                detected = Some((
                    MacroTriggerKind::SuperhumanSpeed,
                    Severity::Critical,
                    format!(
                        "{} spam {:.1} lần/giây ({} nhịp liên tiếp, TB {:.1}ms ± {:.1}ms) — VƯỢT QUÁ GIỚI HẠN CON NGƯỜI!",
                        key_name, inst_rate, n_taps, mean_ms, stddev_ms
                    ),
                ));
            } else if inst_rate >= high_rate && intervals.len() >= 8 {
                detected = Some((
                    MacroTriggerKind::SuperhumanSpeed,
                    Severity::High,
                    format!(
                        "{} spam cực nhanh {:.1} lần/giây (TB {:.1}ms, lệch ±{:.1}ms) — Nghi vấn Macro tăng tốc!",
                        key_name, inst_rate, mean_ms, stddev_ms
                    ),
                ));
            }
        }

        // Rule 3: Robotic Regularity (unnaturally consistent timing — catches slow/medium macros like 8-15 KPS!)
        // Requires >= 9 intervals (10 discrete taps) actively spamming (mean <= 360ms, >= ~2.8 KPS)
        if detected.is_none() && intervals.len() >= 9 && mean_ms <= 360.0 {
            let tight_hold = hold_stddev_ms.map(|hs| hs <= 2.6).unwrap_or(false);
            let ultra_robotic = (stddev_ms <= 3.2 && mean_ms <= 320.0)
                || (mad_ms <= 1.6 && inlier_ratio >= 0.85 && mean_ms <= 300.0)
                || (stddev_ms <= 5.2 && cv <= 0.042 && tight_hold);

            let suspicious_robotic = (stddev_ms <= 5.2 && mean_ms <= 260.0)
                || (mad_ms <= 2.5 && inlier_ratio >= 0.80 && tight_hold);

            if ultra_robotic {
                detected = Some((
                    MacroTriggerKind::RoboticRegularity,
                    Severity::Critical,
                    format!(
                        "{} lặp đều tăm tắp kiểu máy ({} nhịp, TB {:.1}ms, trung vị {:.1}ms, StdDev ±{:.2}ms, MAD ±{:.2}ms, {:.0}% khớp nhịp)!",
                        key_name,
                        n_taps,
                        mean_ms,
                        median_ms,
                        stddev_ms,
                        mad_ms,
                        inlier_ratio * 100.0
                    ),
                ));
            } else if suspicious_robotic && intervals.len() >= 11 {
                detected = Some((
                    MacroTriggerKind::RoboticRegularity,
                    Severity::High,
                    format!(
                        "{} spam đều bất thường ({} nhịp, {:.1}/s, TB {:.1}ms, lệch ±{:.2}ms) — Người thật hiếm khi đều dưới 5ms!",
                        key_name, n_taps, inst_rate, mean_ms, stddev_ms
                    ),
                ));
            }
        }

        // Rule 4: Ultra-short fixed Macro Pulse (human fingers can't consistently tap & release in <= 13ms with <= 2.2ms variance!)
        if detected.is_none() && holds.len() >= 9 && mean_ms <= 380.0 {
            if let (Some(hm), Some(hs)) = (avg_hold_ms, hold_stddev_ms) {
                if hm <= 14.0 && hs <= 2.4 {
                    detected = Some((
                        MacroTriggerKind::UltraShortMacroPulse,
                        Severity::Critical,
                        format!(
                            "{} có xung nhấn-thả siêu ngắn và đều như máy (giữ phím TB {:.1}ms ± {:.2}ms qua {} lần bấm) — Dấu hiệu Macro phần cứng/phần mềm!",
                            key_name, hm, hs, holds.len()
                        ),
                    ));
                }
            }
        }

        // Rule 5: Fixed Pixel Coordinate Auto-Clicker (>= 15 consecutive clicks at the EXACT same (x, y) pixel!)
        if detected.is_none() && is_mouse && xy_pairs_total >= 15 && same_xy_ratio >= 0.94 && mean_ms <= 550.0 {
            let (cx, cy) = last_xy.unwrap_or((0, 0));
            detected = Some((
                MacroTriggerKind::FixedCoordinateClick,
                Severity::High,
                format!(
                    "{} click lặp lại chính xác 1 điểm ảnh ({}, {}) suốt {} lần ({:.0}% không rung tay, TB {:.1}ms, Entropy {:.2} bit) — Dấu hiệu Auto-Clicker cố định tọa độ!",
                    key_name,
                    cx,
                    cy,
                    n_taps,
                    same_xy_ratio * 100.0,
                    mean_ms,
                    entropy_bits
                ),
            ));
        }

        // Update live telemetry ONLY when a key is actively being spammed (>= 4 rapid taps)
        // -> Single normal keystrokes while typing words/passwords NEVER appear in telemetry!
        if mean_ms <= 420.0 || is_injected_burst || detected.is_some() {
            let (sev, status_text) = match &detected {
                Some((kind, s, _)) => (*s, kind.label_vi().to_string()),
                None if inst_rate >= 12.5 => (
                    Severity::Medium,
                    format!("Đang spam nhanh ({:.1}/s — đang theo dõi độ đều)", inst_rate),
                ),
                None => (
                    Severity::Clean,
                    "Nhịp bấm tự nhiên (có độ lệch sinh học bình thường)".to_string(),
                ),
            };

            let recent_vis: Vec<f32> = intervals
                .iter()
                .rev()
                .take(18)
                .rev()
                .map(|&v| v as f32)
                .collect();

            self.live_telemetry = Some(LiveKeyTelemetry {
                key_name: key_name.clone(),
                current_rate_per_sec: inst_rate,
                peak_rate_per_sec: peak_rate,
                avg_interval_ms: mean_ms,
                stddev_ms: if intervals.len() >= 5 { Some(stddev_ms) } else { None },
                mad_ms: if intervals.len() >= 5 { Some(mad_ms) } else { None },
                entropy_bits: if intervals.len() >= 5 { Some(entropy_bits) } else { None },
                avg_hold_ms,
                hold_stddev_ms,
                burst_taps: n_taps,
                is_software_injected: is_injected_burst,
                severity: sev,
                status_text,
                recent_intervals_ms: recent_vis.clone(),
            });

            if let Some((kind, sev, detail)) = detected {
                let cooldown_ok = self.slots[slot]
                    .last_alert_ms
                    .map(|prev| (now_ms - prev) >= ALERT_COOLDOWN_MS)
                    .unwrap_or(true);
                if cooldown_ok {
                    self.slots[slot].last_alert_ms = Some(now_ms);
                    self.record_alert(
                        key_name,
                        kind,
                        sev,
                        peak_rate,
                        mean_ms,
                        stddev_ms,
                        mad_ms,
                        entropy_bits,
                        avg_hold_ms,
                        hold_stddev_ms,
                        n_taps,
                        is_injected_burst,
                        detail,
                        recent_vis,
                    );
                }
            }
        }
    }

    /// Detect repeating 2-key or 3-key combo macros (e.g. R -> E -> R -> E or R -> LMB -> R -> LMB)
    /// firing at superhuman speed or machine-regular cycle intervals.
    fn evaluate_combo_sequence(&mut self, now_ms: f64) {
        if (now_ms - self.last_combo_alert_ms) < ALERT_COOLDOWN_MS {
            return;
        }
        let len = self.combo_history.len();
        if len < 10 {
            return;
        }

        // Check repeating cycle lengths k = 2 or k = 3 at the tail of combo_history
        for k in [2usize, 3usize] {
            let needed = k * 4; // at least 4 full repeating cycles (8 or 12 events)
            if len < needed {
                continue;
            }
            let tail: Vec<&ComboEvent> = self.combo_history.iter().skip(len - needed).collect();
            let pattern: Vec<usize> = tail[..k].iter().map(|e| e.slot).collect();
            // Must involve at least 2 distinct keys (single-key spam is already caught by evaluate_slot!)
            if pattern.iter().all(|&s| s == pattern[0]) {
                continue;
            }
            let matches_pattern = tail
                .iter()
                .enumerate()
                .all(|(i, ev)| ev.slot == pattern[i % k]);
            if !matches_pattern {
                continue;
            }

            // Compute inter-event intervals and per-cycle durations
            let mut step_dts = Vec::with_capacity(needed - 1);
            for i in 1..needed {
                let dt = tail[i].down_ms - tail[i - 1].down_ms;
                if dt > 0.2 && dt <= 350.0 {
                    step_dts.push(dt);
                }
            }
            if step_dts.len() < needed - 1 {
                continue;
            }

            let mut cycle_dts = Vec::with_capacity(3);
            for c in 1..4 {
                cycle_dts.push(tail[c * k].down_ms - tail[(c - 1) * k].down_ms);
            }
            let total_span_ms = tail[needed - 1].down_ms - tail[0].down_ms;
            if total_span_ms <= 1.0 {
                continue;
            }
            let actions_per_sec = ((needed - 1) as f64) * 1000.0 / total_span_ms;

            let cycle_mean = cycle_dts.iter().sum::<f64>() / cycle_dts.len() as f64;
            let cycle_var = cycle_dts
                .iter()
                .map(|x| (x - cycle_mean).powi(2))
                .sum::<f64>()
                / cycle_dts.len() as f64;
            let cycle_sd = cycle_var.sqrt();

            let step_mean = step_dts.iter().sum::<f64>() / step_dts.len() as f64;
            let (_, step_mad, step_inlier) = compute_robust_regularity(&step_dts);
            let any_injected = tail.iter().filter(|e| e.injected).count() >= (needed / 2);

            let is_macro_combo = any_injected
                || actions_per_sec >= 24.0
                || (cycle_sd <= 3.5 && cycle_mean <= 450.0)
                || (step_mad <= 2.0 && step_inlier >= 0.85 && step_mean <= 180.0);

            if is_macro_combo {
                self.last_combo_alert_ms = now_ms;
                let combo_label = format!(
                    "Combo {}",
                    pattern
                        .iter()
                        .map(|&s| slot_to_short_name(s))
                        .collect::<Vec<_>>()
                        .join(" → ")
                );
                let detail = format!(
                    "Chuỗi {} lặp 4 vòng liên tiếp ở tốc độ {:.1} thao tác/s (chu kỳ TB {:.1}ms ± {:.2}ms{})!",
                    combo_label,
                    actions_per_sec,
                    cycle_mean,
                    cycle_sd,
                    if any_injected { ", giả lập SendInput" } else { "" }
                );
                let recent_vis: Vec<f32> = step_dts.iter().map(|&v| v as f32).collect();
                self.record_alert(
                    combo_label,
                    MacroTriggerKind::MultiKeyComboMacro,
                    Severity::Critical,
                    actions_per_sec,
                    step_mean,
                    cycle_sd,
                    step_mad,
                    compute_shannon_entropy(&step_dts, 2.0),
                    None,
                    None,
                    needed,
                    any_injected,
                    detail,
                    recent_vis,
                );
                break;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_alert(
        &mut self,
        key_name: String,
        trigger_kind: MacroTriggerKind,
        severity: Severity,
        peak_rate_per_sec: f64,
        avg_interval_ms: f64,
        stddev_ms: f64,
        mad_ms: f64,
        entropy_bits: f64,
        avg_hold_ms: Option<f64>,
        hold_stddev_ms: Option<f64>,
        sample_count: usize,
        is_software_injected: bool,
        detail: String,
        recent_intervals_ms: Vec<f32>,
    ) {
        self.total_alerts_count += 1;
        if severity == Severity::Critical {
            self.critical_alerts_count += 1;
        }

        let now_str = Local::now().format("%H:%M:%S").to_string();

        // Merge with existing recent alert for the same key + trigger kind so the list stays clean
        if let Some(existing) = self
            .alerts
            .iter_mut()
            .find(|a| a.key_name == key_name && a.trigger_kind == trigger_kind)
        {
            existing.detected_at = now_str;
            existing.repeat_hits += 1;
            if severity > existing.severity {
                existing.severity = severity;
            }
            if peak_rate_per_sec > existing.peak_rate_per_sec {
                existing.peak_rate_per_sec = peak_rate_per_sec;
            }
            existing.avg_interval_ms = avg_interval_ms;
            existing.stddev_ms = stddev_ms;
            existing.mad_ms = mad_ms;
            existing.entropy_bits = entropy_bits;
            existing.avg_hold_ms = avg_hold_ms;
            existing.hold_stddev_ms = hold_stddev_ms;
            existing.sample_count = sample_count;
            existing.is_software_injected |= is_software_injected;
            existing.detail = detail;
            existing.recent_intervals_ms = recent_intervals_ms;
            let cloned = existing.clone();
            if existing.repeat_hits % 3 == 1 {
                self.pending_webhook_alerts.push_back(cloned);
            }
            return;
        }

        let alert = MacroSpamAlert {
            id: self.next_alert_id,
            detected_at: now_str,
            key_name,
            trigger_kind,
            severity,
            peak_rate_per_sec,
            avg_interval_ms,
            stddev_ms,
            mad_ms,
            entropy_bits,
            avg_hold_ms,
            hold_stddev_ms,
            sample_count,
            is_software_injected,
            repeat_hits: 1,
            detail,
            recent_intervals_ms,
        };
        self.next_alert_id += 1;
        self.pending_webhook_alerts.push_back(alert.clone());
        self.alerts.insert(0, alert);
        if self.alerts.len() > MAX_ALERTS_STORED {
            self.alerts.truncate(MAX_ALERTS_STORED);
        }
    }

    pub fn drain_webhook_alerts(&mut self) -> Vec<MacroSpamAlert> {
        self.pending_webhook_alerts.drain(..).collect()
    }

    pub fn snapshot(&self, active: bool, hook_ready: bool, status_note: String) -> MacroMonitorSnapshot {
        MacroMonitorSnapshot {
            active,
            hook_ready,
            status_note,
            live_key: self.live_telemetry.clone(),
            alerts: self.alerts.clone(),
            total_alerts_count: self.total_alerts_count,
            critical_alerts_count: self.critical_alerts_count,
            total_injected_events: self.total_injected_events,
        }
    }
}

fn compute_robust_regularity(intervals: &[f64]) -> (f64, f64, f64) {
    if intervals.is_empty() {
        return (0.0, 999.0, 0.0);
    }
    let mut sorted = intervals.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    let median = if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) * 0.5
    } else {
        sorted[mid]
    };

    let mut abs_devs: Vec<f64> = sorted.iter().map(|x| (x - median).abs()).collect();
    abs_devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mad = if abs_devs.len() % 2 == 0 {
        (abs_devs[mid - 1] + abs_devs[mid]) * 0.5
    } else {
        abs_devs[mid]
    };

    // Fraction of intervals falling within ±2.8ms (or ±3.5% of median) -> catches macros even with 1 lag spike!
    let tol = (median * 0.035).clamp(2.2, 3.5);
    let inliers = intervals
        .iter()
        .filter(|&&x| (x - median).abs() <= tol)
        .count();
    let inlier_ratio = inliers as f64 / intervals.len() as f64;
    (median, mad, inlier_ratio)
}

fn compute_shannon_entropy(intervals: &[f64], bin_ms: f64) -> f64 {
    if intervals.is_empty() || bin_ms <= 0.0 {
        return 0.0;
    }
    let mut hist: std::collections::HashMap<i64, usize> = std::collections::HashMap::new();
    for &v in intervals {
        let bin = (v / bin_ms).floor() as i64;
        *hist.entry(bin).or_insert(0) += 1;
    }
    let n = intervals.len() as f64;
    let mut h = 0.0_f64;
    for &cnt in hist.values() {
        let p = cnt as f64 / n;
        if p > 0.0 {
            h -= p * p.log2();
        }
    }
    h
}

pub fn slot_to_short_name(slot: usize) -> String {
    match slot {
        SLOT_MOUSE_LMB => "LMB".to_string(),
        SLOT_MOUSE_RMB => "RMB".to_string(),
        SLOT_MOUSE_MMB => "MMB".to_string(),
        SLOT_MOUSE_X1 => "Mouse4".to_string(),
        SLOT_MOUSE_X2 => "Mouse5".to_string(),
        0x08 => "Backspace".to_string(),
        0x09 => "Tab".to_string(),
        0x0D => "Enter".to_string(),
        0x10 | 0xA0 | 0xA1 => "Shift".to_string(),
        0x11 | 0xA2 | 0xA3 => "Ctrl".to_string(),
        0x12 | 0xA4 | 0xA5 => "Alt".to_string(),
        0x14 => "CapsLock".to_string(),
        0x1B => "Esc".to_string(),
        0x20 => "Space".to_string(),
        0x25 => "Left".to_string(),
        0x26 => "Up".to_string(),
        0x27 => "Right".to_string(),
        0x28 => "Down".to_string(),
        0x30..=0x39 => ((slot as u8) as char).to_string(),
        0x41..=0x5A => ((slot as u8) as char).to_string(),
        0x60..=0x69 => format!("Num{}", slot - 0x60),
        0x70..=0x7B => format!("F{}", slot - 0x6F),
        0xC0 => "`".to_string(),
        0xBD => "-".to_string(),
        0xBB => "=".to_string(),
        0xDB => "[".to_string(),
        0xDD => "]".to_string(),
        _ => format!("VK_{:02X}", slot),
    }
}

pub fn slot_to_display_name(slot: usize) -> String {
    match slot {
        SLOT_MOUSE_LMB => "Chuột Trái (LMB)".to_string(),
        SLOT_MOUSE_RMB => "Chuột Phải (RMB)".to_string(),
        SLOT_MOUSE_MMB => "Chuột Giữa (MMB)".to_string(),
        SLOT_MOUSE_X1 => "Nút Hông Chuột 4 (X1)".to_string(),
        SLOT_MOUSE_X2 => "Nút Hông Chuột 5 (X2)".to_string(),
        _ => format!("Phím {}", slot_to_short_name(slot)),
    }
}

// ======================================================================================
// BACKGROUND GLOBAL RAW INPUT MONITOR (ZERO HOOKS / ZERO AV FALSE POSITIVES / 0% CPU IDLE)
// ======================================================================================

struct RawInputGlobalState {
    engine: Mutex<MacroAnalysisEngine>,
    enabled: AtomicBool,
    hook_ready: AtomicBool,
    status_note: Mutex<String>,
    hwnd_raw: AtomicIsize,
    start_instant: std::time::Instant,
}

static GLOBAL_RAW_STATE: OnceLock<Arc<RawInputGlobalState>> = OnceLock::new();

pub struct MacroMonitorHandle {
    state: Arc<RawInputGlobalState>,
}

impl MacroMonitorHandle {
    pub fn start() -> Self {
        let state = GLOBAL_RAW_STATE
            .get_or_init(|| {
                let st = Arc::new(RawInputGlobalState {
                    engine: Mutex::new(MacroAnalysisEngine::new()),
                    enabled: AtomicBool::new(true),
                    hook_ready: AtomicBool::new(false),
                    status_note: Mutex::new("Đang khởi tạo bộ đo nhịp Raw Input...".to_string()),
                    hwnd_raw: AtomicIsize::new(0),
                    start_instant: std::time::Instant::now(),
                });
                let st_bg = Arc::clone(&st);
                thread::Builder::new()
                    .name("raw-input-macro-monitor".to_string())
                    .spawn(move || raw_input_message_loop(st_bg))
                    .ok();
                st
            })
            .clone();

        Self { state }
    }

    pub fn is_enabled(&self) -> bool {
        self.state.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, on: bool) {
        self.state.enabled.store(on, Ordering::Relaxed);
    }

    pub fn clear(&self) {
        if let Ok(mut eng) = self.state.engine.lock() {
            eng.clear_all();
        }
    }

    pub fn snapshot(&self) -> MacroMonitorSnapshot {
        let active = self.state.enabled.load(Ordering::Relaxed);
        let ready = self.state.hook_ready.load(Ordering::Relaxed);
        let note = self
            .state
            .status_note
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        self.state
            .engine
            .lock()
            .map(|eng| eng.snapshot(active, ready, note.clone()))
            .unwrap_or_else(|_| MacroMonitorSnapshot {
                active,
                hook_ready: ready,
                status_note: note,
                ..Default::default()
            })
    }

    pub fn shutdown(&self) {
        let raw_h = self.state.hwnd_raw.load(Ordering::Relaxed);
        if raw_h != 0 {
            unsafe {
                let _ = PostMessageW(HWND(raw_h as *mut c_void), WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
    }
}

/// Drain newly detected macro spam alerts from any background thread (works even when UI is minimized!).
pub fn drain_global_webhook_alerts() -> Vec<MacroSpamAlert> {
    if let Some(st) = GLOBAL_RAW_STATE.get() {
        if let Ok(mut eng) = st.engine.lock() {
            return eng.drain_webhook_alerts();
        }
    }
    Vec::new()
}

fn raw_input_message_loop(state: Arc<RawInputGlobalState>) {
    set_thread_low_priority();

    unsafe {
        let hinst = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
        let class_name = to_wide_null("PcCheckProRawInputTimingSink");

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(raw_input_wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassExW(&wc);

        let hwnd = match CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR::null(),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            hinst,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                if let Ok(mut note) = state.status_note.lock() {
                    *note = format!("Không tạo được cửa sổ Raw Input: {}", e);
                }
                return;
            }
        };

        state.hwnd_raw.store(hwnd.0 as isize, Ordering::Relaxed);

        // Register BOTH Keyboard (0x01/0x06) and Mouse (0x01/0x02) with RIDEV_INPUTSINK
        // -> receives hardware + software (SendInput) timing even while playing fullscreen/background games!
        let devices = [
            RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x06, // Generic Desktop: Keyboard
                dwFlags: RIDEV_INPUTSINK,
                hwndTarget: hwnd,
            },
            RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x02, // Generic Desktop: Mouse
                dwFlags: RIDEV_INPUTSINK,
                hwndTarget: hwnd,
            },
        ];

        if let Err(e) = RegisterRawInputDevices(&devices, std::mem::size_of::<RAWINPUTDEVICE>() as u32) {
            if let Ok(mut note) = state.status_note.lock() {
                *note = format!("Không đăng ký được Raw Input: {}", e);
            }
            let _ = DestroyWindow(hwnd);
            return;
        }

        state.hook_ready.store(true, Ordering::Relaxed);
        if let Ok(mut note) = state.status_note.lock() {
            *note = "Đang giám sát nhịp bàn phím & chuột nền (Raw Input • 0% lag)".to_string();
        }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            DispatchMessageW(&msg);
        }

        let _ = DestroyWindow(hwnd);
        state.hwnd_raw.store(0, Ordering::Relaxed);
    }
}

unsafe extern "system" fn raw_input_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_INPUT {
        if let Some(state) = GLOBAL_RAW_STATE.get() {
            if state.enabled.load(Ordering::Relaxed) {
                handle_wm_input(state, HRAWINPUT(lparam.0 as *mut c_void));
            }
        }
        return LRESULT(0);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn handle_wm_input(state: &Arc<RawInputGlobalState>, hraw: HRAWINPUT) {
    let mut raw = RAWINPUT::default();
    let mut size = std::mem::size_of::<RAWINPUT>() as u32;
    let header_size = std::mem::size_of::<RAWINPUTHEADER>() as u32;

    let copied = GetRawInputData(
        hraw,
        RID_INPUT,
        Some(&mut raw as *mut RAWINPUT as *mut c_void),
        &mut size,
        header_size,
    );
    if copied == u32::MAX || copied < header_size {
        return;
    }

    let is_injected = raw.header.hDevice.0.is_null();
    let dw_type = raw.header.dwType;

    if dw_type == RIM_TYPEKEYBOARD.0 {
        let kb = raw.data.keyboard;
        let vk = kb.VKey as usize;
        // Skip invalid/synthetic orphan virtual key 0x00 and 0xFF
        if vk == 0 || vk >= 0xFE {
            return;
        }
        let is_up = (kb.Flags as u32 & RI_KEY_BREAK) != 0;
        let now_ms = state.start_instant.elapsed().as_secs_f64() * 1000.0;
        if let Ok(mut eng) = state.engine.lock() {
            eng.on_input_event(vk, !is_up, is_injected, now_ms);
        }
    } else if dw_type == RIM_TYPEMOUSE.0 {
        let mouse = raw.data.mouse;
        let btn_flags = mouse.Anonymous.Anonymous.usButtonFlags;
        // Fast-path exit: skip 100% of mouse move / scroll packets with ZERO lock contention!
        if btn_flags == 0 {
            return;
        }
        let interesting = btn_flags
            & (RI_MOUSE_LEFT_DOWN
                | RI_MOUSE_LEFT_UP
                | RI_MOUSE_RIGHT_DOWN
                | RI_MOUSE_RIGHT_UP
                | RI_MOUSE_MIDDLE_DOWN
                | RI_MOUSE_MIDDLE_UP
                | RI_MOUSE_BTN4_DOWN
                | RI_MOUSE_BTN4_UP
                | RI_MOUSE_BTN5_DOWN
                | RI_MOUSE_BTN5_UP);
        if interesting == 0 {
            return;
        }
        let now_ms = state.start_instant.elapsed().as_secs_f64() * 1000.0;
        let mut pt = POINT::default();
        let cursor_xy = if GetCursorPos(&mut pt).is_ok() {
            Some((pt.x, pt.y))
        } else {
            None
        };
        if let Ok(mut eng) = state.engine.lock() {
            if (btn_flags & RI_MOUSE_LEFT_DOWN) != 0 {
                eng.on_input_event_xy(SLOT_MOUSE_LMB, true, is_injected, cursor_xy, now_ms);
            }
            if (btn_flags & RI_MOUSE_LEFT_UP) != 0 {
                eng.on_input_event_xy(SLOT_MOUSE_LMB, false, is_injected, cursor_xy, now_ms);
            }
            if (btn_flags & RI_MOUSE_RIGHT_DOWN) != 0 {
                eng.on_input_event_xy(SLOT_MOUSE_RMB, true, is_injected, cursor_xy, now_ms);
            }
            if (btn_flags & RI_MOUSE_RIGHT_UP) != 0 {
                eng.on_input_event_xy(SLOT_MOUSE_RMB, false, is_injected, cursor_xy, now_ms);
            }
            if (btn_flags & RI_MOUSE_MIDDLE_DOWN) != 0 {
                eng.on_input_event(SLOT_MOUSE_MMB, true, is_injected, now_ms);
            }
            if (btn_flags & RI_MOUSE_MIDDLE_UP) != 0 {
                eng.on_input_event(SLOT_MOUSE_MMB, false, is_injected, now_ms);
            }
            if (btn_flags & RI_MOUSE_BTN4_DOWN) != 0 {
                eng.on_input_event(SLOT_MOUSE_X1, true, is_injected, now_ms);
            }
            if (btn_flags & RI_MOUSE_BTN4_UP) != 0 {
                eng.on_input_event(SLOT_MOUSE_X1, false, is_injected, now_ms);
            }
            if (btn_flags & RI_MOUSE_BTN5_DOWN) != 0 {
                eng.on_input_event(SLOT_MOUSE_X2, true, is_injected, now_ms);
            }
            if (btn_flags & RI_MOUSE_BTN5_UP) != 0 {
                eng.on_input_event(SLOT_MOUSE_X2, false, is_injected, now_ms);
            }
        }
    }
}

/// Comprehensive offline algorithm verification suite (invoked via `--test-macro-algo`).
pub fn run_algorithm_self_test() -> serde_json::Value {
    let mut results = Vec::new();
    let mut all_passed = true;

    // 1. Human natural fast R spamming (9-11 KPS with biological jitter ±18ms) -> MUST BE CLEAN!
    {
        let mut eng = MacroAnalysisEngine::new();
        let human_dts = [92.0, 118.0, 84.0, 131.0, 99.0, 146.0, 88.0, 112.0, 127.0, 95.0, 139.0, 104.0, 89.0, 122.0];
        let human_holds = [52.0, 64.0, 41.0, 71.0, 48.0, 62.0, 55.0, 44.0, 68.0, 51.0, 59.0, 46.0, 63.0, 54.0];
        let mut t = 1000.0;
        for (dt, hold) in human_dts.iter().zip(human_holds.iter()) {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + hold);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.is_empty();
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "human_fast_spam_R",
            "expected": "clean",
            "alerts": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 2. Holding R down continuously (Windows OS typematic auto-repeat every 31.25ms, NO KeyUp) -> MUST BE CLEAN!
    {
        let mut eng = MacroAnalysisEngine::new();
        let mut t = 1000.0;
        for _ in 0..40 {
            eng.on_input_event(0x52, true, false, t);
            t += 31.25;
        }
        eng.on_input_event(0x52, false, false, t);
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.is_empty();
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "hold_R_os_autorepeat",
            "expected": "clean",
            "alerts": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 3. Normal rapid sentence typing across different keys -> MUST BE CLEAN & NO live_key stored!
    {
        let mut eng = MacroAnalysisEngine::new();
        let text_vks = [0x48, 0x45, 0x4C, 0x4C, 0x4F, 0x20, 0x57, 0x4F, 0x52, 0x4C, 0x44, 0x31, 0x32, 0x33];
        let mut t = 1000.0;
        for (i, &vk) in text_vks.iter().enumerate() {
            eng.on_input_event(vk, true, false, t);
            eng.on_input_event(vk, false, false, t + 55.0 + ((i % 4) as f64 * 8.0));
            t += 95.0 + ((i % 5) as f64 * 17.0);
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.is_empty() && snap.live_key.is_none();
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "normal_typing_privacy",
            "expected": "clean_and_not_recorded",
            "alerts": snap.alerts.len(),
            "live_key_present": snap.live_key.is_some(),
            "passed": ok
        }));
    }

    // 4. Robotic medium-speed R macro (10 KPS, 100ms ± 0.9ms) -> MUST DETECT RoboticRegularity!
    {
        let mut eng = MacroAnalysisEngine::new();
        let dts = [100.2, 99.8, 100.5, 99.4, 100.1, 100.3, 99.7, 100.0, 99.9, 100.4, 99.6, 100.2];
        let mut t = 1000.0;
        for &dt in &dts {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 25.0);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.iter().any(|a| {
            a.key_name == "Phím R"
                && a.trigger_kind == MacroTriggerKind::RoboticRegularity
                && a.severity == Severity::Critical
        });
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "robotic_10kps_R_macro",
            "expected": "Critical RoboticRegularity on Phím R",
            "alerts": snap.alerts,
            "passed": ok
        }));
    }

    // 5. Robotic R macro WITH 1 OS lag spike (65ms ± 1ms + one 82ms spike) -> MUST STILL DETECT via MAD/inlier!
    {
        let mut eng = MacroAnalysisEngine::new();
        let dts = [65.1, 64.9, 65.2, 65.0, 82.0, 65.1, 64.8, 65.0, 65.2, 64.9, 65.0, 65.1];
        let mut t = 1000.0;
        for &dt in &dts {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 20.0);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.iter().any(|a| a.severity == Severity::Critical);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "robotic_R_macro_with_lag_spike",
            "expected": "Critical RoboticRegularity despite 1 spike",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 6. Superhuman randomized R spam (~24 KPS with ±7ms randomizer) -> MUST DETECT SuperhumanSpeed!
    {
        let mut eng = MacroAnalysisEngine::new();
        let dts = [36.0, 47.0, 39.0, 45.0, 38.0, 46.0, 41.0, 37.0, 48.0, 40.0, 44.0];
        let mut t = 1000.0;
        for &dt in &dts {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 18.0);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.iter().any(|a| {
            a.key_name == "Phím R"
                && a.trigger_kind == MacroTriggerKind::SuperhumanSpeed
                && a.severity == Severity::Critical
        });
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "superhuman_24kps_randomized_R",
            "expected": "Critical SuperhumanSpeed on Phím R",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 7. Software-injected SendInput R macro (hDevice=0, even randomized 85-145ms) -> MUST DETECT SoftwareInjected!
    {
        let mut eng = MacroAnalysisEngine::new();
        let dts = [90.0, 138.0, 105.0, 142.0, 88.0, 129.0];
        let mut t = 1000.0;
        for &dt in &dts {
            eng.on_input_event(0x52, true, true, t);
            eng.on_input_event(0x52, false, true, t + 45.0);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.iter().any(|a| {
            a.key_name == "Phím R"
                && a.trigger_kind == MacroTriggerKind::SoftwareInjected
                && a.severity == Severity::Critical
        });
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "software_sendinput_randomized_R",
            "expected": "Critical SoftwareInjected on Phím R",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 8. Robotic 2-key combo macro (R -> E repeating every 110ms ± 0.8ms) -> MUST DETECT MultiKeyComboMacro!
    {
        let mut eng = MacroAnalysisEngine::new();
        let mut t = 1000.0;
        for i in 0..5 {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 22.0);
            eng.on_input_event(0x45, true, false, t + 55.0 + (i as f64 * 0.2));
            eng.on_input_event(0x45, false, false, t + 77.0);
            t += 110.0 + ((i % 2) as f64 * 0.4);
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::MultiKeyComboMacro);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "combo_R_E_macro",
            "expected": "Critical MultiKeyComboMacro",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 9. Ultra-short fixed Macro Pulse (human 8 KPS randomized interval, but fixed 8.0ms ± 0.4ms hold!) -> MUST DETECT UltraShortMacroPulse!
    {
        let mut eng = MacroAnalysisEngine::new();
        let dts = [110.0, 142.0, 121.0, 136.0, 108.0, 149.0, 118.0, 133.0, 124.0, 138.0, 115.0];
        let mut t = 1000.0;
        for (i, &dt) in dts.iter().enumerate() {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 8.0 + ((i % 3) as f64 * 0.3));
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::UltraShortMacroPulse);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "ultra_short_pulse_R_macro",
            "expected": "Critical UltraShortMacroPulse on Phím R",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 10. Fixed Pixel Coordinate Auto-Clicker (17 mouse clicks at exact (640, 360) even with randomized interval!) -> MUST DETECT FixedCoordinateClick!
    {
        let mut eng = MacroAnalysisEngine::new();
        let dts = [125.0, 148.0, 112.0, 162.0, 134.0, 151.0, 119.0, 144.0, 137.0, 159.0, 128.0, 141.0, 116.0, 154.0, 132.0, 147.0, 123.0];
        let mut t = 1000.0;
        for &dt in &dts {
            eng.on_input_event_xy(SLOT_MOUSE_LMB, true, false, Some((640, 360)), t);
            eng.on_input_event_xy(SLOT_MOUSE_LMB, false, false, Some((640, 360)), t + 45.0);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::FixedCoordinateClick);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "fixed_coordinate_mouse_clicker",
            "expected": "FixedCoordinateClick on LMB (640,360)",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    serde_json::json!({
        "all_passed": all_passed,
        "cases": results
    })
}
