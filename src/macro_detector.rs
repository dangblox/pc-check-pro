use crate::models::{
    LiveComboTelemetry, LiveKeyTelemetry, MacroMonitorSnapshot, MacroSpamAlert, MacroTriggerKind,
    Severity,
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

#[link(name = "user32")]
extern "system" {
    fn MapVirtualKeyW(uCode: u32, uMapType: u32) -> u32;
}
const MAPVK_VSC_TO_VK: u32 = 1;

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
const MAX_COMBO_HISTORY: usize = 30;
const MAX_COMBO_MEMORY: usize = 48;
const COMBO_MEMORY_WINDOW_MS: f64 = 120_000.0;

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
    hold_ms: Option<f64>,
    injected: bool,
}

#[derive(Clone, Debug)]
struct ComboBurstSignature {
    slots: Vec<usize>,
    dts: Vec<f64>,
    ended_ms: f64,
}

pub struct MacroAnalysisEngine {
    slots: Vec<SlotTracker>,
    combo_history: VecDeque<ComboEvent>,
    combo_memory: VecDeque<ComboBurstSignature>,
    last_combo_alert_ms: f64,
    recent_injected_events: VecDeque<(usize, f64)>,
    last_injected_backspace_ms: f64,
    last_instant_inj_alert_ms: Option<f64>,
    last_mouse_snap: Option<(i32, i32, f64)>,
    recent_snap_triggers_ms: VecDeque<f64>,
    last_snap_alert_ms: Option<f64>,
    live_telemetry: Option<LiveKeyTelemetry>,
    live_combo: Option<LiveComboTelemetry>,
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
            combo_memory: VecDeque::with_capacity(MAX_COMBO_MEMORY + 2),
            last_combo_alert_ms: -100_000.0,
            recent_injected_events: VecDeque::with_capacity(32),
            last_injected_backspace_ms: -100_000.0,
            last_instant_inj_alert_ms: None,
            last_mouse_snap: None,
            recent_snap_triggers_ms: VecDeque::with_capacity(16),
            last_snap_alert_ms: None,
            live_telemetry: None,
            live_combo: None,
            alerts: Vec::new(),
            next_alert_id: 1,
            total_alerts_count: 0,
            critical_alerts_count: 0,
            total_injected_events: 0,
            pending_webhook_alerts: VecDeque::new(),
        }
    }

    #[allow(dead_code)]
    pub fn clear_all(&mut self) {
        for s in &mut self.slots {
            *s = SlotTracker::default();
        }
        self.combo_history.clear();
        self.combo_memory.clear();
        self.last_combo_alert_ms = -100_000.0;
        self.recent_injected_events.clear();
        self.last_injected_backspace_ms = -100_000.0;
        self.last_instant_inj_alert_ms = None;
        self.last_mouse_snap = None;
        self.recent_snap_triggers_ms.clear();
        self.last_snap_alert_ms = None;
        self.live_telemetry = None;
        self.live_combo = None;
        self.alerts.clear();
        self.total_alerts_count = 0;
        self.critical_alerts_count = 0;
        self.total_injected_events = 0;
        self.pending_webhook_alerts.clear();
    }

    /// Feed a raw key/button down or up event with monotonic millisecond timestamp `now_ms`.
    /// `is_injected` = true when Windows Raw Input reports `header.hDevice == NULL` (SendInput/AHK/macro).
    /// Feed an extreme single-packet mouse movement delta (|dx|+|dy| >= 140 raw counts)
    /// to detect Aimbot 1-frame teleport snaps or Snap-to-Click (<45ms) patterns with 0% normal-move CPU!
    pub fn on_mouse_snap(&mut self, dx: i32, dy: i32, now_ms: f64) {
        let mag = dx.abs() + dy.abs();
        if mag < 140 {
            return;
        }
        // Extreme single-packet teleport (>= 450 raw counts in 1 Raw Input packet)
        if mag >= 450 {
            self.register_snap_trigger(mag, 0.0, now_ms);
        } else {
            self.last_mouse_snap = Some((dx, dy, now_ms));
        }
    }

    fn register_snap_trigger(&mut self, snap_mag: i32, click_delay_ms: f64, now_ms: f64) {
        self.recent_snap_triggers_ms.push_back(now_ms);
        while let Some(&front) = self.recent_snap_triggers_ms.front() {
            if (now_ms - front) > 20_000.0 {
                self.recent_snap_triggers_ms.pop_front();
            } else {
                break;
            }
        }
        if self.recent_snap_triggers_ms.len() >= 3 {
            let cd_ok = self
                .last_snap_alert_ms
                .map(|p| (now_ms - p) >= 8_000.0)
                .unwrap_or(true);
            if cd_ok {
                self.last_snap_alert_ms = Some(now_ms);
                let count = self.recent_snap_triggers_ms.len();
                let detail = if click_delay_ms <= 0.5 {
                    format!(
                        "Phát hiện {} cú nhảy tâm tức thời phi vật lý ({} raw counts trong 1 gói) trong 20 giây — Nghi vấn Silent Aim / Aimbot Snap!",
                        count, snap_mag
                    )
                } else {
                    format!(
                        "Phát hiện {} cú giật tâm cực lớn ({} counts) kèm click bắn tức thì sau {:.1}ms (<45ms) trong 20 giây — Nghi vấn Aimbot / Triggerbot!",
                        count, snap_mag, click_delay_ms
                    )
                };
                self.record_alert(
                    "Quỹ Đạo Chuột (Aimbot Snap)".to_string(),
                    MacroTriggerKind::AimbotSnapTrigger,
                    Severity::Critical,
                    count as f64,
                    click_delay_ms,
                    0.0,
                    0.0,
                    0.0,
                    None,
                    None,
                    count,
                    false,
                    detail,
                    Vec::new(),
                );
            }
        }
    }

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
        // Ignore IME Unicode VK_PACKET (0xE7) & multimedia/browser keys (0xA6..=0xB7)
        // so Vietnamese IME (EVKey / UniKey) and volume keys NEVER trigger false positives!
        if slot == 0xE7 || (0xA6..=0xB7).contains(&slot) {
            return;
        }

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

            // Detect whether this software-injected event is a harmless Vietnamese IME (EVKey/UniKey) replacement:
            // EVKey/UniKey ALWAYS sends Backspace (0x08) first, followed within ~120ms by 1-2 replacement letters.
            let is_ime_artifact = if is_injected {
                if slot == 0x08 {
                    self.last_injected_backspace_ms = now_ms;
                    // Only allow Backspace itself to trigger if spammed >= 6 times rapidly in evaluate_slot
                    true
                } else {
                    (0x41..=0x5A).contains(&slot)
                        && (now_ms - self.last_injected_backspace_ms) <= 120.0
                }
            } else {
                false
            };

            let effective_injected = is_injected && !is_ime_artifact;
            if effective_injected {
                self.total_injected_events += 1;
                self.handle_instant_software_injection(slot, None, now_ms);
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
                injected: effective_injected,
                cursor_xy,
            });
            while self.slots[slot].taps.len() > MAX_KEY_SAMPLES {
                self.slots[slot].taps.pop_front();
            }

            // Check Snap-to-Click Aimbot / Triggerbot: LMB click within 45ms after a massive 1-packet mouse snap!
            if slot == SLOT_MOUSE_LMB {
                if let Some((sdx, sdy, snap_ts)) = self.last_mouse_snap.take() {
                    let delay = now_ms - snap_ts;
                    if (0.0..=45.0).contains(&delay) {
                        self.register_snap_trigger(sdx.abs() + sdy.abs(), delay, now_ms);
                    }
                }
            }

            // Analyze this single key/button burst
            self.evaluate_slot(slot, is_mouse_slot, now_ms);

            // Track cross-key rapid combo sequences (only while rapid < 420ms; archive burst fingerprint on idle!)
            if let Some(last_c) = self.combo_history.back() {
                if (now_ms - last_c.down_ms) > 420.0 {
                    self.archive_combo_burst(last_c.down_ms);
                    self.combo_history.clear();
                }
            }
            self.combo_history.push_back(ComboEvent {
                slot,
                down_ms: now_ms,
                hold_ms: None,
                injected: effective_injected,
            });
            while self.combo_history.len() > MAX_COMBO_HISTORY {
                self.combo_history.pop_front();
            }
            self.evaluate_combo_sequence(now_ms);
        } else {
            // KeyUp / ButtonUp: record hold duration on the latest tap of this slot & combo_history
            if self.slots[slot].is_down {
                let hold = (now_ms - self.slots[slot].last_down_ms).max(0.05);
                self.slots[slot].is_down = false;
                let mut was_effective_injected = false;
                if let Some(last) = self.slots[slot].taps.back_mut() {
                    was_effective_injected = last.injected;
                    if last.hold_ms.is_none() && hold < 2000.0 {
                        last.hold_ms = Some(hold);
                    }
                }
                if hold < 2000.0 {
                    for ev in self.combo_history.iter_mut().rev() {
                        if ev.slot == slot && ev.hold_ms.is_none() {
                            ev.hold_ms = Some(hold);
                            break;
                        }
                    }
                }
                // INSTANT 1-SHOT CATCH: even a SINGLE non-IME software-injected key released in <= 12ms
                // (e.g. Auto-Parry / 1-tap macro firing a synthetic SendInput pulse!) is flagged immediately!
                if was_effective_injected && hold <= 12.0 {
                    self.handle_instant_software_injection(slot, Some(hold), now_ms);
                }
                // Re-evaluate single-key ultra-short pulse as soon as >= 5 taps complete
                if self.slots[slot].taps.len() >= 5 {
                    self.evaluate_slot(slot, is_mouse_slot, now_ms);
                }
                // Check first-burst ultra-short hardware combo holds (>= 3 distinct keys all held <= 12ms!)
                if self.combo_history.len() >= 3 {
                    self.evaluate_combo_ultrashort_holds(now_ms);
                }
            }
        }
    }

    /// Catches software-injected (SendInput / keybd_event / AHK / Python / macro tool) keys
    /// IMMEDIATELY when fired anywhere on Windows — no focus, no text box, no waiting for 4 identical taps!
    fn handle_instant_software_injection(
        &mut self,
        slot: usize,
        completed_hold_ms: Option<f64>,
        now_ms: f64,
    ) {
        if completed_hold_ms.is_none() {
            self.recent_injected_events.push_back((slot, now_ms));
            while let Some(&(_, ts)) = self.recent_injected_events.front() {
                if (now_ms - ts) > 2500.0 {
                    self.recent_injected_events.pop_front();
                } else {
                    break;
                }
            }
        }

        let count = self.recent_injected_events.len();
        let key_name = slot_to_display_name(slot);

        // Immediately surface live telemetry even on the very 1st injected key!
        if count == 1 && completed_hold_ms.is_none() {
            self.live_telemetry = Some(LiveKeyTelemetry {
                key_name: key_name.clone(),
                current_rate_per_sec: 1.0,
                peak_rate_per_sec: 1.0,
                avg_interval_ms: 0.0,
                stddev_ms: None,
                mad_ms: None,
                entropy_bits: None,
                avg_hold_ms: None,
                hold_stddev_ms: None,
                burst_taps: 1,
                is_software_injected: true,
                severity: Severity::High,
                status_text: "PHÁT HIỆN PHÍM GIẢ LẬP SendInput (hDevice=0)!".to_string(),
                recent_intervals_ms: Vec::new(),
            });
            return;
        }

        // Trigger Critical alert immediately when:
        //  - >= 2 non-IME injected keys/buttons fired within 2.5s (same key OR combo like I->O, 1->Z, even 0ms!), OR
        //  - even 1 single non-IME injected key finished with a machine-short hold <= 12ms!
        let trigger_now = count >= 2 || completed_hold_ms.map(|h| h <= 12.0).unwrap_or(false);
        if !trigger_now {
            return;
        }

        let cd_ok = self
            .last_instant_inj_alert_ms
            .map(|prev| (now_ms - prev) >= ALERT_COOLDOWN_MS)
            .unwrap_or(true);
        if !cd_ok {
            return;
        }

        let distinct: std::collections::HashSet<usize> = self
            .recent_injected_events
            .iter()
            .map(|&(s, _)| s)
            .collect();

        let mut dts: Vec<f64> = Vec::new();
        for pair in self.recent_injected_events.make_contiguous().windows(2) {
            let dt = (pair[1].1 - pair[0].1).max(0.05);
            if dt <= 2500.0 {
                dts.push(dt);
            }
        }
        let mean_ms = if dts.is_empty() {
            completed_hold_ms.unwrap_or(1.0)
        } else {
            dts.iter().sum::<f64>() / dts.len() as f64
        };
        let rate = if mean_ms > 0.05 {
            (1000.0 / mean_ms).min(200.0)
        } else {
            200.0
        };
        let sd = if dts.len() >= 2 {
            let v = dts.iter().map(|x| (x - mean_ms).powi(2)).sum::<f64>() / dts.len() as f64;
            v.sqrt()
        } else {
            0.0
        };
        let vis: Vec<f32> = dts.iter().rev().take(16).rev().map(|&v| v as f32).collect();

        let (label, detail) = if let Some(hold) = completed_hold_ms {
            if count <= 1 {
                (
                    key_name.clone(),
                    format!(
                        "{} vừa được TUNG RA TỨC THÌ bằng phần mềm giả lập (SendInput, hDevice=0, xung nhấn chỉ {:.1}ms) — Bắt ngay không cần gõ vào cửa sổ!",
                        key_name, hold
                    ),
                )
            } else {
                let seq = self
                    .recent_injected_events
                    .iter()
                    .rev()
                    .take(6)
                    .rev()
                    .map(|&(s, _)| slot_to_short_name(s))
                    .collect::<Vec<_>>()
                    .join(" → ");
                (
                    if distinct.len() >= 2 {
                        format!("Macro {}", seq)
                    } else {
                        key_name.clone()
                    },
                    format!(
                        "Phát hiện {} phím GIẢ LẬP PHẦN MỀM ({}, SendInput hDevice=0, cách nhau TB {:.1}ms) ngay khi tung phím!",
                        count, seq, mean_ms
                    ),
                )
            }
        } else if distinct.len() >= 2 {
            let seq = self
                .recent_injected_events
                .iter()
                .rev()
                .take(6)
                .rev()
                .map(|&(s, _)| slot_to_short_name(s))
                .collect::<Vec<_>>()
                .join(" → ");
            (
                format!("Macro {}", seq),
                format!(
                    "Tổ hợp {} ({} phím giả lập SendInput hDevice=0, cách nhau TB {:.1}ms) vừa được phần mềm Macro tung ra tức thì!",
                    seq, count, mean_ms
                ),
            )
        } else {
            (
                key_name.clone(),
                format!(
                    "{} vừa bị phần mềm Macro tung ra {} lần liên tiếp (SendInput hDevice=0, TB {:.1}ms)!",
                    key_name, count, mean_ms
                ),
            )
        };

        // Update live telemetry immediately so the user sees it on Tổng Quan right away!
        if distinct.len() >= 2 {
            let seq = self
                .recent_injected_events
                .iter()
                .rev()
                .take(6)
                .rev()
                .map(|&(s, _)| slot_to_short_name(s))
                .collect::<Vec<_>>()
                .join(" → ");
            self.live_combo = Some(LiveComboTelemetry {
                sequence_label: seq,
                step_count: count,
                actions_per_sec: rate,
                avg_step_ms: mean_ms,
                rhythm_stddev_ms: sd,
                severity: Severity::Critical,
                status_text: "MACRO GIẢ LẬP SendInput (BẮT TỨC THÌ)!".to_string(),
                recent_intervals_ms: vis.clone(),
            });
        } else {
            self.live_telemetry = Some(LiveKeyTelemetry {
                key_name: key_name.clone(),
                current_rate_per_sec: rate,
                peak_rate_per_sec: rate,
                avg_interval_ms: mean_ms,
                stddev_ms: Some(sd),
                mad_ms: Some(sd),
                entropy_bits: None,
                avg_hold_ms: completed_hold_ms,
                hold_stddev_ms: None,
                burst_taps: count,
                is_software_injected: true,
                severity: Severity::Critical,
                status_text: "MACRO GIẢ LẬP SendInput (BẮT TỨC THÌ)!".to_string(),
                recent_intervals_ms: vis.clone(),
            });
        }

        self.last_instant_inj_alert_ms = Some(now_ms);
        self.slots[slot].last_alert_ms = Some(now_ms);
        self.record_alert(
            label,
            MacroTriggerKind::SoftwareInjected,
            Severity::Critical,
            rate,
            mean_ms,
            sd,
            sd,
            compute_shannon_entropy(&dts, 2.0),
            completed_hold_ms,
            None,
            count,
            true,
            detail,
            vis,
        );
    }

    /// Catches hardware/driver 1-button combo macros on the VERY FIRST FIRE when >= 3 distinct keys
    /// in a rapid burst all have sub-human ultra-short machine hold pulses (<= 12ms)!
    fn evaluate_combo_ultrashort_holds(&mut self, now_ms: f64) {
        if (now_ms - self.last_combo_alert_ms) < ALERT_COOLDOWN_MS {
            return;
        }
        let len = self.combo_history.len();
        let take_n = len.min(8);
        let tail: Vec<&ComboEvent> = self.combo_history.iter().skip(len - take_n).collect();
        let completed: Vec<(&ComboEvent, f64)> = tail
            .iter()
            .filter_map(|&e| e.hold_ms.map(|h| (e, h)))
            .collect();
        if completed.len() < 3 {
            return;
        }
        let distinct: std::collections::HashSet<usize> =
            completed.iter().map(|(e, _)| e.slot).collect();
        if distinct.len() < 3 {
            return;
        }
        let span = completed.last().unwrap().0.down_ms - completed.first().unwrap().0.down_ms;
        if span > 700.0 {
            return;
        }
        let holds: Vec<f64> = completed.iter().map(|(_, h)| *h).collect();
        let mean_hold = holds.iter().sum::<f64>() / holds.len() as f64;
        let hold_var =
            holds.iter().map(|x| (x - mean_hold).powi(2)).sum::<f64>() / holds.len() as f64;
        let hold_sd = hold_var.sqrt();
        let all_micro_holds = holds.iter().all(|&h| h <= 12.0);
        let four_key_tight = completed.len() >= 4 && mean_hold <= 14.0 && hold_sd <= 2.5;

        if all_micro_holds || four_key_tight {
            self.last_combo_alert_ms = now_ms;
            let seq_lbl = completed
                .iter()
                .map(|(e, _)| slot_to_short_name(e.slot))
                .collect::<Vec<_>>()
                .join(" → ");
            let mut dts = Vec::new();
            for pair in completed.windows(2) {
                dts.push((pair[1].0.down_ms - pair[0].0.down_ms).max(0.05));
            }
            let step_mean = if dts.is_empty() {
                0.0
            } else {
                dts.iter().sum::<f64>() / dts.len() as f64
            };
            let aps = if span > 1.0 {
                ((completed.len() - 1) as f64) * 1000.0 / span
            } else {
                200.0
            };
            let detail = format!(
                "Tổ hợp {} ({} phím khác nhau) đều có thời gian giữ phím siêu ngắn kiểu máy (TB {:.1}ms ± {:.2}ms) — Bắt Macro Combo 1 nút ngay lần tung đầu tiên!",
                seq_lbl,
                distinct.len(),
                mean_hold,
                hold_sd
            );
            let vis: Vec<f32> = dts.iter().map(|&v| v as f32).collect();
            self.live_combo = Some(LiveComboTelemetry {
                sequence_label: seq_lbl.clone(),
                step_count: completed.len(),
                actions_per_sec: aps,
                avg_step_ms: step_mean,
                rhythm_stddev_ms: hold_sd,
                severity: Severity::Critical,
                status_text: "XUNG GIỮ PHÍM SIÊU NGẮN (MACRO COMBO)!".to_string(),
                recent_intervals_ms: vis.clone(),
            });
            self.record_alert(
                format!("Combo {}", seq_lbl),
                MacroTriggerKind::RoboticComboRhythm,
                Severity::Critical,
                aps,
                step_mean,
                hold_sd,
                hold_sd,
                compute_shannon_entropy(&dts, 2.0),
                Some(mean_hold),
                Some(hold_sd),
                completed.len(),
                completed.iter().any(|(e, _)| e.injected),
                detail,
                vis,
            );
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
        let mut flights: Vec<f64> = Vec::with_capacity(n_taps);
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
                if dt >= 0.0 && dt <= 650.0 {
                    intervals.push(dt.max(0.05));
                }
                // Release-to-next-press ("Flight Time") — catches macros that randomize Hold time
                // while keeping a fixed Sleep(X) between KeyUp and next KeyDown!
                if let Some(prev_hold) = taps[idx - 1].hold_ms {
                    let flight = t.down_ms - (taps[idx - 1].down_ms + prev_hold);
                    if (0.5..=500.0).contains(&flight) {
                        flights.push(flight);
                    }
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

        // Rule 4: Ultra-short fixed Macro Pulse (fast-trigger at >= 5 taps if hold <= 10ms, or >= 9 taps if hold <= 14ms!)
        if detected.is_none() && holds.len() >= 5 && mean_ms <= 380.0 {
            if let (Some(hm), Some(hs)) = (avg_hold_ms, hold_stddev_ms) {
                let fast_ultra_short = holds.len() >= 5 && hm <= 10.0 && hs <= 2.2;
                let steady_short = holds.len() >= 9 && hm <= 14.0 && hs <= 2.4;
                if fast_ultra_short || steady_short {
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

        // Rule 6: Uniform Randomizer ("Humanized Macro") Detector
        // Catches cheats using Sleep(Random(a, b)) to dodge simple StdDev checks!
        // Uniform U(a,b) has excess kurtosis ~ -1.20, skewness ~ 0, range/stddev ~ sqrt(12) = 3.464.
        if detected.is_none() && intervals.len() >= 18 && mean_ms <= 240.0 && stddev_ms >= 4.0 {
            let (skew, ex_kurt, range_sd) = compute_distribution_shape(&intervals, mean_ms, stddev_ms);
            let tight_hold = hold_stddev_ms.map(|hs| hs <= 3.2).unwrap_or(false);
            let uniform_box = ex_kurt <= -0.95
                && skew.abs() <= 0.30
                && (3.05..=3.85).contains(&range_sd);
            if uniform_box && (tight_hold || (intervals.len() >= 22 && ex_kurt <= -1.05)) {
                detected = Some((
                    MacroTriggerKind::UniformRandomizerMacro,
                    Severity::High,
                    format!(
                        "{} có phân bố nhịp kiểu hộp Uniform nhân tạo ({} nhịp, TB {:.1}ms ± {:.1}ms, Kurtosis {:.2}, Skew {:.2}) — Nghi vấn Macro gắn Randomizer giả người!",
                        key_name, n_taps, mean_ms, stddev_ms, ex_kurt, skew
                    ),
                ));
            }
        }

        // Rule 7 (SMART): Fixed Release-to-Press Flight Time ("Sleep(X) after KeyUp") Detector!
        // Defeats smart macros that randomize Hold duration (e.g. 20..50ms) to break Down-to-Down StdDev
        // while still waiting a constant Sleep(X)ms between releasing the key and pressing it again!
        if detected.is_none() && flights.len() >= 10 && mean_ms <= 360.0 {
            let fm = flights.iter().sum::<f64>() / flights.len() as f64;
            let fvar = flights.iter().map(|x| (x - fm).powi(2)).sum::<f64>() / flights.len() as f64;
            let fsd = fvar.sqrt();
            let (_, fmad, finlier) = compute_robust_regularity(&flights);
            if fm <= 300.0 && (fsd <= 2.2 || (fmad <= 1.1 && finlier >= 0.85)) {
                detected = Some((
                    MacroTriggerKind::RoboticRegularity,
                    Severity::Critical,
                    format!(
                        "{} có khoảng nghỉ thả→nhấn (Flight Time) cố định như máy ({:.1}ms ± {:.2}ms, MAD ±{:.2}ms qua {} nhịp) dù thời gian giữ phím thay đổi — Dấu hiệu Macro né StdDev!",
                        key_name, fm, fsd, fmad, flights.len()
                    ),
                ));
            }
        }

        // Rule 8 (SMART): Same-Key Alternating 2-Phase Rhythm Macro (e.g. 40ms -> 120ms -> 40ms -> 120ms)!
        // Defeats macros that deliberately alternate 2 delays on the same key to inflate overall StdDev!
        if detected.is_none() && intervals.len() >= 12 && mean_ms <= 320.0 && stddev_ms > 5.0 {
            let evens: Vec<f64> = intervals.iter().step_by(2).copied().collect();
            let odds: Vec<f64> = intervals.iter().skip(1).step_by(2).copied().collect();
            if evens.len() >= 6 && odds.len() >= 6 {
                let em = evens.iter().sum::<f64>() / evens.len() as f64;
                let om = odds.iter().sum::<f64>() / odds.len() as f64;
                let esd = (evens.iter().map(|x| (x - em).powi(2)).sum::<f64>() / evens.len() as f64).sqrt();
                let osd = (odds.iter().map(|x| (x - om).powi(2)).sum::<f64>() / odds.len() as f64).sqrt();
                if (em - om).abs() >= 12.0 && esd <= 2.2 && osd <= 2.2 {
                    detected = Some((
                        MacroTriggerKind::RoboticRegularity,
                        Severity::Critical,
                        format!(
                            "{} lặp nhịp 2 pha xen kẽ y hệt máy ([{:.1}ms ± {:.2}ms] ↔ [{:.1}ms ± {:.2}ms] qua {} nhịp) — Dấu hiệu Macro giả lập lệch nhịp!",
                            key_name, em, esd, om, osd, intervals.len()
                        ),
                    ));
                }
            }
        }

        // Rule 9 (SMART): Sustained High-Speed Zero-Fatigue Drift + Tight Hold Macro (jittered ±6-8ms macro)
        if detected.is_none() && intervals.len() >= 18 && mean_ms <= 105.0 && stddev_ms <= 8.5 {
            if let Some(hs) = hold_stddev_ms {
                let half = intervals.len() / 2;
                let m1 = intervals[..half].iter().sum::<f64>() / half as f64;
                let m2 = intervals[half..].iter().sum::<f64>() / (intervals.len() - half) as f64;
                if hs <= 3.0 && (m1 - m2).abs() <= 3.2 {
                    detected = Some((
                        MacroTriggerKind::UniformRandomizerMacro,
                        Severity::High,
                        format!(
                            "{} duy trì tốc độ cao {:.1}/s suốt {} nhịp không mỏi tay (lệch nửa đầu/sau chỉ {:.1}ms, giữ phím ±{:.2}ms) — Nghi vấn Macro gắn nhiễu nhẹ!",
                            key_name, inst_rate, n_taps, (m1 - m2).abs(), hs
                        ),
                    ));
                }
            }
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

    /// Archives a completed 3-to-8 key gaming combo burst so identical-rhythm 1-button macro combos
    /// replayed across separate fights (seconds/minutes apart!) are caught immediately.
    fn archive_combo_burst(&mut self, ended_ms: f64) {
        let len = self.combo_history.len();
        if !(3..=8).contains(&len) {
            return;
        }
        let slots: Vec<usize> = self.combo_history.iter().map(|e| e.slot).collect();
        let distinct: std::collections::HashSet<usize> = slots.iter().copied().collect();
        if distinct.len() < 2 {
            return;
        }
        let mut dts = Vec::with_capacity(len - 1);
        for i in 1..len {
            let dt = self.combo_history[i].down_ms - self.combo_history[i - 1].down_ms;
            if dt < 0.0 || dt > 300.0 {
                return;
            }
            dts.push(dt.max(0.05));
        }
        let mean = dts.iter().sum::<f64>() / dts.len() as f64;
        if mean > 210.0 {
            return;
        }

        // Purge expired signatures older than 120s
        while let Some(front) = self.combo_memory.front() {
            if (ended_ms - front.ended_ms) > COMBO_MEMORY_WINDOW_MS {
                self.combo_memory.pop_front();
            } else {
                break;
            }
        }
        self.combo_memory.push_back(ComboBurstSignature {
            slots,
            dts,
            ended_ms,
        });
        while self.combo_memory.len() > MAX_COMBO_MEMORY {
            self.combo_memory.pop_front();
        }
    }

    /// Multi-layer Key-Combo Rhythm Detector:
    ///   A. Phase-aligned repeating combo cycles (2..=5 keys, catches asymmetric rhythms like 25ms/140ms!)
    ///   B. Cross-fight identical-rhythm combo replay (3..=8 keys replayed seconds later within +-2.2ms!)
    ///   C. Single-burst absurdly uniform multi-key rhythm (StdDev <= 2ms) or sub-human micro-staggered burst!
    fn evaluate_combo_sequence(&mut self, now_ms: f64) {
        let len = self.combo_history.len();
        if len < 3 {
            return;
        }

        // Update Live Combo Telemetry for active multi-key chains (>= 4 rapid events, >= 2 distinct keys)
        if len >= 4 {
            let take_n = len.min(12);
            let recent: Vec<&ComboEvent> = self.combo_history.iter().skip(len - take_n).collect();
            let distinct: std::collections::HashSet<usize> = recent.iter().map(|e| e.slot).collect();
            if distinct.len() >= 2 {
                let mut dts = Vec::with_capacity(take_n - 1);
                for i in 1..take_n {
                    let dt = recent[i].down_ms - recent[i - 1].down_ms;
                    if dt >= 0.0 && dt <= 420.0 {
                        dts.push(dt.max(0.05));
                    }
                }
                if dts.len() >= 3 {
                    let mean = dts.iter().sum::<f64>() / dts.len() as f64;
                    let var = dts.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / dts.len() as f64;
                    let sd = var.sqrt();
                    let span = recent[take_n - 1].down_ms - recent[0].down_ms;
                    let aps = if span > 1.0 {
                        ((take_n - 1) as f64) * 1000.0 / span
                    } else {
                        0.0
                    };
                    if mean <= 280.0 {
                        let seq_lbl = recent
                            .iter()
                            .rev()
                            .take(6)
                            .rev()
                            .map(|e| slot_to_short_name(e.slot))
                            .collect::<Vec<_>>()
                            .join(" → ");
                        let (sev, st) = if sd <= 2.2 && dts.len() >= 5 {
                            (Severity::Critical, "NHỊP TỔ HỢP ĐỀU VÔ LÝ!".to_string())
                        } else if aps >= 20.0 && dts.len() >= 5 {
                            (Severity::High, format!("Xả tổ hợp cực nhanh ({:.1}/s)", aps))
                        } else {
                            (Severity::Clean, "Nhịp tổ hợp tự nhiên".to_string())
                        };
                        self.live_combo = Some(LiveComboTelemetry {
                            sequence_label: seq_lbl,
                            step_count: take_n,
                            actions_per_sec: aps,
                            avg_step_ms: mean,
                            rhythm_stddev_ms: sd,
                            severity: sev,
                            status_text: st,
                            recent_intervals_ms: dts.iter().map(|&v| v as f32).collect(),
                        });
                    }
                }
            }
        }

        if (now_ms - self.last_combo_alert_ms) < ALERT_COOLDOWN_MS {
            return;
        }

        // LAYER B: Cross-Fight Identical-Rhythm Combo Replay (3..=8 keys matching a prior burst!)
        if (3..=8).contains(&len) && !self.combo_memory.is_empty() {
            let cur_slots: Vec<usize> = self.combo_history.iter().map(|e| e.slot).collect();
            let distinct: std::collections::HashSet<usize> = cur_slots.iter().copied().collect();
            if distinct.len() >= 2 {
                let mut cur_dts = Vec::with_capacity(len - 1);
                let mut valid_cur = true;
                for i in 1..len {
                    let dt = self.combo_history[i].down_ms - self.combo_history[i - 1].down_ms;
                    if dt < 0.0 || dt > 300.0 {
                        valid_cur = false;
                        break;
                    }
                    cur_dts.push(dt.max(0.05));
                }
                if valid_cur {
                    let max_tol = if len >= 4 { 4.2 } else { 3.5 };
                    let mean_tol = if len >= 4 { 2.3 } else { 2.0 };
                    let needed_prev_matches = if len >= 4 { 1usize } else { 2usize };

                    let mut match_count = 0usize;
                    let mut best_mean_err = f64::MAX;
                    for prev in &self.combo_memory {
                        if (now_ms - prev.ended_ms) < 500.0 || (now_ms - prev.ended_ms) > COMBO_MEMORY_WINDOW_MS {
                            continue;
                        }
                        if prev.slots == cur_slots && prev.dts.len() == cur_dts.len() {
                            let mut max_err = 0.0_f64;
                            let mut sum_err = 0.0_f64;
                            for (a, b) in prev.dts.iter().zip(cur_dts.iter()) {
                                let err = (a - b).abs();
                                if err > max_err {
                                    max_err = err;
                                }
                                sum_err += err;
                            }
                            let mean_err = sum_err / cur_dts.len() as f64;
                            if max_err <= max_tol && mean_err <= mean_tol {
                                match_count += 1;
                                if mean_err < best_mean_err {
                                    best_mean_err = mean_err;
                                }
                            }
                        }
                    }

                    if match_count >= needed_prev_matches {
                        self.last_combo_alert_ms = now_ms;
                        let combo_label = format!(
                            "Combo {}",
                            cur_slots
                                .iter()
                                .map(|&s| slot_to_short_name(s))
                                .collect::<Vec<_>>()
                                .join(" → ")
                        );
                        let step_mean = cur_dts.iter().sum::<f64>() / cur_dts.len() as f64;
                        let span = self.combo_history[len - 1].down_ms - self.combo_history[0].down_ms;
                        let aps = if span > 1.0 { ((len - 1) as f64) * 1000.0 / span } else { 0.0 };
                        let any_inj = self.combo_history.iter().any(|e| e.injected);
                        let dts_txt = cur_dts
                            .iter()
                            .map(|v| format!("{:.0}ms", v))
                            .collect::<Vec<_>>()
                            .join(" → ");
                        let detail = format!(
                            "{} được bấm lại {} lần cách nhau nhưng nhịp từng bước khớp y hệt [{}] (sai lệch TB chỉ ±{:.2}ms) — Dấu hiệu Macro Combo 1 nút!",
                            combo_label,
                            match_count + 1,
                            dts_txt,
                            best_mean_err
                        );
                        let vis: Vec<f32> = cur_dts.iter().map(|&v| v as f32).collect();
                        if let Some(ref mut lc) = self.live_combo {
                            lc.severity = Severity::Critical;
                            lc.status_text = "TRÙNG KHỚP NHỊP MACRO 1 NÚT!".to_string();
                        }
                        self.record_alert(
                            combo_label,
                            MacroTriggerKind::ComboReplayFingerprint,
                            Severity::Critical,
                            aps,
                            step_mean,
                            best_mean_err,
                            best_mean_err,
                            compute_shannon_entropy(&cur_dts, 2.0),
                            None,
                            None,
                            len,
                            any_inj,
                            detail,
                            vis,
                        );
                        return;
                    }
                }
            }
        }

        // LAYER A: Phase-Aligned Repeating Combo Cycles (k = 2..=5 keys; catches asymmetric 25ms/140ms macros!)
        for k in 2usize..=5usize {
            let min_cycles = if k == 2 { 4usize } else { 3usize };
            let needed = k * min_cycles;
            if len < needed {
                continue;
            }
            let tail: Vec<&ComboEvent> = self.combo_history.iter().skip(len - needed).collect();
            let pattern: Vec<usize> = tail[..k].iter().map(|e| e.slot).collect();
            if pattern.iter().all(|&s| s == pattern[0]) {
                continue;
            }
            if !tail.iter().enumerate().all(|(i, ev)| ev.slot == pattern[i % k]) {
                continue;
            }

            let mut step_dts = Vec::with_capacity(needed - 1);
            let mut phase_buckets: Vec<Vec<f64>> = vec![Vec::new(); k];
            let mut valid = true;
            for i in 1..needed {
                let dt = tail[i].down_ms - tail[i - 1].down_ms;
                if dt < 0.0 || dt > 420.0 {
                    valid = false;
                    break;
                }
                let cdt = dt.max(0.05);
                step_dts.push(cdt);
                phase_buckets[(i - 1) % k].push(cdt);
            }
            if !valid {
                continue;
            }

            let mut cycle_dts = Vec::with_capacity(min_cycles - 1);
            for c in 1..min_cycles {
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

            // Compute per-phase StdDev (defeats asymmetric alternating delays like 25ms -> 140ms -> 25ms -> 140ms!)
            let mut max_phase_sd = 0.0_f64;
            let mut sum_phase_sd = 0.0_f64;
            let mut phase_count = 0usize;
            for bucket in &phase_buckets {
                if bucket.len() >= 2 {
                    let pm = bucket.iter().sum::<f64>() / bucket.len() as f64;
                    let pv = bucket.iter().map(|x| (x - pm).powi(2)).sum::<f64>() / bucket.len() as f64;
                    let psd = pv.sqrt();
                    if psd > max_phase_sd {
                        max_phase_sd = psd;
                    }
                    sum_phase_sd += psd;
                    phase_count += 1;
                }
            }
            let avg_phase_sd = if phase_count > 0 {
                sum_phase_sd / phase_count as f64
            } else {
                999.0
            };

            let step_mean = step_dts.iter().sum::<f64>() / step_dts.len() as f64;
            let (_, step_mad, step_inlier) = compute_robust_regularity(&step_dts);
            let any_injected = tail.iter().filter(|e| e.injected).count() >= (needed / 2);

            let phase_limit_max = if k == 2 { 1.8 } else { 2.4 };
            let phase_limit_avg = if k == 2 { 1.4 } else { 1.8 };
            let cycle_limit = if k == 2 { 2.5 } else { 3.5 };

            let is_phase_robotic = phase_count == k
                && max_phase_sd <= phase_limit_max
                && avg_phase_sd <= phase_limit_avg
                && cycle_mean <= 720.0;

            let is_macro_combo = any_injected
                || actions_per_sec >= 22.0
                || (cycle_sd <= cycle_limit && cycle_mean <= 650.0)
                || is_phase_robotic
                || (step_mad <= 1.8 && step_inlier >= 0.85 && step_mean <= 180.0);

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
                let phase_note = if is_phase_robotic {
                    format!(", lệch từng pha chỉ ±{:.2}ms (lệch pha kiểu máy)", avg_phase_sd)
                } else {
                    String::new()
                };
                let detail = format!(
                    "Tổ hợp {} lặp {} vòng liên tiếp ở tốc độ {:.1} thao tác/s (chu kỳ TB {:.1}ms ± {:.2}ms{}{})!",
                    combo_label,
                    min_cycles,
                    actions_per_sec,
                    cycle_mean,
                    cycle_sd,
                    phase_note,
                    if any_injected { ", giả lập SendInput" } else { "" }
                );
                let recent_vis: Vec<f32> = step_dts.iter().map(|&v| v as f32).collect();
                if let Some(ref mut lc) = self.live_combo {
                    lc.severity = Severity::Critical;
                    lc.status_text = "COMBO MACRO LẶP NHỊP!".to_string();
                }
                self.record_alert(
                    combo_label,
                    MacroTriggerKind::MultiKeyComboMacro,
                    Severity::Critical,
                    actions_per_sec,
                    step_mean,
                    if is_phase_robotic { avg_phase_sd } else { cycle_sd },
                    step_mad,
                    compute_shannon_entropy(&step_dts, 2.0),
                    None,
                    None,
                    needed,
                    any_injected,
                    detail,
                    recent_vis,
                );
                return;
            }
        }

        // LAYER C: First-Burst Absurdly Uniform Multi-Key Rhythm (>= 7 keys, >= 3 distinct) OR Sub-Human Burst
        if len >= 5 {
            let take_n = len.min(10);
            let tail: Vec<&ComboEvent> = self.combo_history.iter().skip(len - take_n).collect();
            let distinct: std::collections::HashSet<usize> = tail.iter().map(|e| e.slot).collect();
            if distinct.len() >= 3 {
                let mut dts = Vec::with_capacity(take_n - 1);
                let mut all_valid = true;
                for i in 1..take_n {
                    let dt = tail[i].down_ms - tail[i - 1].down_ms;
                    if dt < 0.0 || dt > 280.0 {
                        all_valid = false;
                        break;
                    }
                    dts.push(dt.max(0.05));
                }
                if all_valid && !dts.is_empty() {
                    let mean = dts.iter().sum::<f64>() / dts.len() as f64;
                    let var = dts.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / dts.len() as f64;
                    let sd = var.sqrt();
                    let (_, mad, inlier) = compute_robust_regularity(&dts);
                    let span = tail[take_n - 1].down_ms - tail[0].down_ms;
                    let aps = if span > 1.0 { ((take_n - 1) as f64) * 1000.0 / span } else { 0.0 };
                    let any_inj = tail.iter().filter(|e| e.injected).count() >= 3;

                    // C1: >= 6 transitions across >= 3 distinct keys with absurdly uniform timing (<= 2.0ms StdDev)
                    let absurdly_uniform = dts.len() >= 6
                        && mean <= 240.0
                        && (sd <= 2.0 || (mad <= 1.0 && inlier >= 0.85));

                    // C2: >= 4 distinct keys bursting in <= 42ms total (avg <= 11ms per key)
                    let micro_stagger_burst =
                        distinct.len() >= 4 && dts.len() >= 4 && span <= 42.0 && mean <= 11.0;

                    if absurdly_uniform || micro_stagger_burst {
                        self.last_combo_alert_ms = now_ms;
                        let seq_lbl = format!(
                            "Chuỗi {}",
                            tail.iter()
                                .take(7)
                                .map(|e| slot_to_short_name(e.slot))
                                .collect::<Vec<_>>()
                                .join(" → ")
                        );
                        let detail = if micro_stagger_burst {
                            format!(
                                "{} xả {} phím khác nhau chỉ trong {:.1}ms (TB {:.1}ms/phím) — Xả tổ hợp siêu tốc phi vật lý!",
                                seq_lbl, distinct.len(), span, mean
                            )
                        } else {
                            format!(
                                "{} có nhịp chuyển giữa {} phím đều một cách vô lý (TB {:.1}ms, StdDev ±{:.2}ms, MAD ±{:.2}ms)!",
                                seq_lbl, take_n, mean, sd, mad
                            )
                        };
                        let vis: Vec<f32> = dts.iter().map(|&v| v as f32).collect();
                        if let Some(ref mut lc) = self.live_combo {
                            lc.severity = Severity::Critical;
                            lc.status_text = "TỔ HỢP PHÍM ĐỀU VÔ LÝ!".to_string();
                        }
                        self.record_alert(
                            seq_lbl,
                            MacroTriggerKind::RoboticComboRhythm,
                            Severity::Critical,
                            aps,
                            mean,
                            sd,
                            mad,
                            compute_shannon_entropy(&dts, 2.0),
                            None,
                            None,
                            take_n,
                            any_inj,
                            detail,
                            vis,
                        );
                    }
                }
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
            live_combo: self.live_combo.clone(),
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

/// Computes (skewness, excess_kurtosis, range_over_stddev) to distinguish machine Uniform(a,b)
/// randomizers (kurtosis ~ -1.2, skew ~ 0, range/sd ~ 3.46) from biological Log-Normal human timing.
fn compute_distribution_shape(intervals: &[f64], mean: f64, sd: f64) -> (f64, f64, f64) {
    if intervals.len() < 8 || sd <= 1e-6 {
        return (0.0, 0.0, 0.0);
    }
    let n = intervals.len() as f64;
    let mut m3 = 0.0_f64;
    let mut m4 = 0.0_f64;
    let mut min_v = f64::MAX;
    let mut max_v = f64::MIN;
    for &x in intervals {
        if x < min_v {
            min_v = x;
        }
        if x > max_v {
            max_v = x;
        }
        let z = (x - mean) / sd;
        let z2 = z * z;
        m3 += z2 * z;
        m4 += z2 * z2;
    }
    let skew = m3 / n;
    let excess_kurtosis = (m4 / n) - 3.0;
    let range_sd = (max_v - min_v) / sd;
    (skew, excess_kurtosis, range_sd)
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
    ui_ctx: Mutex<Option<eframe::egui::Context>>,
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
                    ui_ctx: Mutex::new(None),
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

    pub fn set_ui_repaint_ctx(&self, ctx: eframe::egui::Context) {
        if let Ok(mut slot) = self.state.ui_ctx.lock() {
            *slot = Some(ctx);
        }
    }

    #[allow(dead_code)]
    pub fn is_enabled(&self) -> bool {
        self.state.enabled.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn set_enabled(&self, on: bool) {
        self.state.enabled.store(on, Ordering::Relaxed);
    }

    #[allow(dead_code)]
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
        let mut vk = kb.VKey as usize;
        // Fallback: resolve MakeCode -> VKey for scancode-only SendInput(KEYEVENTF_SCANCODE) macros!
        if (vk == 0 || vk >= 0xFE) && kb.MakeCode != 0 {
            let mapped = MapVirtualKeyW(kb.MakeCode as u32, MAPVK_VSC_TO_VK) as usize;
            if mapped > 0 && mapped < 0xFE {
                vk = mapped;
            }
        }
        if vk == 0 || vk >= 0xFE {
            return;
        }
        let is_up = (kb.Flags as u32 & RI_KEY_BREAK) != 0;
        let now_ms = state.start_instant.elapsed().as_secs_f64() * 1000.0;
        let mut should_wake_ui = false;
        if let Ok(mut eng) = state.engine.lock() {
            let before_alerts = eng.total_alerts_count;
            let before_inj = eng.total_injected_events;
            eng.on_input_event(vk, !is_up, is_injected, now_ms);
            if eng.total_alerts_count > before_alerts || eng.total_injected_events > before_inj {
                should_wake_ui = true;
            }
        }
        if should_wake_ui {
            if let Ok(guard) = state.ui_ctx.try_lock() {
                if let Some(ref ctx) = *guard {
                    ctx.request_repaint();
                }
            }
        }
    } else if dw_type == RIM_TYPEMOUSE.0 {
        let mouse = raw.data.mouse;
        let btn_flags = mouse.Anonymous.Anonymous.usButtonFlags;
        // Ultra-fast zero-lock check for massive single-packet Aimbot snaps (99.95% of normal moves skip lock!)
        if mouse.usFlags.0 == 0 {
            let snap_mag = mouse.lLastX.abs() + mouse.lLastY.abs();
            if snap_mag >= 140 {
                let now_ms = state.start_instant.elapsed().as_secs_f64() * 1000.0;
                if let Ok(mut eng) = state.engine.try_lock() {
                    eng.on_mouse_snap(mouse.lLastX, mouse.lLastY, now_ms);
                }
            }
        }
        // Fast-path exit: skip 100% of normal mouse move / scroll packets with ZERO lock contention!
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
        let mut should_wake_ui = false;
        if let Ok(mut eng) = state.engine.lock() {
            let before_alerts = eng.total_alerts_count;
            let before_inj = eng.total_injected_events;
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
            if eng.total_alerts_count > before_alerts || eng.total_injected_events > before_inj {
                should_wake_ui = true;
            }
        }
        if should_wake_ui {
            if let Ok(guard) = state.ui_ctx.try_lock() {
                if let Some(ref ctx) = *guard {
                    ctx.request_repaint();
                }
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

    // 11. Uniform Randomizer ("Humanized Macro") R spam (20 taps U(70,130) + constant 20ms hold) -> MUST DETECT UniformRandomizerMacro!
    {
        let mut eng = MacroAnalysisEngine::new();
        // Evenly distributed values spanning [70..130] (exact box-uniform signature, bypasses StdDev < 5ms!)
        let dts = [
            72.0, 128.0, 84.0, 116.0, 96.0, 104.0, 76.0, 124.0, 88.0, 112.0,
            70.0, 130.0, 92.0, 108.0, 80.0, 120.0, 99.0, 101.0, 74.0, 126.0,
        ];
        let mut t = 1000.0;
        for &dt in &dts {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 20.0);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::UniformRandomizerMacro);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "uniform_randomizer_macro_R",
            "expected": "UniformRandomizerMacro on Phím R",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 12. Aimbot Snap-to-Click (3 massive 220-count single-packet snaps followed within 18ms by LMB click) -> MUST DETECT AimbotSnapTrigger!
    {
        let mut eng = MacroAnalysisEngine::new();
        let mut t = 1000.0;
        for _ in 0..3 {
            eng.on_mouse_snap(210, -40, t);
            eng.on_input_event_xy(SLOT_MOUSE_LMB, true, false, Some((960, 540)), t + 18.0);
            eng.on_input_event_xy(SLOT_MOUSE_LMB, false, false, Some((960, 540)), t + 60.0);
            t += 1500.0;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::AimbotSnapTrigger);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "aimbot_snap_to_click",
            "expected": "Critical AimbotSnapTrigger",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 13. Natural human A-D-A-D FPS strafing (jittered 140-235ms) -> MUST BE CLEAN (0 false positives!)
    {
        let mut eng = MacroAnalysisEngine::new();
        let dts = [165.0, 212.0, 148.0, 194.0, 179.0, 228.0, 156.0, 187.0, 142.0, 205.0];
        let mut t = 1000.0;
        for (i, &dt) in dts.iter().enumerate() {
            let vk = if i % 2 == 0 { 0x41 } else { 0x44 }; // A / D
            eng.on_input_event(vk, true, false, t);
            eng.on_input_event(vk, false, false, t + 68.0);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.is_empty();
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "human_ad_strafing_clean",
            "expected": "clean",
            "alerts": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 14. Asymmetric Phase Combo Macro: R -> 25ms -> LMB -> 140ms -> R -> 25ms -> LMB -> 140ms (x4)
    //     Raw StdDev is ~57ms (fools naive detectors), but Phase-Aligned StdDev is < 0.3ms -> MUST CATCH!
    {
        let mut eng = MacroAnalysisEngine::new();
        let mut t = 1000.0;
        for i in 0..4 {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 18.0);
            let p1 = 25.0 + ((i % 2) as f64 * 0.3);
            eng.on_input_event(SLOT_MOUSE_LMB, true, false, t + p1);
            eng.on_input_event(SLOT_MOUSE_LMB, false, false, t + p1 + 20.0);
            t += p1 + 140.0 + ((i % 2) as f64 * 0.4);
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::MultiKeyComboMacro);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "asymmetric_phase_combo_R_LMB",
            "expected": "Critical MultiKeyComboMacro (phase-aligned)",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 15. Cross-Fight Combo Replay Fingerprint: 1 -> Z -> 2 -> X fired at t=1s, then replayed 8 seconds later with identical delays [38ms, 52ms, 41ms] +-0.4ms!
    {
        let mut eng = MacroAnalysisEngine::new();
        // Fight 1 at t = 1000ms
        let seq = [0x31usize, 0x5A, 0x32, 0x58]; // 1 -> Z -> 2 -> X
        let dts1 = [0.0, 38.0, 52.0, 41.0];
        let mut t = 1000.0;
        for (&vk, &dt) in seq.iter().zip(dts1.iter()) {
            t += dt;
            eng.on_input_event(vk, true, false, t);
            eng.on_input_event(vk, false, false, t + 22.0);
        }
        // Fight 2 eight seconds later (t = 9000ms) with 1-button macro replay (+-0.4ms)
        let dts2 = [0.0, 38.3, 51.7, 41.2];
        t = 9000.0;
        for (&vk, &dt) in seq.iter().zip(dts2.iter()) {
            t += dt;
            eng.on_input_event(vk, true, false, t);
            eng.on_input_event(vk, false, false, t + 22.0);
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::ComboReplayFingerprint);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "cross_fight_combo_replay_1Z2X",
            "expected": "Critical ComboReplayFingerprint across 8s gap",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 16. Single-Burst Absurdly Uniform 7-key Combo (1 -> Z -> 2 -> X -> C -> 3 -> V once at exact 50ms +-0.2ms!)
    {
        let mut eng = MacroAnalysisEngine::new();
        let seq = [0x31usize, 0x5A, 0x32, 0x58, 0x43, 0x33, 0x56];
        let dts = [0.0, 50.1, 49.9, 50.2, 50.0, 49.8, 50.1];
        let mut t = 1000.0;
        for (&vk, &dt) in seq.iter().zip(dts.iter()) {
            t += dt;
            eng.on_input_event(vk, true, false, t);
            eng.on_input_event(vk, false, false, t + 20.0);
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::RoboticComboRhythm);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "single_burst_robotic_7key_combo",
            "expected": "Critical RoboticComboRhythm",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 17. Instant 1-shot software-injected macro key (SendInput F down+up in 2ms -> MUST CATCH IMMEDIATELY on 1st fire!)
    {
        let mut eng = MacroAnalysisEngine::new();
        eng.on_input_event(0x46, true, true, 1000.0);  // Phím F injected down
        eng.on_input_event(0x46, false, true, 1002.0); // Phím F injected up (2ms pulse!)
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::SoftwareInjected);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "instant_1shot_sendinput_key_F",
            "expected": "Critical SoftwareInjected on 1st key",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 18. Instant 0ms-delay SendInput 2-key combo (I -> O fired in 1 batch at 0.05ms -> MUST CATCH IMMEDIATELY!)
    {
        let mut eng = MacroAnalysisEngine::new();
        eng.on_input_event(0x49, true, true, 1000.0);
        eng.on_input_event(0x49, false, true, 1000.02);
        eng.on_input_event(0x4F, true, true, 1000.05);
        eng.on_input_event(0x4F, false, true, 1000.08);
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::SoftwareInjected);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "instant_0ms_sendinput_combo_IO",
            "expected": "Critical SoftwareInjected on 0ms I->O batch",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 19. Realistic Vietnamese EVKey/UniKey IME typing (physical keys + injected Backspace + VK_PACKET + 1-letter restore) -> MUST BE CLEAN!
    {
        let mut eng = MacroAnalysisEngine::new();
        let mut t = 1000.0;
        // User types "tieng" with EVKey converting "ee" -> Backspace + VK_PACKET(0xE7)
        eng.on_input_event(0x54, true, false, t); eng.on_input_event(0x54, false, false, t + 65.0); t += 140.0;
        eng.on_input_event(0x49, true, false, t); eng.on_input_event(0x49, false, false, t + 55.0); t += 120.0;
        eng.on_input_event(0x45, true, false, t); eng.on_input_event(0x45, false, false, t + 70.0); t += 150.0;
        eng.on_input_event(0x45, true, false, t); eng.on_input_event(0x45, false, false, t + 60.0);
        // EVKey sends Backspace + VK_PACKET + restored letter within 35ms
        eng.on_input_event(0x08, true, true, t + 10.0); eng.on_input_event(0x08, false, true, t + 12.0);
        eng.on_input_event(0xE7, true, true, t + 15.0); eng.on_input_event(0xE7, false, true, t + 17.0);
        eng.on_input_event(0x45, true, true, t + 30.0); eng.on_input_event(0x45, false, true, t + 32.0);
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap.alerts.is_empty();
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "evkey_ime_vietnamese_clean",
            "expected": "clean",
            "alerts": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 20. Hardware/Chip 1-button combo (is_injected = false) fired ONCE: 1 -> Z -> 2 -> X with 4ms machine hold times -> MUST CATCH IMMEDIATELY!
    {
        let mut eng = MacroAnalysisEngine::new();
        let seq = [(0x31usize, 0.0), (0x5A, 35.0), (0x32, 90.0), (0x58, 130.0)];
        for &(vk, offset) in &seq {
            eng.on_input_event(vk, true, false, 1000.0 + offset);
            eng.on_input_event(vk, false, false, 1000.0 + offset + 4.0);
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::RoboticComboRhythm);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "hardware_1burst_ultrashort_combo_1Z2X",
            "expected": "Critical RoboticComboRhythm on 1st fire",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 21. SMART Flight-Time Macro: Randomized Hold (18..52ms) fools Down-to-Down StdDev (~12ms),
    //     but Release-to-Next-Press Sleep(45ms) is robotic (±0.4ms) -> MUST CATCH!
    {
        let mut eng = MacroAnalysisEngine::new();
        let holds = [18.0, 47.0, 23.0, 51.0, 30.0, 19.0, 44.0, 27.0, 50.0, 21.0, 39.0, 48.0];
        let mut t = 1000.0;
        for (i, &h) in holds.iter().enumerate() {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + h);
            let sleep_gap = 45.0 + ((i % 3) as f64 - 1.0) * 0.4;
            t += h + sleep_gap;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::RoboticRegularity);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "smart_fixed_flight_time_randomized_hold",
            "expected": "Critical RoboticRegularity via Flight Time",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 22. SMART Same-Key Alternating 2-Phase Macro (40ms -> 125ms -> 40ms -> 125ms -> raw StdDev = 42ms!) -> MUST CATCH!
    {
        let mut eng = MacroAnalysisEngine::new();
        let mut t = 1000.0;
        for i in 0..14 {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 18.0);
            let step = if i % 2 == 0 { 40.0 } else { 125.0 } + ((i % 3) as f64 - 1.0) * 0.4;
            t += step;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = snap
            .alerts
            .iter()
            .any(|a| a.trigger_kind == MacroTriggerKind::RoboticRegularity);
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "smart_same_key_2phase_alternating_macro",
            "expected": "Critical RoboticRegularity via 2-phase split",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    // 23. SMART Sustained Jittered Zero-Fatigue Macro (12 KPS with ±6ms jitter, flat hold 22ms ± 0.8ms) -> MUST CATCH!
    {
        let mut eng = MacroAnalysisEngine::new();
        let jitters = [76.0, 88.0, 81.0, 90.0, 78.0, 85.0, 79.0, 89.0, 82.0, 86.0, 77.0, 87.0, 80.0, 88.0, 83.0, 79.0, 86.0, 81.0, 84.0, 80.0];
        let mut t = 1000.0;
        for (i, &dt) in jitters.iter().enumerate() {
            eng.on_input_event(0x52, true, false, t);
            eng.on_input_event(0x52, false, false, t + 22.0 + ((i % 3) as f64 - 1.0) * 0.7);
            t += dt;
        }
        let snap = eng.snapshot(true, true, String::new());
        let ok = !snap.alerts.is_empty();
        all_passed &= ok;
        results.push(serde_json::json!({
            "case": "smart_sustained_jittered_zero_fatigue_macro",
            "expected": "High/Critical Macro caught",
            "alerts_count": snap.alerts.len(),
            "passed": ok
        }));
    }

    serde_json::json!({
        "all_passed": all_passed,
        "cases": results
    })
}
