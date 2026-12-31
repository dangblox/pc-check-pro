#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod anticheat_guard;
mod config;
mod deep_scanner;
mod kernel_hw_audit;
mod macro_detector;
mod models;
mod mouse_monitor;
mod pe_analyzer;
mod pe_assets;
mod roblox_guard;
mod scanner;
mod ui;
mod ui_widgets;
mod webhook;
mod win_api;

use eframe::egui;
use std::fs;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--dump-json") {
        let _ = win_api::enable_se_debug_privilege();
        let snap = scanner::scan_live_system(false);
        let deep = deep_scanner::run_deep_system_scan(&snap.processes);
        let snap_after = scanner::scan_live_system(false);
        let bundle = serde_json::json!({
            "snapshot_cold_ms": snap.scan_duration_ms,
            "snapshot": snap_after,
            "deep_scan": deep
        });
        if let Ok(json) = serde_json::to_string_pretty(&bundle) {
            let _ = fs::write("pc_check_dump.json", json);
        }
        return;
    }

    if let Some(pos) = args.iter().position(|a| a == "--check-pe") {
        if let Some(target) = args.get(pos + 1) {
            let pe = pe_analyzer::analyze_file_cached(target);
            if let Ok(json) = serde_json::to_string_pretty(&pe) {
                let _ = fs::write("pc_check_pe_result.json", json);
            }
        }
        return;
    }

    if let Some(pos) = args.iter().position(|a| a == "--check-assets") {
        if let Some(target) = args.get(pos + 1) {
            let (id, main_icon) = pe_assets::extract_identity_and_main_icon_cached(target);
            let assets = pe_assets::extract_all_icons_and_logos_cached(target);
            let signer = win_api::extract_signer_name_cached(target);
            let img_summaries: Vec<_> = assets
                .images
                .iter()
                .map(|im| {
                    serde_json::json!({
                        "label": im.label,
                        "kind": im.source_kind,
                        "width": im.width,
                        "height": im.height,
                    })
                })
                .collect();
            let bundle = serde_json::json!({
                "signer": signer,
                "identity": id,
                "has_main_icon": main_icon.is_some(),
                "total_icons_found": assets.total_icons_found,
                "total_logos_found": assets.total_logos_found,
                "images": img_summaries,
            });
            if let Ok(json) = serde_json::to_string_pretty(&bundle) {
                let _ = fs::write("pc_check_assets_result.json", json);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--check-mouse") {
        let _ = win_api::enable_se_debug_privilege();
        let snap = scanner::scan_live_system(false);
        let mouse_rep = mouse_monitor::run_live_mouse_audit(&snap.processes);
        if let Ok(json) = serde_json::to_string_pretty(&mouse_rep) {
            let _ = fs::write("pc_check_mouse_result.json", json);
        }
        return;
    }

    if args.iter().any(|a| a == "--test-macro-algo") {
        let report = macro_detector::run_algorithm_self_test();
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            let _ = fs::write("pc_check_macro_algo_result.json", json);
        }
        return;
    }

    if args.iter().any(|a| a == "--test-anticheat") {
        let report = anticheat_guard::run_anticheat_self_test();
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            let _ = fs::write("pc_check_anticheat_result.json", json);
        }
        return;
    }

    if args.iter().any(|a| a == "--test-detection-accuracy") {
        let report = scanner::run_detection_accuracy_self_test();
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            let _ = fs::write("pc_check_accuracy_result.json", json);
        }
        return;
    }

    if let Some(pos) = args.iter().position(|a| a == "--check-webhook") {
        if let Some(url) = args.get(pos + 1) {
            let st = webhook::check_webhook_once(url);
            if let Ok(json) = serde_json::to_string_pretty(&st) {
                let _ = fs::write("pc_check_webhook_result.json", json);
            }
        }
        return;
    }

    // Automatically request Administrator privileges on GUI startup (unless --no-uac passed for testing)
    let skip_uac = args.iter().any(|a| a == "--no-uac");
    if !skip_uac && !win_api::is_elevated_admin() {
        if win_api::relaunch_as_admin().is_ok() {
            return;
        }
    }

    // Single-Instance Guard: prevents accidentally opening 2 copies (which would scan & flag each other!)
    let _single_instance_guard = if skip_uac {
        Some(0)
    } else {
        match win_api::acquire_single_instance_guard() {
            Some(h) => Some(h),
            None => return,
        }
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PC Check Pro v2.6 — Tournament Edition")
            .with_inner_size([1220.0, 730.0])
            .with_min_inner_size([940.0, 600.0]),
        vsync: true,
        ..Default::default()
    };

    let _ = eframe::run_native(
        "PC Check Pro",
        options,
        Box::new(|cc| Ok(Box::new(ui::PcCheckApp::new(cc)))),
    );
}
