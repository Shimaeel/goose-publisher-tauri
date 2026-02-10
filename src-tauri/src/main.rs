#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::Command;
use std::path::PathBuf;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tauri::Manager;
use tauri_plugin_dialog::DialogExt;

#[tauri::command]
fn pick_pcap(app: tauri::AppHandle) -> Option<String> {
    app.dialog()
        .file()
        .add_filter("PCAP files", &["pcap"])
        .blocking_pick_file()
        .and_then(|f| f.into_path().ok())
        .map(|p| p.to_string_lossy().to_string())
}

#[tauri::command]
fn send_pcap(
    app: tauri::AppHandle,
    path: String,
    use_current_time: bool,
    iterations: i32,
    delay: f64,
) -> Result<String, String> {

    // Try multiple paths for the exe (dev vs release)
    let exe_path = {
        // First try resource path (for bundled app)
        let resource_path = app
            .path()
            .resolve("bin/pcap_sendqueue.exe", tauri::path::BaseDirectory::Resource)
            .ok();

        // Fallback to src-tauri/bin for dev mode
        let dev_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bin").join("pcap_sendqueue.exe");

        if let Some(rp) = resource_path {
            if rp.exists() {
                rp
            } else if dev_path.exists() {
                dev_path
            } else {
                return Err(format!("pcap_sendqueue.exe not found.\nTried:\n  - {:?}\n  - {:?}", rp, dev_path));
            }
        } else if dev_path.exists() {
            dev_path
        } else {
            return Err(format!("pcap_sendqueue.exe not found at {:?}", dev_path));
        }
    };

    let mut cmd = Command::new(&exe_path);

    // Required PCAP path
    cmd.arg(&path);

    // Optional flags
    if use_current_time {
        cmd.arg("--current-time");
    }

    // Replay count
    cmd.arg("--iterations");
    cmd.arg(iterations.to_string());

    // Delay between replays
    cmd.arg("--delay");
    cmd.arg(delay.to_string());

    // Run and wait for output (blocking) to capture errors
    let output = cmd
        .output()
        .map_err(|e| format!("Failed to run exe: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if output.status.success() {
        Ok("PCAP sent successfully".to_string())
    } else {
        Err(format!("PCAP replay failed (exit code: {:?}).\nStdout: {}\nStderr: {}", 
            output.status.code(), stdout, stderr))
    }
}

#[derive(serde::Deserialize)]
struct DataChange {
    #[serde(rename = "dataType")]
    data_type: String,
    #[serde(rename = "mmsIndex")]
    mms_index: i32,
    #[serde(rename = "intValue")]
    int_value: i32,
    #[serde(rename = "floatValue")]
    float_value: f64,
}

#[derive(serde::Deserialize)]
struct DatasetEntry {
    #[serde(rename = "dataType")]
    data_type: String,
    #[serde(rename = "intValue")]
    int_value: i32,
    #[serde(rename = "floatValue")]
    float_value: f64,
}

#[derive(serde::Deserialize)]
struct GooseConfig {
    #[serde(rename = "useCustom")]
    use_custom: bool,
    #[serde(rename = "gocbRef")]
    gocb_ref: String,
    #[serde(rename = "datSet")]
    dat_set: String,
    #[serde(rename = "goID")]
    go_id: String,
    #[serde(rename = "confRev")]
    conf_rev: i32,
    #[serde(rename = "timeAllowedToLive")]
    time_allowed_to_live: i32,
    #[serde(rename = "test")]
    test: bool,
    #[serde(rename = "ndsCom")]
    nds_com: bool,
    #[serde(rename = "datasetEntries")]
    dataset_entries: Vec<DatasetEntry>,
}

#[derive(serde::Deserialize)]
struct ScheduleEntry {
    #[serde(rename = "timeMs")]
    time_ms: i32,
    #[serde(rename = "dataType")]
    data_type: String,
    #[serde(rename = "mmsIndex")]
    mms_index: i32,
    #[serde(rename = "intValue")]
    int_value: i32,
    #[serde(rename = "floatValue")]
    float_value: f64,
}

#[tauri::command]
fn publish_goose(
    app: tauri::AppHandle,
    path: String,
    retrans_time_ms: i32,
    max_retrans: i32,
    max_interval_ms: i32,
    state_changes: i32,
    state_delay_s: f64,
    data_changes: Vec<DataChange>,
    goose_config: Option<GooseConfig>,
    schedule_changes: Vec<ScheduleEntry>,
) -> Result<String, String> {

    // Use same exe with --publish flag
    let exe_path = {
        let resource_path = app
            .path()
            .resolve("bin/pcap_sendqueue.exe", tauri::path::BaseDirectory::Resource)
            .ok();

        let dev_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bin").join("pcap_sendqueue.exe");

        if let Some(rp) = resource_path {
            if rp.exists() {
                rp
            } else if dev_path.exists() {
                dev_path
            } else {
                return Err(format!("pcap_sendqueue.exe not found.\nTried:\n  - {:?}\n  - {:?}", rp, dev_path));
            }
        } else if dev_path.exists() {
            dev_path
        } else {
            return Err(format!("pcap_sendqueue.exe not found at {:?}", dev_path));
        }
    };

    let mut cmd = Command::new(&exe_path);

    cmd.arg(&path);
    cmd.arg("--publish");  // Enable publish mode
    cmd.arg("--retrans-time").arg(retrans_time_ms.to_string());
    cmd.arg("--max-retrans").arg(max_retrans.to_string());
    cmd.arg("--max-interval").arg(max_interval_ms.to_string());
    cmd.arg("--state-changes").arg(state_changes.to_string());
    cmd.arg("--state-delay").arg(state_delay_s.to_string());

    if let Some(cfg) = goose_config {
        if cfg.use_custom {
            cmd.arg("--custom-structure");
            cmd.arg("--gocb-ref").arg(cfg.gocb_ref);
            cmd.arg("--dat-set").arg(cfg.dat_set);
            if !cfg.go_id.is_empty() {
                cmd.arg("--go-id").arg(cfg.go_id);
            }
            cmd.arg("--conf-rev").arg(cfg.conf_rev.to_string());
            cmd.arg("--ttl").arg(cfg.time_allowed_to_live.to_string());
            if cfg.test {
                cmd.arg("--test");
            }
            if cfg.nds_com {
                cmd.arg("--ndscom");
            }

            for entry in cfg.dataset_entries {
                match entry.data_type.as_str() {
                    "sps" => {
                        cmd.arg("--ds-sps").arg(entry.int_value.to_string());
                    }
                    "dps" => {
                        cmd.arg("--ds-dps").arg(entry.int_value.to_string());
                    }
                    "mv-int" => {
                        cmd.arg("--ds-mv-int").arg(entry.int_value.to_string());
                    }
                    "mv-float" => {
                        cmd.arg("--ds-mv-float").arg(entry.float_value.to_string());
                    }
                    "quality" => {
                        cmd.arg("--ds-quality").arg(format!("0x{:04X}", entry.int_value));
                    }
                    _ => {}
                }
            }
        }
    }

    for sc in schedule_changes {
        let value_str = match sc.data_type.as_str() {
            "mv-float" => sc.float_value.to_string(),
            "quality" => format!("0x{:04X}", sc.int_value),
            _ => sc.int_value.to_string(),
        };

        let spec = format!("{}|{}|{}|{}", sc.time_ms, sc.data_type, sc.mms_index, value_str);
        cmd.arg("--schedule").arg(spec);
    }

    // Add data changes
    for dc in &data_changes {
        match dc.data_type.as_str() {
            "sps" => {
                cmd.arg("--sps").arg(dc.mms_index.to_string()).arg(dc.int_value.to_string());
            }
            "dps" => {
                cmd.arg("--dps").arg(dc.mms_index.to_string()).arg(dc.int_value.to_string());
            }
            "mv-int" => {
                cmd.arg("--mv-int").arg(dc.mms_index.to_string()).arg(dc.int_value.to_string());
            }
            "mv-float" => {
                cmd.arg("--mv-float").arg(dc.mms_index.to_string()).arg(dc.float_value.to_string());
            }
            "quality" => {
                cmd.arg("--quality").arg(dc.mms_index.to_string()).arg(format!("0x{:04X}", dc.int_value));
            }
            _ => {}
        }
    }

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to run exe: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if output.status.success() {
        Ok("GOOSE published successfully".to_string())
    } else {
        Err(format!("GOOSE publish failed (exit code: {:?}).\nStdout: {}\nStderr: {}", 
            output.status.code(), stdout, stderr))
    }
}

#[derive(Deserialize)]
struct WsRequest {
    id: String,
    action: String,
    payload: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct WsResponse {
    id: String,
    ok: bool,
    result: Option<serde_json::Value>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct SendPcapPayload {
    path: String,
    #[serde(rename = "useCurrentTime")]
    use_current_time: bool,
    iterations: i32,
    delay: f64,
}

#[derive(Deserialize)]
struct PublishPayload {
    path: String,
    #[serde(rename = "retransTimeMs")]
    retrans_time_ms: i32,
    #[serde(rename = "maxRetrans")]
    max_retrans: i32,
    #[serde(rename = "maxIntervalMs")]
    max_interval_ms: i32,
    #[serde(rename = "stateChanges")]
    state_changes: i32,
    #[serde(rename = "stateDelayS")]
    state_delay_s: f64,
    #[serde(rename = "dataChanges")]
    data_changes: Vec<DataChange>,
    #[serde(rename = "gooseConfig")]
    goose_config: Option<GooseConfig>,
    #[serde(rename = "scheduleChanges")]
    schedule_changes: Vec<ScheduleEntry>,
}

async fn handle_ws_request(app: AppHandle, req: WsRequest) -> WsResponse {
    match req.action.as_str() {
        "pick_pcap" => {
            let path = pick_pcap(app).map(serde_json::Value::String);
            WsResponse {
                id: req.id,
                ok: true,
                result: path,
                error: None,
            }
        }
        "send_pcap" => {
            let payload = match req.payload {
                Some(v) => v,
                None => {
                    return WsResponse {
                        id: req.id,
                        ok: false,
                        result: None,
                        error: Some("Missing payload".to_string()),
                    }
                }
            };

            let parsed: Result<SendPcapPayload, _> = serde_json::from_value(payload);
            match parsed {
                Ok(p) => match send_pcap(app, p.path, p.use_current_time, p.iterations, p.delay) {
                    Ok(msg) => WsResponse {
                        id: req.id,
                        ok: true,
                        result: Some(serde_json::Value::String(msg)),
                        error: None,
                    },
                    Err(e) => WsResponse {
                        id: req.id,
                        ok: false,
                        result: None,
                        error: Some(e),
                    },
                },
                Err(e) => WsResponse {
                    id: req.id,
                    ok: false,
                    result: None,
                    error: Some(format!("Invalid payload: {}", e)),
                },
            }
        }
        "publish_goose" => {
            let payload = match req.payload {
                Some(v) => v,
                None => {
                    return WsResponse {
                        id: req.id,
                        ok: false,
                        result: None,
                        error: Some("Missing payload".to_string()),
                    }
                }
            };

            let parsed: Result<PublishPayload, _> = serde_json::from_value(payload);
            match parsed {
                Ok(p) => match publish_goose(
                    app,
                    p.path,
                    p.retrans_time_ms,
                    p.max_retrans,
                    p.max_interval_ms,
                    p.state_changes,
                    p.state_delay_s,
                    p.data_changes,
                    p.goose_config,
                    p.schedule_changes,
                ) {
                    Ok(msg) => WsResponse {
                        id: req.id,
                        ok: true,
                        result: Some(serde_json::Value::String(msg)),
                        error: None,
                    },
                    Err(e) => WsResponse {
                        id: req.id,
                        ok: false,
                        result: None,
                        error: Some(e),
                    },
                },
                Err(e) => WsResponse {
                    id: req.id,
                    ok: false,
                    result: None,
                    error: Some(format!("Invalid payload: {}", e)),
                },
            }
        }
        _ => WsResponse {
            id: req.id,
            ok: false,
            result: None,
            error: Some("Unknown action".to_string()),
        },
    }
}

async fn start_ws_server(app: AppHandle) {
    let addr = "127.0.0.1:9010";
    let listener = TcpListener::bind(addr).await;
    if listener.is_err() {
        eprintln!("Failed to bind WebSocket server at {}", addr);
        return;
    }

    println!("WebSocket server listening on {}", addr);

    let listener = listener.unwrap();
    while let Ok((stream, _)) = listener.accept().await {
        let app_handle = app.clone();
        tauri::async_runtime::spawn(async move {
            let ws_stream = tokio_tungstenite::accept_async(stream).await;
            if ws_stream.is_err() {
                return;
            }

            let (mut write, mut read) = ws_stream.unwrap().split();
            while let Some(msg) = read.next().await {
                if let Ok(msg) = msg {
                    if msg.is_text() {
                        let text = msg.into_text().unwrap_or_default();
                        let req: Result<WsRequest, _> = serde_json::from_str(&text);
                        let resp = match req {
                            Ok(r) => handle_ws_request(app_handle.clone(), r).await,
                            Err(e) => WsResponse {
                                id: "".to_string(),
                                ok: false,
                                result: None,
                                error: Some(format!("Invalid request: {}", e)),
                            },
                        };

                        let resp_text = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                        let _ = write.send(Message::Text(resp_text)).await;
                    }
                }
            }
        });
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![pick_pcap, send_pcap, publish_goose])
        .setup(|app| {
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                start_ws_server(app_handle).await;
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
