#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use blindkey_core::vault::{
    default_vault_path, AuditEntry, InjectionMode, ServiceEntry, ServiceSummary, Vault,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::State;

struct AppState {
    vault: Mutex<Vault>,
}

#[derive(Serialize)]
struct StatusResponse {
    initialized: bool,
    unlocked: bool,
    vault_path: String,
    opencode_installed: bool,
}

#[derive(Deserialize)]
struct SaveServiceInput {
    name: String,
    description: String,
    api_key: String,
    injection_mode: String,
    header_or_param: String,
    allowed_hosts: Vec<String>,
    allowed_methods: Vec<String>,
    enabled: bool,
}

fn opencode_config_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config").join("opencode")
}

fn mcp_binary_path() -> String {
    let release = PathBuf::from("/mnt/linux_data/blindkey/target/release/blindkey-mcp");
    if release.exists() {
        return release.to_string_lossy().to_string();
    }
    let debug = PathBuf::from("/mnt/linux_data/blindkey/target/debug/blindkey-mcp");
    if debug.exists() {
        return debug.to_string_lossy().to_string();
    }
    "blindkey-mcp".to_string()
}

fn is_opencode_installed() -> bool {
    let jsonc = opencode_config_dir().join("opencode.jsonc");
    if jsonc.exists() {
        if let Ok(raw) = fs::read_to_string(&jsonc) {
            return raw.contains("\"blindkey\"");
        }
    }
    let p = opencode_config_dir().join("opencode.json");
    let Ok(raw) = fs::read_to_string(p) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    val.get("mcp").and_then(|m| m.get("blindkey")).is_some()
}

#[tauri::command]
fn vault_status(state: State<AppState>) -> Result<StatusResponse, String> {
    let mut v = state.vault.lock().map_err(|e| e.to_string())?;
    let initialized = v.is_initialized();
    if initialized && !v.is_unlocked() {
        let _ = v.unlock_auto();
    }
    Ok(StatusResponse {
        initialized,
        unlocked: v.is_unlocked(),
        vault_path: v.path.to_string_lossy().to_string(),
        opencode_installed: is_opencode_installed(),
    })
}

#[tauri::command]
fn vault_init(state: State<AppState>, password: String, remember: bool) -> Result<(), String> {
    let mut v = state.vault.lock().map_err(|e| e.to_string())?;
    v.init(&password, remember).map_err(|e| e.to_string())
}

#[tauri::command]
fn vault_unlock(state: State<AppState>, password: String, remember: bool) -> Result<(), String> {
    let mut v = state.vault.lock().map_err(|e| e.to_string())?;
    v.unlock(&password, remember).map_err(|e| e.to_string())
}

#[tauri::command]
fn vault_lock(state: State<AppState>) -> Result<(), String> {
    let mut v = state.vault.lock().map_err(|e| e.to_string())?;
    v.lock();
    Ok(())
}

#[tauri::command]
fn list_services(state: State<AppState>) -> Result<Vec<ServiceSummary>, String> {
    let mut v = state.vault.lock().map_err(|e| e.to_string())?;
    if !v.is_unlocked() {
        let _ = v.unlock_auto();
    }
    v.list_summaries().map_err(|e| e.to_string())
}

#[tauri::command]
fn save_service(state: State<AppState>, input: SaveServiceInput) -> Result<(), String> {
    let mut v = state.vault.lock().map_err(|e| e.to_string())?;
    let injection = match input.injection_mode.as_str() {
        "header" => InjectionMode::Header {
            name: input.header_or_param,
        },
        "query" => InjectionMode::Query {
            param: input.header_or_param,
        },
        "basic" => InjectionMode::Basic,
        _ => InjectionMode::Bearer,
    };
    let entry = ServiceEntry {
        name: input.name.trim().to_string(),
        description: input.description.trim().to_string(),
        api_key: input.api_key,
        injection,
        allowed_hosts: input.allowed_hosts,
        allowed_methods: input.allowed_methods,
        enabled: input.enabled,
        created_at: Utc::now(),
    };
    v.upsert_service(entry).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_service(state: State<AppState>, name: String) -> Result<bool, String> {
    let mut v = state.vault.lock().map_err(|e| e.to_string())?;
    v.remove_service(&name).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_audit_log(state: State<AppState>) -> Result<Vec<AuditEntry>, String> {
    let v = state.vault.lock().map_err(|e| e.to_string())?;
    Ok(v.audit_log().map_err(|e| e.to_string())?.to_vec())
}

#[tauri::command]
fn install_opencode() -> Result<String, String> {
    let dir = opencode_config_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    // 1. Register MCP in opencode.jsonc (preferred if present) or opencode.json
    let oc_jsonc_path = dir.join("opencode.jsonc");
    if oc_jsonc_path.exists() {
        let raw = fs::read_to_string(&oc_jsonc_path).map_err(|e| e.to_string())?;
        if !raw.contains("\"blindkey\"") {
            let entry = format!(
                "\"blindkey\": {{\n      \"type\": \"local\",\n      \"command\": [\"{}\"],\n      \"enabled\": true\n    }},",
                mcp_binary_path()
            );
            let updated = if let Some(idx) = raw.find("\"mcp\": {") {
                let pos = idx + "\"mcp\": {".len();
                format!("{}\n    {}{}", &raw[..pos], entry, &raw[pos..])
            } else {
                raw
            };
            let plugin_url = "file:///mnt/linux_data/blindkey/opencode-plugin";
            let updated = if !updated.contains(plugin_url) {
                if let Some(pidx) = updated.find("\"plugins\": [") {
                    let ppos = pidx + "\"plugins\": [".len();
                    format!("{}\"{}\", {}", &updated[..ppos], plugin_url, &updated[ppos..])
                } else {
                    updated
                }
            } else {
                updated
            };
            fs::write(&oc_jsonc_path, updated).map_err(|e| e.to_string())?;
        }
    } else {
        let oc_path = dir.join("opencode.json");
        let mut oc_json: Value = if oc_path.exists() {
            serde_json::from_str(&fs::read_to_string(&oc_path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?
        } else {
            json!({})
        };
        if oc_json.get("mcp").is_none() {
            oc_json["mcp"] = json!({});
        }
        oc_json["mcp"]["blindkey"] = json!({
            "type": "local",
            "command": [mcp_binary_path()],
            "enabled": true
        });
        fs::write(
            &oc_path,
            serde_json::to_string_pretty(&oc_json).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    }

    // 2. Register TUI sidebar plugin in cli.json
    let cli_path = dir.join("cli.json");
    let mut cli_json: Value = if cli_path.exists() {
        serde_json::from_str(&fs::read_to_string(&cli_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        json!({ "$schema": "https://opencode.ai/v2/cli.json" })
    };
    let plugin_path = "file:///mnt/linux_data/blindkey/opencode-plugin";
    let plugins = cli_json
        .as_object_mut()
        .ok_or("cli.json is not an object")?
        .entry("plugins")
        .or_insert_with(|| json!([]));
    if let Some(arr) = plugins.as_array_mut() {
        if !arr.iter().any(|x| x.as_str() == Some(plugin_path)) {
            arr.push(json!(plugin_path));
        }
    }
    fs::write(
        &cli_path,
        serde_json::to_string_pretty(&cli_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    // 3. Add clear agent guidance to AGENTS.md
    let agents_path = dir.join("AGENTS.md");
    let existing = fs::read_to_string(&agents_path).unwrap_or_default();
    if !existing.contains("<!-- BLINDKEY-START -->") {
        let block = "\n<!-- BLINDKEY-START -->\n## BlindKey API Vault (`blindkey` MCP)\n- You have access to the user's saved API keys via the `blindkey` MCP server without ever seeing the raw keys.\n- Call `blindkey.list_services` to see available APIs, allowed hosts, and allowed HTTP methods.\n- Call `blindkey.api_request` to make authenticated requests. Never ask the user to paste API keys in chat.\n<!-- BLINDKEY-END -->\n";
        fs::write(&agents_path, format!("{existing}{block}")).map_err(|e| e.to_string())?;
    }

    Ok("Installed BlindKey MCP, OpenCode Sidebar Plugin, and AGENTS.md instructions!".into())
}

fn main() {
    let mut vault = Vault::new(default_vault_path());
    if vault.is_initialized() {
        let _ = vault.unlock_auto();
    }

    tauri::Builder::default()
        .manage(AppState {
            vault: Mutex::new(vault),
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            vault_init,
            vault_unlock,
            vault_lock,
            list_services,
            save_service,
            delete_service,
            get_audit_log,
            install_opencode,
        ])
        .run(tauri::generate_context!())
        .expect("error while running BlindKey Tauri application");
}
