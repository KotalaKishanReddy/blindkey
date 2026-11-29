use blindkey_core::proxy::{execute_blind_request, BlindRequest};
use blindkey_core::vault::{default_vault_path, InjectionMode, ServiceEntry, Vault, VaultError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const AGENT_INSTRUCTIONS: &str = "BlindKey Vault is active. You can call authenticated third-party APIs without ever seeing the user's raw API keys. First call `list_services` to discover available API services and their allowed hosts/methods. Then call `api_request` with `service`, `method`, `url`, and optional `headers`/`body`. Never ask the user to paste raw API keys into the chat.";

#[derive(Deserialize)]
struct RpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct RpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

fn open_unlocked_vault() -> Result<Vault, String> {
    let mut vault = Vault::new(default_vault_path());
    if !vault.is_initialized() {
        return Err("BlindKey vault is not initialized yet. Open the BlindKey GUI or OpenCode sidebar to initialize it.".into());
    }
    vault.unlock_auto().map_err(|e| match e {
        VaultError::Locked => "BlindKey vault is locked. Ask the user to unlock BlindKey Vault in the GUI or OpenCode sidebar.".into(),
        other => other.to_string(),
    })?;
    Ok(vault)
}

async fn handle_rpc(req: RpcRequest) -> Option<RpcResponse> {
    // Notifications have no id and expect no response
    let id = req.id?;

    let result = match req.method.as_str() {
        "initialize" => {
            let client_ver = req
                .params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            Ok(json!({
                "protocolVersion": client_ver,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "blindkey",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": AGENT_INSTRUCTIONS
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "list_services",
                    "description": "List all API services saved in BlindKey Vault (names, descriptions, allowed hosts, and allowed HTTP methods). Never exposes API keys.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }
                },
                {
                    "name": "api_request",
                    "description": "Make an authenticated HTTP request using a saved service's API key. BlindKey injects the key at the network boundary and redacts any accidental echo from the response.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "service": { "type": "string", "description": "Service name from list_services" },
                            "method": { "type": "string", "description": "HTTP method (GET, POST, PUT, PATCH, DELETE)" },
                            "url": { "type": "string", "description": "Full https:// URL to call (host must be in allowed_hosts)" },
                            "headers": {
                                "type": "object",
                                "additionalProperties": { "type": "string" },
                                "description": "Optional HTTP headers (do not include Authorization/API key)"
                            },
                            "body": { "type": "string", "description": "Optional request body string (e.g. JSON)" }
                        },
                        "required": ["service", "method", "url"]
                    }
                }
            ]
        })),
        "tools/call" => {
            let name = req.params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or(json!({}));
            match name {
                "list_services" => match open_unlocked_vault() {
                    Ok(vault) => match vault.list_summaries() {
                        Ok(list) => Ok(tool_text(serde_json::to_string_pretty(&list).unwrap_or_default(), false)),
                        Err(e) => Ok(tool_text(e.to_string(), true)),
                    },
                    Err(msg) => Ok(tool_text(msg, true)),
                },
                "api_request" => match open_unlocked_vault() {
                    Ok(mut vault) => {
                        let parsed: Result<BlindRequest, _> = serde_json::from_value(args);
                        match parsed {
                            Ok(breq) => match execute_blind_request(&mut vault, breq).await {
                                Ok(resp) => Ok(tool_text(
                                    serde_json::to_string_pretty(&resp).unwrap_or_default(),
                                    false,
                                )),
                                Err(e) => Ok(tool_text(e.to_string(), true)),
                            },
                            Err(e) => Ok(tool_text(format!("Invalid arguments: {e}"), true)),
                        }
                    }
                    Err(msg) => Ok(tool_text(msg, true)),
                },
                other => Err(json!({ "code": -32601, "message": format!("Unknown tool: {other}") })),
            }
        }
        other => Err(json!({ "code": -32601, "message": format!("Method not found: {other}") })),
    };

    Some(match result {
        Ok(val) => RpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(val),
            error: None,
        },
        Err(err) => RpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(err),
        },
    })
}

fn tool_text(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

async fn run_mcp_stdio() {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => handle_rpc(req).await,
            Err(e) => Some(RpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(json!({ "code": -32700, "message": format!("Parse error: {e}") })),
            }),
        };
        if let Some(r) = resp {
            if let Ok(mut out) = serde_json::to_string(&r) {
                out.push('\n');
                let _ = stdout.write_all(out.as_bytes()).await;
                let _ = stdout.flush().await;
            }
        }
    }
}

fn run_cli(args: &[String]) -> i32 {
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let path = default_vault_path();
    let mut vault = Vault::new(path);

    match cmd {
        "status" => {
            let initialized = vault.is_initialized();
            let unlocked = if initialized {
                vault.unlock_auto().is_ok()
            } else {
                false
            };
            let services = if unlocked {
                vault.list_summaries().unwrap_or_default()
            } else {
                vec![]
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "initialized": initialized,
                    "unlocked": unlocked,
                    "services": services
                }))
                .unwrap()
            );
            0
        }
        "init" => {
            let pw = flag_val(args, "--password").unwrap_or_else(|| "blindkey-local".into());
            match vault.init(&pw, true) {
                Ok(_) => {
                    println!("Initialized BlindKey vault");
                    0
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    1
                }
            }
        }
        "add" => {
            if !vault.is_initialized() {
                if let Err(e) = vault.init("blindkey-local", true) {
                    eprintln!("Init error: {e}");
                    return 1;
                }
            } else if vault.unlock_auto().is_err() {
                if let Err(e) = vault.unlock("blindkey-local", true) {
                    eprintln!("Unlock error: {e}");
                    return 1;
                }
            }
            let Some(name) = flag_val(args, "--name") else {
                eprintln!("--name required");
                return 1;
            };
            let Some(api_key) = flag_val(args, "--key") else {
                eprintln!("--key required");
                return 1;
            };
            let hosts: Vec<String> = flag_val(args, "--host")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let methods: Vec<String> = flag_val(args, "--methods")
                .unwrap_or_else(|| "GET,POST".into())
                .split(',')
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect();
            let mode_str = flag_val(args, "--mode").unwrap_or_else(|| "bearer".into());
            let injection = if let Some(h) = mode_str.strip_prefix("header:") {
                InjectionMode::Header { name: h.into() }
            } else if let Some(q) = mode_str.strip_prefix("query:") {
                InjectionMode::Query { param: q.into() }
            } else if mode_str == "basic" {
                InjectionMode::Basic
            } else {
                InjectionMode::Bearer
            };
            let desc = flag_val(args, "--desc").unwrap_or_else(|| format!("{name} API"));
            match vault.upsert_service(ServiceEntry {
                name: name.clone(),
                description: desc,
                api_key,
                injection,
                allowed_hosts: hosts,
                allowed_methods: methods,
                enabled: true,
                created_at: Utc::now(),
            }) {
                Ok(_) => {
                    println!("Saved service '{name}'");
                    0
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    1
                }
            }
        }
        "remove" => {
            if vault.unlock_auto().is_err() {
                eprintln!("Vault locked");
                return 1;
            }
            let Some(name) = flag_val(args, "--name") else {
                eprintln!("--name required");
                return 1;
            };
            match vault.remove_service(&name) {
                Ok(true) => {
                    println!("Removed '{name}'");
                    0
                }
                Ok(false) => {
                    eprintln!("Not found");
                    1
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    1
                }
            }
        }
        "unlock" => {
            let pw = flag_val(args, "--password").unwrap_or_else(|| "blindkey-local".into());
            if !vault.is_initialized() {
                match vault.init(&pw, true) {
                    Ok(_) => {
                        println!("Initialized & unlocked BlindKey vault");
                        0
                    }
                    Err(e) => {
                        eprintln!("Error: {e}");
                        1
                    }
                }
            } else {
                match vault.unlock(&pw, true) {
                    Ok(_) => {
                        println!("Unlocked BlindKey vault");
                        0
                    }
                    Err(e) => {
                        eprintln!("Error: {e}");
                        1
                    }
                }
            }
        }
        "lock" => {
            vault.lock();
            println!("Vault locked");
            0
        }
        _ => {
            eprintln!("Usage: blindkey-mcp [status|init|add|remove|lock] (no args = MCP stdio server)");
            1
        }
    }
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        std::process::exit(run_cli(&args));
    }
    run_mcp_stdio().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_initialize_and_tools_list() {
        let init = handle_rpc(RpcRequest {
            jsonrpc: Some("2.0".into()),
            id: Some(json!(1)),
            method: "initialize".into(),
            params: json!({ "protocolVersion": "2024-11-05" }),
        })
        .await
        .unwrap();
        let res = init.result.unwrap();
        assert_eq!(res["serverInfo"]["name"], "blindkey");
        assert!(res["instructions"].as_str().unwrap().contains("list_services"));

        let list = handle_rpc(RpcRequest {
            jsonrpc: Some("2.0".into()),
            id: Some(json!(2)),
            method: "tools/list".into(),
            params: json!({}),
        })
        .await
        .unwrap();
        let tools = list.result.unwrap()["tools"].as_array().unwrap().clone();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], "list_services");
        assert_eq!(tools[1]["name"], "api_request");
    }
}
