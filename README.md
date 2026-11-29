# BlindKey — OpenCode CLI Plugin & Zero-Leak API Vault

[![crates.io](https://img.shields.io/crates/v/blindkey-mcp.svg)](https://crates.io/crates/blindkey-mcp)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**An OpenCode CLI plugin + encrypted Rust MCP vault so AI agents can use your API keys without ever seeing them.**

Save your API keys once inside OpenCode's sidebar (`[+ Add API]` / `[Manage]`) with built-in presets (GitHub, Vercel, OpenAI, Anthropic, Gemini, Cloudflare, Stripe, Supabase, Linear, Slack, Hugging Face), and OpenCode agents can call those APIs while the raw keys stay encrypted on disk and invisible to the model.

---

## Install for OpenCode CLI (2 commands)

```bash
cargo install blindkey-mcp
blindkey-mcp install-opencode
```

`blindkey-mcp install-opencode` automatically installs the sidebar plugin (`~/.config/opencode/blindkey-plugin`), configures `opencode.jsonc` / `cli.json` / `AGENTS.md`, and enables one-click updates right from the OpenCode sidebar.

Restart `opencode`, open any session, and **▼ BlindKey** appears right below **MCP** in the right sidebar.

---

## Security Model
- **Argon2id + XChaCha20-Poly1305** encrypted vault (`~/.config/blindkey/vault.bk`, `0600` permissions) + `ZeroizeOnDrop` memory wiping.
- **Zero key exposure:** `list_services` only returns service names, allowed hosts, and allowed HTTP methods — never `api_key`.
- **Network-boundary injection:** `api_request` injects `Bearer`, custom `Header`, `Query`, or `Basic` auth at request time, enforces `allowed_hosts`, `allowed_methods`, `https://`-only, disables redirects, and scrubs any raw or Base64-encoded secret echo (`[REDACTED_BY_BLINDKEY]`).

## Crates
- [`blindkey-mcp`](https://crates.io/crates/blindkey-mcp) — Fast `stdio` MCP server & CLI
- [`blindkey-core`](https://crates.io/crates/blindkey-core) — Encrypted vault & blind HTTP proxy library
- `opencode-plugin` — Native OpenCode v2 sidebar & in-TUI overlay dialogs
- `src-tauri` + `ui` — Optional standalone Tauri desktop GUI

## Build & Test from Source
```bash
cargo build --release --workspace
cargo test --workspace
python3 tests/e2e_mcp_test.py
```

## License
Apache-2.0 — see [LICENSE](LICENSE).
