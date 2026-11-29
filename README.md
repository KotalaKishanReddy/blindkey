# BlindKey Vault

**Let AI agents use your API keys without ever seeing them.**

BlindKey is a fast, local-first Rust vault, blind HTTP proxy, MCP `stdio` server, Tauri desktop app, and native **OpenCode CLI** sidebar plugin.

## Architecture
- **`blindkey-core`** (`crates/blindkey-core`):
  - **Argon2id** key derivation + **XChaCha20-Poly1305** authenticated encryption (`vault.bk`, `0600` permissions) + `ZeroizeOnDrop` memory wiping.
  - **Blind HTTP Proxy**: Injects `Bearer`, custom `Header`, `Query`, or `Basic` auth at the network boundary. Enforces per-service `allowed_hosts`, `allowed_methods`, `https://`-only, no redirects, and redacts any leaked key (`[REDACTED_BY_BLINDKEY]`) from responses/errors.
- **`blindkey-mcp`** (`crates/blindkey-mcp`): Fast `stdio` MCP server (`list_services`, `api_request`) + CLI (`status`, `init`, `unlock`, `lock`, `add`, `remove`).
- **`opencode-plugin`** (`opencode-plugin`): Native OpenCode v2 TUI sidebar (`▼ BlindKey`) + in-TUI overlay dialogs with presets (GitHub, Vercel, OpenAI, Anthropic, Gemini, Cloudflare, Stripe, Supabase, Linear, Slack, Hugging Face) + `/blindkey` & `/blindkey-add` commands.
- **`blindkey-gui`** (`src-tauri` + `ui`): Clean Tauri desktop app.

## Build & Test
```bash
cargo build --release --workspace
cargo test --workspace
python3 tests/e2e_mcp_test.py
```

## License
Apache-2.0 — see [LICENSE](LICENSE).
