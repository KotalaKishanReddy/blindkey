/** @jsxImportSource @opentui/solid */
import { createSignal, For, onCleanup, Show } from "solid-js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";

const execFileAsync = promisify(execFile);

type ServiceSummary = {
  name: string;
  description: string;
  allowed_hosts: string[];
  allowed_methods: string[];
  enabled: boolean;
};

type VaultStatus = {
  version?: string;
  initialized: boolean;
  unlocked: boolean;
  services: ServiceSummary[];
};

function isNewerVersion(latest: string, current: string): boolean {
  const a = latest.split(".").map((n) => parseInt(n, 10) || 0);
  const b = current.split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (x > y) return true;
    if (x < y) return false;
  }
  return false;
}

function findMcpBin(): string {
  const rel = "/mnt/linux_data/blindkey/target/release/blindkey-mcp";
  if (fs.existsSync(rel)) return rel;
  const dbg = "/mnt/linux_data/blindkey/target/debug/blindkey-mcp";
  if (fs.existsSync(dbg)) return dbg;
  return "blindkey-mcp";
}

async function fetchStatus(): Promise<VaultStatus> {
  try {
    const { stdout } = await execFileAsync(findMcpBin(), ["status"], {
      timeout: 2000,
    });
    return JSON.parse(stdout) as VaultStatus;
  } catch {
    return { initialized: false, unlocked: false, services: [] };
  }
}

const PRESETS = [
  { title: "GitHub (PAT)", name: "github", host: "api.github.com", mode: "bearer", hint: "github.com/settings/tokens" },
  { title: "Vercel", name: "vercel", host: "api.vercel.com", mode: "bearer", hint: "vercel.com/account/tokens" },
  { title: "OpenAI", name: "openai", host: "api.openai.com", mode: "bearer", hint: "platform.openai.com/api-keys" },
  { title: "Anthropic (Claude)", name: "anthropic", host: "api.anthropic.com", mode: "header:x-api-key", hint: "console.anthropic.com" },
  { title: "Google Gemini", name: "gemini", host: "generativelanguage.googleapis.com", mode: "query:key", hint: "aistudio.google.com/apikey" },
  { title: "Cloudflare", name: "cloudflare", host: "api.cloudflare.com", mode: "bearer", hint: "dash.cloudflare.com/profile/api-tokens" },
  { title: "Stripe", name: "stripe", host: "api.stripe.com", mode: "bearer", hint: "dashboard.stripe.com/apikeys" },
  { title: "Supabase", name: "supabase", host: "*.supabase.co", mode: "bearer", hint: "supabase.com/dashboard" },
  { title: "Linear", name: "linear", host: "api.linear.app", mode: "bearer", hint: "linear.app/settings/api" },
  { title: "Slack", name: "slack", host: "slack.com", mode: "bearer", hint: "api.slack.com/apps" },
  { title: "Hugging Face", name: "huggingface", host: "api-inference.huggingface.co", mode: "bearer", hint: "huggingface.co/settings/tokens" },
];

export default {
  id: "blindkey.opencode.tui",
  async setup(api: any) {
    const [status, setStatus] = createSignal<VaultStatus>({
      initialized: false,
      unlocked: false,
      services: [],
    });
    const [updateVer, setUpdateVer] = createSignal<string | null>(null);
    const [updating, setUpdating] = createSignal(false);

    const refresh = async () => {
      setStatus(await fetchStatus());
    };

    const checkUpdate = async () => {
      try {
        const cur = status().version;
        if (!cur) return;
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 3000);
        const res = await fetch("https://crates.io/api/v1/crates/blindkey-mcp", {
          headers: { "User-Agent": "blindkey-opencode-plugin" },
          signal: ctrl.signal,
        });
        clearTimeout(t);
        if (!res.ok) return;
        const data = (await res.json()) as { crate?: { max_version?: string } };
        const latest = data?.crate?.max_version;
        if (latest && isNewerVersion(latest, cur)) {
          setUpdateVer(latest);
        } else {
          setUpdateVer(null);
        }
      } catch {}
    };

    await refresh();
    void checkUpdate();
    const timer = setInterval(refresh, 3000);
    const updateTimer = setInterval(() => void checkUpdate(), 30 * 60 * 1000);
    onCleanup(() => {
      clearInterval(timer);
      clearInterval(updateTimer);
    });
    api.lifecycle?.onDispose?.(() => {
      clearInterval(timer);
      clearInterval(updateTimer);
    });

    const showToast = (title: string, message: string, variant: "info" | "success" | "error") => {
      try {
        api.ui?.toast?.show?.({ title, message, variant });
      } catch {}
    };

    const promptAddKey = async () => {
      const dialog = api.ui?.dialog;
      if (!dialog?.prompt) return;

      let name: string | undefined;
      let host: string | undefined;
      let mode: string | undefined;
      let hint = "Encrypted locally with Argon2id + XChaCha20-Poly1305. Hidden from AI.";

      if (dialog.select) {
        const picked = await dialog.select({
          title: "BlindKey: Choose Service",
          placeholder: "Search presets or choose Custom...",
          options: [
            ...PRESETS.map((p) => ({
              title: p.title,
              value: p.name,
              description: `${p.host} (${p.hint})`,
            })),
            { title: "Custom API...", value: "__custom__", description: "Enter service name, host & auth mode manually" },
          ],
        });
        if (!picked) return;

        const preset = PRESETS.find((p) => p.name === picked);
        if (preset) {
          name = preset.name;
          host = preset.host;
          mode = preset.mode;
          hint = `Get key: ${preset.hint} | Host: ${preset.host}`;
        }
      }

      if (!name) {
        name = await dialog.prompt({
          title: "BlindKey: Add API Service",
          placeholder: "Service name (e.g. github, vercel, stripe)",
        });
        if (!name) return;

        host = await dialog.prompt({
          title: `BlindKey (${name}): Allowed Host`,
          placeholder: "e.g. api.github.com",
        });
        if (!host) return;

        mode = dialog.select
          ? await dialog.select({
              title: `BlindKey (${name}): Auth Mode`,
              options: [
                { title: "Bearer Token", value: "bearer", description: "Authorization: Bearer <key>" },
                { title: "Custom Header (x-api-key)", value: "header:x-api-key", description: "x-api-key: <key>" },
                { title: "Query Param (api_key)", value: "query:api_key", description: "?api_key=<key>" },
                { title: "HTTP Basic", value: "basic", description: "Authorization: Basic ..." },
              ],
            })
          : "bearer";
        if (!mode) return;
      }

      const key = await dialog.prompt({
        title: `BlindKey (${name}): Paste API Key`,
        description: hint,
        placeholder: "Paste API key (hidden from AI)...",
      });
      if (!key) return;

      try {
        await execFileAsync(findMcpBin(), [
          "add",
          "--name",
          name.trim(),
          "--host",
          (host ?? "").trim(),
          "--mode",
          String(mode ?? "bearer"),
          "--key",
          key.trim(),
        ]);
        await refresh();
        showToast("BlindKey Vault", `Encrypted & saved '${name.trim()}'`, "success");
      } catch (e) {
        showToast("BlindKey Error", String(e), "error");
      }
    };

    const promptUnlock = async () => {
      const dialog = api.ui?.dialog;
      if (!dialog?.prompt) return;

      const pw = await dialog.prompt({
        title: "BlindKey: Unlock / Initialize Vault",
        placeholder: "Master password",
      });
      if (!pw) return;

      try {
        await execFileAsync(findMcpBin(), ["unlock", "--password", pw]);
        await refresh();
        showToast("BlindKey Vault", "Vault unlocked", "success");
      } catch (e) {
        showToast("BlindKey Error", String(e), "error");
      }
    };

    const openVaultOverlay = async () => {
      const dialog = api.ui?.dialog;
      if (!dialog?.select) return;

      await refresh();
      const s = status();
      const options: Array<{ title: string; value: string; description?: string }> = [
        { title: "+ Add API Key", value: "add", description: "Save an encrypted API key for AI use" },
      ];
      if (s.unlocked) {
        options.push({
          title: "Lock Vault",
          value: "lock",
          description: "Clear session key and block AI API calls",
        });
        for (const svc of s.services) {
          options.push({
            title: `Remove '${svc.name}'`,
            value: `del:${svc.name}`,
            description: svc.allowed_hosts.join(", "),
          });
        }
      } else {
        options.push({
          title: "Unlock Vault",
          value: "unlock",
          description: "Decrypt vault with master password",
        });
      }

      const choice = await dialog.select({
        title: `BlindKey Vault (${s.unlocked ? "Unlocked" : "Locked"})`,
        options,
      });
      if (!choice) return;

      if (choice === "add") {
        await promptAddKey();
      } else if (choice === "unlock") {
        await promptUnlock();
      } else if (choice === "lock") {
        await execFileAsync(findMcpBin(), ["lock"]);
        await refresh();
        showToast("BlindKey Vault", "Vault locked", "info");
      } else if (String(choice).startsWith("del:")) {
        const target = String(choice).slice(4);
        await execFileAsync(findMcpBin(), ["remove", "--name", target]);
        await refresh();
        showToast("BlindKey Vault", `Removed '${target}'`, "info");
      }
    };

    try {
      api.keymap?.layer?.({
        mode: "global",
        commands: [
          {
            id: "blindkey.manage",
            title: "BlindKey: Manage API Keys",
            onSelect: () => void openVaultOverlay(),
          },
          {
            id: "blindkey.add",
            title: "BlindKey: Add API Key",
            onSelect: () => void promptAddKey(),
          },
        ],
      });
    } catch {}

    api.ui.slot({
      append: "sidebar.content",
      render: () => {
        const s = status();
        const theme = api.theme?.current ?? {};
        return (
          <box flexDirection="column" gap={0} marginTop={1}>
            <box flexDirection="row" justifyContent="space-between">
              <text fg={theme.text}>
                <b>▼ BlindKey</b>
              </text>
              <text fg={s.unlocked ? theme.success : theme.warning}>
                {s.unlocked ? "● Unlocked" : s.initialized ? "○ Locked" : "○ Setup"}
              </text>
            </box>

            <Show
              when={s.unlocked && s.services.length > 0}
              fallback={
                <text fg={theme.textMuted}>
                  {"  No keys saved yet"}
                </text>
              }
            >
              <For each={s.services}>
                {(svc) => (
                  <box flexDirection="row" justifyContent="space-between">
                    <text fg={theme.text}>
                      {"  • "}
                      {svc.name}
                    </text>
                    <text fg={theme.textMuted}>
                      {svc.allowed_hosts[0] ?? ""}
                    </text>
                  </box>
                )}
              </For>
            </Show>

            <box flexDirection="row" gap={2} marginTop={0}>
              <text
                fg={theme.accent}
                onMouseUp={() => void promptAddKey()}
              >
                {"  [+ Add API]"}
              </text>
              <text
                fg={theme.textMuted}
                onMouseUp={() => void openVaultOverlay()}
              >
                {"[Manage]"}
              </text>
            </box>

            <Show when={updateVer()}>
              {(ver) => (
                <text
                  fg={theme.warning}
                  onMouseUp={async () => {
                    if (updating()) return;
                    setUpdating(true);
                    showToast("BlindKey Update", `Installing v${ver()}...`, "info");
                    try {
                      await execFileAsync("cargo", ["install", "blindkey-mcp", "--force"], { timeout: 180000 });
                      await execFileAsync("blindkey-mcp", ["install-opencode"], { timeout: 60000 });
                      setUpdateVer(null);
                      await refresh();
                      showToast("BlindKey Updated", `Updated to v${ver()} — restart OpenCode to reload`, "success");
                    } catch (e) {
                      showToast("Update Failed", String(e), "error");
                    } finally {
                      setUpdating(false);
                    }
                  }}
                >
                  {updating() ? "  ⟳ Updating..." : `  ↑ Update v${ver()} available`}
                </text>
              )}
            </Show>
          </box>
        );
      },
    });
  },
};
