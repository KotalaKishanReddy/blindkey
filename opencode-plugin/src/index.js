import { execFile } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";

const execFileAsync = promisify(execFile);

function findMcpBin() {
  const rel = "/mnt/linux_data/blindkey/target/release/blindkey-mcp";
  if (fs.existsSync(rel)) return rel;
  const dbg = "/mnt/linux_data/blindkey/target/debug/blindkey-mcp";
  if (fs.existsSync(dbg)) return dbg;
  return "blindkey-mcp";
}

const GUIDANCE =
  "BlindKey API Vault (`blindkey` MCP) is active. You can call authenticated third-party APIs without ever seeing the user's raw API keys. Call `list_services` first to see available APIs, allowed hosts, and allowed methods, then call `api_request`. Never ask the user to paste raw API keys in chat.";

async function setup(ctx) {
  const commands = await ctx.command.list();
  const names = new Set(commands.data.map((c) => c.name));

  if (!names.has("blindkey")) {
    await ctx.command.transform((editor) => {
      editor.add({
        name: "blindkey",
        description: "Show BlindKey Vault status and saved API services inside OpenCode",
        async execute({ sessionID, prompt, delivery }) {
          let statusText = "BlindKey Vault status unavailable.";
          try {
            const { stdout } = await execFileAsync(findMcpBin(), ["status"], {
              timeout: 2000,
            });
            const s = JSON.parse(stdout);
            const list = (s.services || [])
              .map((x) => `${x.name} (${x.allowed_hosts.join(",")})`)
              .join(", ");
            statusText = `BlindKey Vault: ${s.unlocked ? "UNLOCKED" : "LOCKED"}. Saved services: ${list || "none"}. Use /blindkey-add <name> <host> <key> to add a key.`;
          } catch {}

          if (sessionID && prompt) {
            await ctx.session.prompt({
              ...prompt,
              sessionID,
              text: `${statusText}\n${prompt.text || ""}`.trim(),
              delivery,
            });
          }
        },
      });
    });
  }

  if (!names.has("blindkey-add")) {
    await ctx.command.transform((editor) => {
      editor.add({
        name: "blindkey-add",
        description: "Add an API key to BlindKey Vault: /blindkey-add <name> <host> <key>",
        async execute({ sessionID, prompt, delivery }) {
          const raw = (prompt?.text || "").trim();
          const parts = raw.split(/\s+/).filter(Boolean);
          if (parts.length < 3) {
            throw new Error("Usage: /blindkey-add <service_name> <allowed_host> <api_key>");
          }
          const [name, host, apiKey] = parts;
          await execFileAsync(findMcpBin(), [
            "add",
            "--name",
            name,
            "--host",
            host,
            "--key",
            apiKey,
          ]);
          if (sessionID) {
            await ctx.session.prompt({
              ...prompt,
              sessionID,
              text: `Encrypted & saved '${name}' for host '${host}' in BlindKey Vault. You can now use blindkey.api_request with service='${name}'.`,
              delivery,
            });
          }
        },
      });
    });
  }

  await ctx.session.hook("context", (event) => {
    if (Array.isArray(event.system) && !event.system.includes(GUIDANCE)) {
      event.system.push(GUIDANCE);
    }
  });
}

const BlindKeyPlugin = {
  id: "blindkey.opencode",
  setup,
};

export default BlindKeyPlugin;
