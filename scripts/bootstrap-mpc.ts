#!/usr/bin/env tsx
/**
 * bootstrap-mpc.ts — Writes web/.env.local for the MPC-based wallet demo.
 *
 * Run after `make up` to verify services are healthy, then write the env file.
 * Re-running is safe — only missing values are appended.
 */

import { readFile, writeFile, access } from "fs/promises";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const envPath = join(root, "web", ".env.local");

async function checkHealth(url: string, name: string): Promise<void> {
  const res = await fetch(url).catch(() => null);
  if (!res?.ok) throw new Error(`${name} not healthy at ${url} — run 'make up' first`);
  console.log(`${name}: ok`);
}

async function readEnvFile(path: string): Promise<Record<string, string>> {
  try {
    const content = await readFile(path, "utf8");
    return Object.fromEntries(
      content
        .split("\n")
        .filter(l => l.includes("=") && !l.startsWith("#"))
        .map(l => {
          const idx = l.indexOf("=");
          return [l.slice(0, idx).trim(), l.slice(idx + 1).trim()];
        }),
    );
  } catch {
    return {};
  }
}

function writeEnvFile(path: string, vars: Record<string, string>): Promise<void> {
  const content =
    "# Written by scripts/bootstrap-mpc.ts — extend manually\n" +
    Object.entries(vars)
      .map(([k, v]) => `${k}=${v}`)
      .join("\n") +
    "\n";
  return writeFile(path, content, "utf8");
}

async function main(): Promise<void> {
  console.log("bootstrap-mpc: checking services…");
  await checkHealth("http://localhost:7052/health", "auth_service");
  await checkHealth("http://localhost:7055/health", "mpc-server");

  const existing = await readEnvFile(envPath);
  const updated = { ...existing };
  let changed = false;

  function set(key: string, value: string): void {
    if (!updated[key]) {
      updated[key] = value;
      changed = true;
      console.log(`  set ${key}`);
    }
  }

  set("NEXT_PUBLIC_AUTH_URL", "http://localhost:7052");
  set("NEXT_PUBLIC_MPC_SERVER_URL", "http://localhost:7055");

  if (!updated["NEXT_PUBLIC_PIMLICO_API_KEY"]) {
    set("NEXT_PUBLIC_PIMLICO_API_KEY", "");
    console.log("  → add your Pimlico API key to web/.env.local");
  }

  if (changed) {
    await writeEnvFile(envPath, updated);
    console.log(`bootstrap-mpc: wrote ${envPath}`);
  } else {
    console.log("bootstrap-mpc: web/.env.local already up to date");
  }
}

main().catch(e => { console.error(e); process.exit(1); });
