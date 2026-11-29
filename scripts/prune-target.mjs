#!/usr/bin/env node
// Keep target/ from growing without bounds.
//
// Since cargo 1.100 every compiled variant of a package (other dependency
// versions or features, test vs. build, clippy, `tauri dev`) gets its own
// directory under target/<profile>/build/<package>/<hash>, and cargo never
// deletes the old ones. During development that grew target/ past 100 GB.
//
// This script runs before `pnpm tauri dev` / `pnpm tauri build` (see
// beforeDevCommand / beforeBuildCommand in src-tauri/tauri.conf.json). It
// only counts directories (fast) and, for packages with too many variants,
// runs `cargo clean -p <package>` for that profile. The next build recompiles
// just those packages:
// * workspace crates (and the huge debug-only MCP bridge) churn on every
//   dependency change and are cheap to rebuild – limit MAX_OWN;
// * other dependencies rarely gain variants and are expensive to rebuild
//   (tokio, tauri, …) – limit MAX_DEPS.
//
// Usage: node scripts/prune-target.mjs [--dry-run]

import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const target = process.env.CARGO_TARGET_DIR ?? join(root, "target");
const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const MAX_OWN = 12;
const MAX_DEPS = 40;
const OWN = new Set(["netscope-app", "netscope-core", "netscope-cli", "tauri-plugin-mcp-bridge"]);

/** target/<dir> → cargo profile name. */
const PROFILES = [
  ["debug", "dev"],
  ["release", "release"],
];

function subdirs(path) {
  try {
    return readdirSync(path).filter((name) => {
      try {
        return statSync(join(path, name)).isDirectory();
      } catch {
        return false;
      }
    });
  } catch {
    return [];
  }
}

let cleaned = 0;
for (const [dir, profile] of PROFILES) {
  const buildDir = join(target, dir, "build");
  if (!existsSync(buildDir)) continue;
  const crowded = subdirs(buildDir)
    .map((pkg) => ({ pkg, variants: subdirs(join(buildDir, pkg)).length }))
    .filter((p) => p.variants > (OWN.has(p.pkg) ? MAX_OWN : MAX_DEPS))
    .sort((a, b) => b.variants - a.variants);
  if (crowded.length === 0) continue;

  const list = crowded.map((p) => `${p.pkg} (${p.variants})`).join(", ");
  console.log(`[prune-target] ${dir}: too many build variants – ${list}`);
  if (dryRun) continue;

  const cargoArgs = ["clean", "--profile", profile, ...crowded.flatMap((p) => ["-p", p.pkg])];
  const result = spawnSync("cargo", cargoArgs, { cwd: root, stdio: "inherit" });
  if (result.status === 0) {
    cleaned += crowded.length;
  } else {
    // Never block the build: a locked file (running app) only delays the cleanup.
    console.warn(`[prune-target] cargo ${cargoArgs.join(" ")} failed – continuing`);
  }
}
if (cleaned > 0) console.log(`[prune-target] cleaned ${cleaned} package(s); they rebuild on the next build`);
