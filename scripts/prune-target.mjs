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
// With --session-end (run by a local Claude Code SessionEnd hook) it also
// frees the space that only speeds up the next build, so a long coding
// session does not fill the disk:
// * target/debug/incremental – incremental compilation caches;
// * target/release – release builds (`pnpm tauri build`);
// * every variant of the workspace crates (they rebuild in about a minute).
// Third-party dependencies stay, so the next build does not start from zero.
//
// Usage: node scripts/prune-target.mjs [--dry-run] [--session-end]

import { existsSync, readdirSync, rmSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const target = process.env.CARGO_TARGET_DIR ?? join(root, "target");
const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const sessionEnd = args.includes("--session-end");
const MAX_OWN = sessionEnd ? 0 : 12;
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

if (sessionEnd) {
  for (const dir of [join(target, "debug", "incremental"), join(target, "release")]) {
    if (!existsSync(dir)) continue;
    console.log(`[prune-target] removing ${dir}`);
    if (dryRun) continue;
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 2 });
    } catch (err) {
      // A file locked by a running build or app only delays the cleanup.
      console.warn(`[prune-target] could not remove ${dir}: ${err.message}`);
    }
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
