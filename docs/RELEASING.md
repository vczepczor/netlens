# Releasing NetScope

Releases are built by GitHub Actions (`.github/workflows/release.yml`) on all
three systems and uploaded to a **draft** GitHub release. Nothing is published
until a maintainer checks the draft and clicks *Publish*.

## 1. Prepare the version

The version has one source: `version` in the workspace `Cargo.toml`
(`[workspace.package]`). Tauri reads it from there; `package.json` must carry
the same number – the test `version_has_one_source` (in `src-tauri`) fails
otherwise.

1. Bump `version` in `Cargo.toml` and `package.json` (semantic versioning).
2. Update `docs/ROADMAP.md` (what is in the release).
3. Run all checks (see README → Development) and commit:
   `chore(release): v0.2.0`.

## 2. Build the draft

```powershell
git tag v0.2.0
git push origin main v0.2.0
```

Pushing the tag starts the *Release* workflow. It can also be started by hand
(*Actions → Release → Run workflow*) to test the pipeline; it then creates a
draft named after the version in `Cargo.toml`.

Each matrix job uploads its installers to the same draft:

| Job | Files |
|---|---|
| Windows | `NetScope_<v>_x64-setup.exe` (NSIS, per user), `NetScope_<v>_x64_en-US.msi` |
| macOS Apple Silicon / Intel | `NetScope_<v>_aarch64.dmg`, `NetScope_<v>_x64.dmg`, `.app.tar.gz` |
| Linux | `.AppImage`, `.deb`, `.rpm` |

## 3. Check and publish

1. Download at least the installer for your own system from the draft and
   start it once.
2. Wait until **all four** build jobs are green. A macOS job that ends as
   *cancelled* without any step had no free GitHub runner: re-run the failed
   jobs, if needed several times.
3. Only then edit the release notes (highlights, known limitations from the
   roadmap). Editing a draft through the API without sending `tag_name`
   removes its tag, and a job that finishes later then creates a second draft.
   The app shows the `notes` from `latest.json`, not the text of the release
   page, so update both.
4. *Publish release*. Publishing creates the git tag if it does not exist yet.

Never publish a release built from an unreviewed commit.

## Code signing (not set up yet)

Unsigned installers work, but Windows SmartScreen and macOS Gatekeeper warn
the user (README → Installation explains the steps). Signing needs paid
certificates that belong to the maintainer; **certificates and passwords go
into GitHub → Settings → Secrets and variables → Actions only – never into
the repository.**

### macOS (Developer ID + notarization)

Requires an Apple Developer Program membership (99 USD/year).

| Secret | Content |
|---|---|
| `APPLE_CERTIFICATE` | Base64 of the exported *Developer ID Application* `.p12` |
| `APPLE_CERTIFICATE_PASSWORD` | Password of the `.p12` |
| `APPLE_SIGNING_IDENTITY` | e.g. `Developer ID Application: Name (TEAMID)` |
| `APPLE_ID`, `APPLE_PASSWORD` | Apple ID and an app-specific password (notarization) |
| `APPLE_TEAM_ID` | Team ID |

The workflow enables signing and notarization automatically when
`APPLE_CERTIFICATE` exists. See the Tauri guide *Distribute → macOS → Code
signing*.

### Windows

Two options, both need changes in `src-tauri/tauri.conf.json`
(`bundle.windows`) plus secrets:

- **Azure Trusted Signing** (cheapest for individuals in supported
  countries): set `bundle.windows.signCommand` to the `trusted-signing-cli`
  call and store the Azure credentials as secrets.
- **OV/EV certificate**: import the certificate in a workflow step and set
  `bundle.windows.certificateThumbprint`, `digestAlgorithm` and
  `timestampUrl`.

See the Tauri guide *Distribute → Windows → Code signing*.

### Linux

AppImage/deb/rpm are distributed unsigned; checksums on the release page are
enough for now.

## Automatic updates

Installed apps check
`https://github.com/vczepczor/netlens/releases/latest/download/latest.json`
once a day (users can switch this off in Settings → Updates) and offer the
newer version; nothing is installed without the user's click. GitHub serves
`releases/latest` only for a **published** release, so drafts and
prereleases are never offered.

Every update is verified against the minisign **public key** in
`src-tauri/tauri.conf.json` (`plugins.updater.pubkey`) before it is
installed. This key pair is separate from code signing and free.

### One-time setup (maintainer)

```powershell
New-Item -ItemType Directory -Force "$HOME\.tauri"
pnpm tauri signer generate -w "$HOME\.tauri\netscope-updater.key"
Get-Content -Raw "$HOME\.tauri\netscope-updater.key" | gh secret set TAURI_SIGNING_PRIVATE_KEY
gh secret set TAURI_SIGNING_PRIVATE_KEY_PASSWORD
```

- Put the content of `netscope-updater.key.pub` into `plugins.updater.pubkey`.
- **Back up the private key file and its password** (e.g. in a password
  manager). If they are lost, installed copies can never be updated again –
  users would have to reinstall by hand from a release built with a new key.
- Never commit the private key or paste it anywhere except GitHub Secrets.

### What the workflow does

When `TAURI_SIGNING_PRIVATE_KEY` exists, the release workflow builds with
`--config src-tauri/tauri.updater.conf.json` (`createUpdaterArtifacts`), so
every bundle gets a `.sig` file and `tauri-action` uploads `latest.json`
(Windows entries point to the per-user NSIS setup). Without the secret the
installers still build, with a warning in the log, but installed apps cannot
update to that release. Local `pnpm tauri build` never needs the key.

### Check before publishing

The draft must contain `latest.json` and a `.sig` next to every installer.
`latest.json` lists `windows-x86_64`, `darwin-aarch64`, `darwin-x86_64` and
`linux-x86_64` with the new version. After publishing, an installed older
version finds the update under Settings → Updates → *Check now*.
