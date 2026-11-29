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
2. Edit the release notes (highlights, known limitations from the roadmap).
3. *Publish release*. Publishing creates the git tag if it does not exist yet.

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

## Not yet: automatic updates

`tauri-plugin-updater` needs its own signing key pair (`pnpm tauri signer
generate`), the public key in `tauri.conf.json` and the private key as the
secret `TAURI_SIGNING_PRIVATE_KEY`. Planned as a follow-up (docs/ROADMAP.md).
