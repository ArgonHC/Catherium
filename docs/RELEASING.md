# Publishing changes and releases (GitHub Desktop, no command line)

This guide is for maintainers who update the repository with GitHub Desktop
(for example on Bazzite, where GitHub Desktop runs as a Flatpak) and publish
releases in the GitHub web interface. No terminal is needed.

A release consists of what GitHub Actions builds for you:

| Asset | Purpose |
|---|---|
| `catherium-vX.Y.Z-linux-amd64.tar.gz`, `…-arm64.tar.gz` | binary, systemd unit, scripts, docs |
| `SHA256SUMS` | checksums of the archives |
| `SHA256SUMS.sig` | Ed25519 signature of `SHA256SUMS`; `install.sh` and `update.sh` refuse releases without a valid signature |
| `catherium-vX.Y.Z.spdx.json` | software bill of materials (SBOM) |

`install.sh` always installs the newest **published release**. A tag alone
is not enough: if the release workflow fails, no release exists and the
installer stops with "no published release found".

---

## 1. One-time setup: the release signing key

The private signing key lives only in a GitHub secret. Its public half is in
the repository (`deploy/release-signing-key.pub`) and built into `install.sh`
and `update.sh`.

1. Open the file `release-signing-key.pem` (you received it separately from
   the source code) with a text editor (on Bazzite: right-click › Open with ›
   KWrite or Kate). It looks like this:

   ```
   -----BEGIN PRIVATE KEY-----
   MC4CAQAwBQYDK2VwBCIE…
   -----END PRIVATE KEY-----
   ```

2. Select everything (Ctrl+A) and copy it (Ctrl+C), including the BEGIN and
   END lines.
3. On github.com open the repository › **Settings** › **Secrets and
   variables** › **Actions** › **New repository secret**.
4. Name: `RELEASE_SIGNING_KEY`, Secret: paste (Ctrl+V) › **Add secret**.
5. Store the key file in your password manager (as an attachment or secure
   note), then delete it from the Downloads folder and empty the trash.

Anyone with this key can sign releases that your servers will install, so do
not commit it, mail it or keep it in the Downloads folder.

> **Replacing the key later** (for example because it was exposed): generate
> a new key pair, put the new public key into
> `deploy/release-signing-key.pub` and into the `RELEASE_PUBKEY` block of
> `scripts/install.sh` and `scripts/update.sh`, update the secret, and publish
> a new release. Ask for help with this step if you do not use a terminal.

---

## 2. Putting a new version into the repository

Usually changes are pushed to `main` directly; then skip to step 9 and
check that CI is green. If you receive a new version as
`catherium-vX.Y.Z-source.tar.gz` instead:

1. **Extract the archive.** In Dolphin, right-click the file › *Extract* ›
   *Extract archive here*. You get a folder `Catherium`.
2. **Open your repository folder.** In GitHub Desktop: *Repository* › *Show
   in your File Manager*. This opens your local clone (often
   `~/Documents/GitHub/Catherium`).
3. **Show hidden files in both Dolphin windows: press Ctrl+H.** This matters:
   the folders `.github` (release and CI workflows) and the file `.gitignore`
   start with a dot and are hidden otherwise. If they are missing, GitHub
   cannot build releases.
4. **Empty the repository folder except `.git`.** In your repository folder,
   select everything *except* the `.git` folder and move it to the trash.
   This makes sure that files removed in the new version also disappear.
   Never delete `.git`: it is your repository history.
5. **Copy the new version in.** Open the extracted `Catherium` folder,
   select everything (Ctrl+A, hidden files shown) and copy it (Ctrl+C). In the
   repository folder, paste (Ctrl+V).
6. **Check in GitHub Desktop.** The *Changes* tab now lists the modified,
   new and deleted files. Spot-check: `.github/workflows/release.yml` and
   `CHANGELOG.md` should appear if they changed. If *every* file shows as
   changed although only a few changed, line endings were altered by an
   editor; do not open the files in a Windows editor before committing.
7. **Commit.** Bottom left: Summary `Catherium vX.Y.Z`, then **Commit to
   main**.
8. **Push.** Top bar: **Push origin**.
9. **Wait for the tests.** On github.com open the repository › **Actions** ›
   **CI**. The run for your commit must finish with a green check mark
   (about 3–5 minutes, including a full install, update and rollback on a
   real systemd host).

---

## 3. Publishing the release

Do this only after CI is green.

1. On github.com open the repository › **Releases** (right side of the start
   page) › **Draft a new release**.
2. **Choose a tag** › type the version, e.g. `v0.2.0` › click **Create new
   tag: v0.2.0 on publish**. Target: `main`.
3. **Release title**: `Catherium v0.2.0`.
4. **Description**: copy the section of `CHANGELOG.md` for this version, or
   click **Generate release notes**.
5. Click **Publish release**.
6. Open **Actions** › **Release**. The workflow builds the archives, signs
   them and attaches them to the release (about 2–3 minutes).
7. Open the release page again. Under **Assets** you should see both
   `.tar.gz` archives, `SHA256SUMS`, `SHA256SUMS.sig` and the `.spdx.json`.

From now on `install.sh` installs this version and existing servers update
with `sudo /opt/catherium/update.sh`.

**Alternative with GitHub Desktop:** *History* tab › right-click your commit
› **Create Tag…** › `v0.2.0` › **Push origin**. The release workflow then
creates the release itself, with the notes from `CHANGELOG.md`.

---

## 4. When something fails

- **Actions › Release shows a red X:** click the run, then the red step.
  - *"The repository secret RELEASE_SIGNING_KEY is missing"* › do section 1,
    then click **Re-run all jobs**.
  - *"RELEASE_SIGNING_KEY does not match deploy/release-signing-key.pub"* ›
    the secret contains a different key; paste the correct file content.
  - Anything else: copy the red log lines and send them for analysis.
- **The release has no assets:** the workflow failed (see above). After
  fixing it, use **Actions** › **Release** › **Run workflow**, enter the tag
  (e.g. `v0.2.0`) and run it; the assets are added to the existing release.
- **CI is red:** do not publish. Click the failed run › failed step and send
  the log.
- **Wrong release published:** on the release page click the pencil ›
  **Delete this release**. Delete the tag as well (repository › *Tags* ›
  the tag › *Delete*), fix the problem and publish again with the same or a
  new version number.

## 5. Version numbers

The version shown by `catherium version` comes from the tag; nothing has to be
edited in the code. Use `vMAJOR.MINOR.PATCH` (e.g. `v0.2.0`, `v0.2.1` for a
bug fix) and add a matching `## vX.Y.Z` section to `CHANGELOG.md` before
committing.

## 6. Repository presentation (About, topics)

Everything here is done once in the GitHub web interface.

**About** (start page › gear icon next to *About*):

- *Description*:
  `Self-hosted, agentless manager for Linux servers, VMs, containers and NAS systems: dashboard, monitoring over SSH, TOTP login, encrypted credentials. Single Go binary.`
- *Topics*: `homelab`, `server-management`, `monitoring`, `ssh`,
  `self-hosted`, `golang`, `security`, `qnap`, `proxmox`.
- Tick *Releases*; untick *Packages* and *Deployments* if unused.

The logo at the top of the README is `docs/assets/catherium-icon.svg` — the
same icon as the web UI's favicon.
