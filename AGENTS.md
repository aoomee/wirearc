# WireArc Repository Guidelines (`AGENTS.md`)

All contributors and coding agents working on `aoomee/wirearc` must follow these conventions.

## 1. Git Identity (Mandatory)

- **Never** commit with a personal local OS username or `*.local` email address.
- Always commit as:
  - `user.name`: `aoomee`
  - `user.email`: `244301164+aoomee@users.noreply.github.com`
- Ensure both `Author` and `Committer` match this identity:
  ```bash
  git config --local user.name "aoomee"
  git config --local user.email "244301164+aoomee@users.noreply.github.com"
  ```
- Do **not** add `Co-authored-by:` trailers or tool/model attribution signatures to commit messages.

## 2. Commit Message Convention

- Use **Conventional Commits**: `<type>(<scope>): <concise summary>`
- Common types: `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `chore`
- Common scopes: `ui`, `wg`, `agent`, `security`, `db`, `sub`, `ci`
- For multi-part changes, include a concise bullet list in the commit body explaining scope and rationale.

## 3. Architecture & Security Invariants (Non-Negotiable)

- **WireGuard Fail-Closed Guarantees**:
  - On entry failure, lease expiration, revocation, or verification mismatch, traffic must remain blocked (`Action: "reject"`). Never fall back silently to direct egress or expose the entry node's public IP.
  - Never persist in-memory `active` lease authorization across restarts to resume forwarding without full re-verification.
  - Panel restarts must never extend an existing `RecoveryDeadline`.
  - All WireGuard control operations must enforce dual-side bound credentials over HTTPS/WSS.
- **Credential & Secret Isolation**:
  - Public/bootstrap frontend responses (e.g. homepage bootstrap JSON, `/api/get-nodes`) must never expose backend secrets such as Cloudflare `TunnelToken`.
- **Database Safety**:
  - Distinguish missing vs. corrupt `dbconfig.json`; never silently overwrite config or fall back from PostgreSQL to SQLite on startup error.
- **UI Consistency**:
  - Preserve responsive layout without horizontal overflow across `1280px`, `375px`, and `320px` viewports.
  - Keep card header action buttons compact (`30px` height, `9px` radius) and modal footer buttons uniform (`34px` height, `10px` radius).
  - Center all modal empty states and loading spinners both horizontally and vertically within their container.
  - Collapsible sections in the node editor modal must start collapsed by default on open.

## 4. Pre-Push Verification & Tests

- After backend changes, run and pass:
  ```bash
  go test ./...
  go vet ./...
  go test -race ./internal/database ./internal/requestmeta ./internal/service ./internal/agent/wgrelay ./internal/server
  ```
- After frontend template changes (`templates/**`), **always review and update the Playwright regression tests (`tests/*.cjs`)**, especially `tests/node-wg-ui.cjs` when touching `edit_node_modal.html` or `node_wg_editor.html`.
- After pushing to `main`, verify that the `CI` workflow passes all jobs (`tests`, `Docker (amd64)`, `Docker (arm64)`):
  ```bash
  gh run list --commit "$(git rev-parse HEAD)" --workflow CI --json databaseId,status,conclusion
  gh run watch <CI_RUN_ID> --interval 10 --exit-status
  ```

## 5. Releases & Docker Image Publishing

- **Never** manually create or push git tags (`git tag vX.Y.Z && git push origin vX.Y.Z`).
- Only release after `CI` is completely green on the target `main` commit.
- Check the latest version first (`gh release list --limit 5`), increment semver (e.g., `v1.0.7` -> `v1.0.8`), and trigger `.github/workflows/release-main.yml`:
  ```bash
  gh workflow run release-main.yml --ref main -f version=vX.Y.Z
  ```
- Match the run ID by exact `headSha`, watch it until all jobs succeed (`validate-version`, `test/*`, `image (amd64)`, `image (arm64)`, `publish`), and verify the published release via `gh release view vX.Y.Z`.
- Pure documentation-only changes (such as updating `AGENTS.md` or `README.md`) do **not** require cutting a new release or Docker image.
- When reporting a release to the user, clearly state whether only the **Panel Docker image** needs updating or if **VPS Agents** must also be updated.
