# ValenceRMM

A Rust workspace (`valencermm-server`, `valencermm-agent`, `valencermm-cli`,
`valencermm-proto`) plus a Preact web UI in `valencermm-web`. Domain terms are in
`CONTEXT.md`; deployment is in `doc/deploy.md`.

User docs are in `doc/` (index: `doc/README.md`). A change to what Operators can
do or see updates its page in `doc/guide/` (web UI steps and the CLI command),
and a change to authentication, the Agent connection, roles, stored data or
retention updates `doc/security.md`.

## Setup

A fresh checkout needs a Rust stable toolchain (with rustfmt and clippy),
Node 24 and Docker. Then:

```bash
(cd valencermm-web && npm ci)
```

Server tests use `sqlx::test`, which needs a Postgres server in `DATABASE_URL`
(for example `postgres://postgres:password@localhost:5432/postgres`).
`scripts/init_db.sh` starts one in Docker. No env files to copy.

## Dev server

The web UI alone, on a given port:

```bash
cd valencermm-web && npm run dev -- --port <port> --strictPort
```

It shows the sign-in page; anything past that needs a running Server
(`valencermm-server serve`, which needs Postgres and a TLS certificate; see
`doc/deploy.md`).

## Conventions

The Agent spawns system tools only by the absolute path from `system_tool`
(`valencermm-agent/src/system_tool.rs`), never by a bare name;
`valencermm-agent/tests/system_tool_scan.rs` enforces this.

The `node-html-parser` override in `valencermm-web/package.json` exists for the
`css-what`/`domutils` advisories. Remove it once `vite-prerender-plugin` depends
on a `node-html-parser` release that needs no override.

## Validation

`factory/checks.sh` runs all of these (and starts a throwaway Postgres if
`DATABASE_URL` is unset):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd valencermm-web && npm ci && npm run build)
```

The test of what Windows does at a Remote Desktop sign-in
(`valencermm-agent/src/private_desktop_real_windows.rs`) runs only in CI, on
Windows Server. The client it signs in with, `valencermm-agent/test/rdp-client`,
is a Cargo workspace of its own, which the commands above do not cover.

The Private Desktop and Console Takeover pages have browser tests, which
`factory/checks.sh` does not run; CI does. They need Google Chrome installed and build the rest themselves,
including a stand-in for Windows (`valencermm-web/test/stand-in`, a Cargo
workspace of its own that the commands above do not cover, which also builds
the Agent's RFB code from source). Run them after a change to either page, its
content policy, the IronRDP packages, noVNC or the Agent's RFB code
(`valencermm-agent/src/desktop_helper/rfb.rs`):

```bash
cd valencermm-web && npm run test:browser
```

## Software factory

`/factory run` builds every open GitHub issue labeled `factory` through
intake → spec → build → gate → review → approve, one PR per issue. State is in
`factory/jobs/` (gitignored); `factory/bin/job` is its only writer. Checks:
`factory/checks.sh`. Dashboard: `cd factory && python3 -m http.server`, then
open http://localhost:8000/dashboard.html.

Each job works in its own git worktree, a full checkout of the repo at
`.worktrees/<job-id>` (gitignored). A tool run from the repo root that doesn't
read `.gitignore` sees those copies too; exclude `.worktrees/` in its config.
