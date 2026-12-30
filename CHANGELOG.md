# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Types of changes: `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`,
`Security`. Entries are hand-edited (no scriv) — see
[CONTRIBUTING.md](CONTRIBUTING.md).

## [Unreleased]

### Added

- `.github/workflows/ci.yaml`: CI runs `uv lock --check`, so a PR
  whose `uv.lock` no longer matches `pyproject.toml` fails (qte77/.github#37)
- **GHSA source** (`source: ghsa`) — GitHub Security Advisories via the REST
  `/advisories` API; advisory `html_url` carried in `refs` as CC-BY 4.0
  attribution (schema 1.3.0).
- **MSRC source** (`source: msrc`) — Microsoft Security Response Center CVRF
  v3.0 (schema 1.4.0). Built against the documented shape; runs behind graceful
  degradation as MSRC's WAF may block datacenter IPs.
- **NVD vendor inference** — when CPE analysis is absent, infer vendors from
  `github.com/<org>` references (host-anchored).
- **GHSA vendor inference** — GHSA rows carry `vendors` (the
  `source_code_location` GitHub org, else affected package names), so the
  vendor showcase admits in-scope OSS advisories (#71).
- **Graceful per-source degradation** — one source failing is logged and
  skipped instead of sinking the whole refresh; only an all-sources failure errors.
- **Docs**: `CONTRIBUTING.md`, `docs/SCHEMA.md`, `docs/reusable-workflow.md`;
  release tooling via `bump-my-version` + `make` targets.

### Changed

- `.github/dependabot.yml`: version updates once a month instead of once a week
- **Auto-PR commits are now signed** — the weekly refresh commits via the Git
  Data API (web-flow signed), so the PR auto-merges under `required_signatures`.
- **Showcase filter** swapped from a keyword set to a CPE/ref-derived **vendor
  allowlist** (more precise), gated to this repo's own cron.
- **README** adopted the doc-structure canon (Hero → What → How → Why → Refs →
  License) with badges; depth moved to `docs/`. C1 schema is now **1.4.0**.
- Refreshed the browser User-Agent pool to current major versions.

### Fixed

- `update_feed.yaml` closes a feed PR still open from an earlier run before it opens a new one, so
  two open PRs no longer rewrite the same files. Only PRs opened by the workflow's bot from an
  `auto-update-*` branch of the same repo, and touching only the two feed files of the same
  `out_dir`, qualify; this also applies in repos that call the workflow. Outcomes that keep a
  branch are now written to the step summary too
- `update_feed.yaml` fails when a feed PR is still unmerged after 15 minutes and the same run had
  already replaced an earlier unmerged one. Such runs were green while main got no new feed
- `update_feed.yaml` accepts any spelling of `out_dir` (`./data`, `data//`, `.`) when it looks for
  its earlier PR, and fails if the directory is outside the repository; that run was green before
- `update_feed.yaml` deletes the data PR's `auto-update-*` branch once the auto-merge lands
  (waits up to 15 minutes; keeps the branch if the PR is still open or was closed). `--delete-branch`
  together with `--auto` doesn't delete it, and leftover branches piled up
- GHSA fetch now follows `Link: rel="next"` cursor pagination (bounded by a
  20-page guard) instead of stopping at the first 100 advisories (#68).
- KEV `notes` with multiple semicolon-separated URLs now split into distinct
  `refs[]` entries.
- The producer creates a missing output directory instead of raising
  `FileNotFoundError`.
- One-time warning when the NVD host is queried without `NVD_API_KEY`.
- Data-only auto-PRs are no longer blocked by a required CodeQL check.

### Security

- `msgpack` 1.2.1 -> 1.2.4 in `uv.lock` (CVE-2026-114613), which had made `make audit` and every PR fail
- Bumped `pydantic-settings` to 2.14.2 (symlink-traversal advisory) and
  `actions/checkout` to v7.
- Restricted the repo Actions policy to a `selected` allowlist (github-owned +
  pinned third-party actions) and added a `pip-audit` dependency gate.
