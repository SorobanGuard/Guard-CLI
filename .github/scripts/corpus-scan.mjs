#!/usr/bin/env node
// Scans the pinned corpus of public Soroban repositories (#1184) and compares
// finding counts per (repo, check, severity) with .github/corpus/baseline.json.
//
//   node .github/scripts/corpus-scan.mjs --bin target/release/soroban-guard [--work DIR] [--update]
//
// Writes corpus-report.md and corpus-counts.json into --work (a temporary
// directory by default), next to the checkouts.
// Exits 0 whether or not counts drifted (it never gates PRs); sets
// `drift=true|false` in $GITHUB_OUTPUT. Exits 2 only when a scan can't run.
// Nothing from the scanned repositories is written anywhere but --work.
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const here = new URL(".", import.meta.url).pathname;
const CORPUS = resolve(here, "../corpus");
const REPOS = join(CORPUS, "repos.json");
const BASELINE = join(CORPUS, "baseline.json");

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : fallback;
}
const bin = resolve(arg("--bin", "target/release/soroban-guard"));
const work = resolve(arg("--work", join(tmpdir(), "soroban-guard-corpus")));
const update = process.argv.includes("--update");

function fail(message) {
  console.error(`corpus-scan: ${message}`);
  process.exit(2);
}

/** Shallow checkout of exactly `commit`, reusing a previous checkout. */
function checkout(repo) {
  const dir = join(work, repo.name);
  const git = (...a) => execFileSync("git", ["-C", dir, ...a], { stdio: ["ignore", "ignore", "inherit"] });
  if (existsSync(join(dir, ".git"))) {
    const head = execFileSync("git", ["-C", dir, "rev-parse", "HEAD"]).toString().trim();
    if (head === repo.commit) return dir;
    rmSync(dir, { recursive: true, force: true });
  }
  mkdirSync(dir, { recursive: true });
  git("init", "-q");
  git("remote", "add", "origin", repo.url);
  git("fetch", "-q", "--depth", "1", "origin", repo.commit);
  git("checkout", "-q", "--detach", "FETCH_HEAD");
  return dir;
}

/** `{ "check|severity": count }` for one repository. */
function scan(dir) {
  const run = spawnSync(bin, ["scan", dir, "--json", "--fail-on", "high", "--no-color"], {
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  // 0: no high findings, 1: findings at or above --fail-on; anything else is a failure.
  if (run.error || (run.status !== 0 && run.status !== 1)) {
    fail(`scan of ${dir} failed (exit ${run.status}): ${run.error?.message ?? run.stderr.slice(0, 2000)}`);
  }
  const counts = {};
  for (const f of JSON.parse(run.stdout).findings ?? []) {
    const key = `${f.check_name}|${f.severity}`;
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)));
}

const { repos } = JSON.parse(readFileSync(REPOS, "utf8"));
if (!existsSync(bin)) fail(`no soroban-guard binary at ${bin} (build with cargo build --release --locked -p soroban-guard-cli)`);
mkdirSync(work, { recursive: true });

const current = { repos: {} };
for (const repo of repos) {
  if (!/^[0-9a-f]{40}$/.test(repo.commit)) fail(`${repo.name}: commit must be a full 40-character SHA`);
  console.error(`corpus-scan: ${repo.name} @ ${repo.commit.slice(0, 12)}`);
  current.repos[repo.name] = { commit: repo.commit, counts: scan(checkout(repo)) };
}
writeFileSync(join(work, "corpus-counts.json"), JSON.stringify(current, null, 2) + "\n");

if (update) {
  writeFileSync(BASELINE, JSON.stringify(current, null, 2) + "\n");
  console.error(`corpus-scan: wrote ${BASELINE}`);
  process.exit(0);
}

const baseline = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, "utf8")) : { repos: {} };
const rows = [];
for (const name of new Set([...Object.keys(baseline.repos), ...Object.keys(current.repos)])) {
  const before = baseline.repos[name];
  const after = current.repos[name];
  if (before && after && before.commit !== after.commit) {
    rows.push(`| ${name} | (pinned commit changed: ${before.commit.slice(0, 12)} → ${after.commit.slice(0, 12)}; regenerate the baseline) | | | |`);
  }
  const keys = new Set([...Object.keys(before?.counts ?? {}), ...Object.keys(after?.counts ?? {})]);
  for (const key of [...keys].sort()) {
    const was = before?.counts?.[key] ?? 0;
    const now = after?.counts?.[key] ?? 0;
    if (was !== now) {
      const [check, severity] = key.split("|");
      rows.push(`| ${name} | \`${check}\` | ${severity} | ${was} → ${now} | ${now > was ? "+" : ""}${now - was} |`);
    }
  }
}

const drift = rows.length > 0;
const report = drift
  ? [
      "Finding counts on the pinned corpus of public Soroban contracts changed against `.github/corpus/baseline.json`.",
      "",
      "| Repository | Check | Severity | Baseline → now | Δ |",
      "|---|---|---|---|---|",
      ...rows,
      "",
      "An increase may be a new false positive; a decrease may be a lost true positive. If the change is intended, regenerate the baseline (see `docs/corpus-scan.md`).",
    ].join("\n")
  : "Finding counts on the pinned corpus match `.github/corpus/baseline.json`.";
writeFileSync(join(work, "corpus-report.md"), report + "\n");
console.log(report);
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `drift=${drift}\n`);
