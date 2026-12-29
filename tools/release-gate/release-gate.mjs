#!/usr/bin/env node
// Verifies that an exact commit SHA has a green CI workflow run (optionally
// dispatching one if missing or cancelled) before tagging a release.
// Zero-dependency Node.js CLI matching the mschulkind-oss release-gate contract.

import { pathToFileURL } from "node:url";

export function parseArgs(argv) {
  const cfg = {
    repo: "",
    sha: "",
    workflow: "ci.yml",
    requiredJobs: [],
    dispatchOnMissing: false,
    timeoutMs: 20 * 60 * 1000,
    pollIntervalMs: 15 * 1000,
    apiBase: "https://api.github.com",
    token: process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "",
    checkTag: "",
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${a}`);
      return argv[++i];
    };
    if (a === "--repo") cfg.repo = next();
    else if (a === "--sha") cfg.sha = next();
    else if (a === "--workflow") cfg.workflow = next();
    else if (a === "--required-jobs") {
      cfg.requiredJobs = next()
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (a === "--dispatch-on-missing") cfg.dispatchOnMissing = true;
    else if (a === "--timeout-ms") cfg.timeoutMs = Number(next());
    else if (a === "--poll-interval-ms") cfg.pollIntervalMs = Number(next());
    else if (a === "--api-base") cfg.apiBase = next().replace(/\/+$/, "");
    else if (a === "--token") cfg.token = next();
    else if (a === "--check-tag") cfg.checkTag = next();
    else throw new Error(`unknown flag: ${a}`);
  }

  if (!cfg.repo) throw new Error("--repo is required");
  if (!/^[0-9a-fA-F]{40}$/.test(cfg.sha)) {
    throw new Error(`--sha must be a 40-char hex commit SHA, got '${cfg.sha}'`);
  }
  cfg.sha = cfg.sha.toLowerCase();
  if (!Number.isFinite(cfg.timeoutMs) || cfg.timeoutMs <= 0) {
    throw new Error(`--timeout-ms must be a finite positive number, got '${cfg.timeoutMs}'`);
  }
  if (!Number.isFinite(cfg.pollIntervalMs) || cfg.pollIntervalMs <= 0) {
    throw new Error(
      `--poll-interval-ms must be a finite positive number, got '${cfg.pollIntervalMs}'`,
    );
  }
  return cfg;
}

async function ghFetch(cfg, path, options = {}) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "hurld-release-gate",
    ...(options.headers || {}),
  };
  if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
  const res = await fetch(`${cfg.apiBase}${path}`, { ...options, headers });
  return res;
}

export async function checkTagState(cfg) {
  if (!cfg.checkTag) return;
  const res = await ghFetch(
    cfg,
    `/repos/${cfg.repo}/git/ref/tags/${encodeURIComponent(cfg.checkTag)}`,
  );
  if (res.status === 404) return;
  if (!res.ok) {
    throw new Error(`failed to check tag ${cfg.checkTag}: HTTP ${res.status}`);
  }
  const ref = await res.json();
  let tagSha = ref?.object?.sha || "";
  if (ref?.object?.type === "tag" && tagSha) {
    const tagRes = await ghFetch(cfg, `/repos/${cfg.repo}/git/tags/${tagSha}`);
    if (!tagRes.ok) {
      throw new Error(
        `failed to dereference annotated tag ${cfg.checkTag}: HTTP ${tagRes.status}`,
      );
    }
    const tagObj = await tagRes.json();
    tagSha = tagObj?.object?.sha || tagSha;
  }
  if (tagSha.toLowerCase() !== cfg.sha.toLowerCase()) {
    throw new Error(
      `tag ${cfg.checkTag} already exists at ${tagSha} (expected ${cfg.sha})`,
    );
  }
}

async function listRuns(cfg) {
  const q = new URLSearchParams({ head_sha: cfg.sha, per_page: "20" });
  const res = await ghFetch(
    cfg,
    `/repos/${cfg.repo}/actions/workflows/${encodeURIComponent(cfg.workflow)}/runs?${q}`,
  );
  if (!res.ok) {
    throw new Error(`failed to list workflow runs: HTTP ${res.status}`);
  }
  const data = await res.json();
  const bySha = Array.isArray(data.workflow_runs) ? data.workflow_runs : [];
  return bySha.filter((r) => r.event !== "pull_request");
}

async function listDispatchedRuns(cfg) {
  const q = new URLSearchParams({ event: "workflow_dispatch", per_page: "20" });
  const res = await ghFetch(
    cfg,
    `/repos/${cfg.repo}/actions/workflows/${encodeURIComponent(cfg.workflow)}/runs?${q}`,
  );
  if (!res.ok) {
    throw new Error(`failed to list dispatched workflow runs: HTTP ${res.status}`);
  }
  const data = await res.json();
  const runs = Array.isArray(data.workflow_runs) ? data.workflow_runs : [];
  const needle = `sha=${cfg.sha}`.toLowerCase();
  return runs.filter((r) => {
    const head = (r.head_sha || "").toLowerCase();
    const name = (r.name || "").toLowerCase();
    const title = (r.display_title || "").toLowerCase();
    return head === cfg.sha || name.includes(needle) || title.includes(needle);
  });
}

function mergeRuns(a, b) {
  const seen = new Set();
  const out = [];
  for (const r of [...a, ...b]) {
    if (!seen.has(r.id)) {
      seen.add(r.id);
      out.push(r);
    }
  }
  return out;
}

async function listJobs(cfg, runId) {
  const res = await ghFetch(
    cfg,
    `/repos/${cfg.repo}/actions/runs/${runId}/jobs?per_page=100`,
  );
  if (!res.ok) {
    throw new Error(`failed to list jobs for run ${runId}: HTTP ${res.status}`);
  }
  const data = await res.json();
  return Array.isArray(data.jobs) ? data.jobs : [];
}

async function dispatchWorkflow(cfg) {
  const res = await ghFetch(
    cfg,
    `/repos/${cfg.repo}/actions/workflows/${encodeURIComponent(cfg.workflow)}/dispatches`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ref: "main", inputs: { sha: cfg.sha } }),
    },
  );
  if (!res.ok && res.status !== 204) {
    throw new Error(`failed to dispatch ${cfg.workflow}: HTTP ${res.status}`);
  }
}

function requiredJobsGreen(jobs, requiredJobs) {
  if (!requiredJobs.length) return true;
  for (const name of requiredJobs) {
    const match = jobs.find((j) => j.name === name);
    if (!match || match.status !== "completed" || match.conclusion !== "success") {
      return false;
    }
  }
  return true;
}

const IN_FLIGHT_STATUSES = new Set([
  "queued",
  "in_progress",
  "waiting",
  "requested",
  "pending",
]);

export async function runGate(cfg, { log = console.log } = {}) {
  await checkTagState(cfg);

  const deadline = Date.now() + cfg.timeoutMs;
  let dispatched = false;

  while (true) {
    const headRuns = await listRuns(cfg);
    const dispatchRuns = await listDispatchedRuns(cfg).catch(() => []);
    const runs = mergeRuns(headRuns, dispatchRuns);
    const completedSuccess = runs.filter(
      (r) => r.status === "completed" && r.conclusion === "success",
    );
    for (const run of completedSuccess) {
      const jobs = await listJobs(cfg, run.id);
      if (requiredJobsGreen(jobs, cfg.requiredJobs)) {
        log(
          `release-gate: OK (run ${run.id} verified for ${cfg.sha} with jobs [${cfg.requiredJobs.join(", ")}])`,
        );
        return { ok: true, runId: run.id, dispatched };
      }
    }

    const inFlight = runs.some((r) => IN_FLIGHT_STATUSES.has(r.status));
    if (!inFlight) {
      if (cfg.dispatchOnMissing && !dispatched) {
        log(`release-gate: dispatching ${cfg.workflow} for ${cfg.sha}...`);
        await dispatchWorkflow(cfg);
        dispatched = true;
      } else if (dispatched && runs.length === 0) {
        // Dispatched run has not materialized in the API yet; keep polling until deadline.
      } else {
        throw new Error(
          `no passing ${cfg.workflow} run for ${cfg.sha} (required jobs: [${cfg.requiredJobs.join(", ")}])`,
        );
      }
    }

    if (Date.now() >= deadline) {
      throw new Error(`timed out waiting for ${cfg.workflow} on ${cfg.sha}`);
    }
    await new Promise((r) => setTimeout(r, cfg.pollIntervalMs));
  }
}

const isMain =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runGate(parseArgs(process.argv.slice(2))).catch((err) => {
    console.error(`release-gate: ${err.message}`);
    process.exit(1);
  });
}
