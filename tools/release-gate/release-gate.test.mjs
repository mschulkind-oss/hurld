import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { parseArgs, runGate } from "./release-gate.mjs";

const SHA = "0123456789abcdef0123456789abcdef01234567";
const OTHER_SHA = "fedcba9876543210fedcba9876543210fedcba98";

function startMock(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      handler(req, url, res);
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        base: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

test("passes when exact SHA has green workflow run and required job", async () => {
  const srv = await startMock((req, url, res) => {
    if (url.pathname.endsWith("/git/ref/tags/v0.1.0")) return sendJson(res, 404, {});
    if (url.pathname.endsWith("/actions/workflows/ci.yml/runs")) {
      return sendJson(res, 200, {
        workflow_runs: [{ id: 101, status: "completed", conclusion: "success" }],
      });
    }
    if (url.pathname.endsWith("/actions/runs/101/jobs")) {
      return sendJson(res, 200, {
        jobs: [{ name: "check", status: "completed", conclusion: "success" }],
      });
    }
    sendJson(res, 404, {});
  });
  try {
    const cfg = parseArgs([
      "--repo", "mschulkind-oss/hurld",
      "--sha", SHA,
      "--workflow", "ci.yml",
      "--required-jobs", "check",
      "--check-tag", "v0.1.0",
      "--api-base", srv.base,
      "--poll-interval-ms", "5",
    ]);
    const out = await runGate(cfg, { log: () => {} });
    assert.equal(out.ok, true);
    assert.equal(out.runId, 101);
    assert.equal(out.dispatched, false);
  } finally {
    await srv.close();
  }
});

test("dispatches workflow when missing and waits for green run", async () => {
  let dispatched = false;
  let calls = 0;
  const srv = await startMock((req, url, res) => {
    if (url.pathname.endsWith("/actions/workflows/ci.yml/dispatches") && req.method === "POST") {
      dispatched = true;
      res.writeHead(204);
      res.end();
      return;
    }
    if (url.pathname.endsWith("/actions/workflows/ci.yml/runs")) {
      calls += 1;
      if (calls === 1) return sendJson(res, 200, { workflow_runs: [] });
      return sendJson(res, 200, {
        workflow_runs: [{ id: 202, status: "completed", conclusion: "success" }],
      });
    }
    if (url.pathname.endsWith("/actions/runs/202/jobs")) {
      return sendJson(res, 200, {
        jobs: [{ name: "check", status: "completed", conclusion: "success" }],
      });
    }
    sendJson(res, 404, {});
  });
  try {
    const cfg = parseArgs([
      "--repo", "mschulkind-oss/hurld",
      "--sha", SHA,
      "--required-jobs", "check",
      "--dispatch-on-missing",
      "--api-base", srv.base,
      "--poll-interval-ms", "5",
      "--timeout-ms", "1000",
    ]);
    const out = await runGate(cfg, { log: () => {} });
    assert.equal(dispatched, true);
    assert.equal(out.dispatched, true);
    assert.equal(out.runId, 202);
  } finally {
    await srv.close();
  }
});

test("rejects when existing tag points to a different SHA", async () => {
  const srv = await startMock((req, url, res) => {
    if (url.pathname.endsWith("/git/ref/tags/v0.1.0")) {
      return sendJson(res, 200, { object: { type: "commit", sha: OTHER_SHA } });
    }
    sendJson(res, 404, {});
  });
  try {
    const cfg = parseArgs([
      "--repo", "mschulkind-oss/hurld",
      "--sha", SHA,
      "--check-tag", "v0.1.0",
      "--api-base", srv.base,
    ]);
    await assert.rejects(() => runGate(cfg, { log: () => {} }), /already exists at/);
  } finally {
    await srv.close();
  }
});

test("rejects when required job failed even if run succeeded", async () => {
  const srv = await startMock((req, url, res) => {
    if (url.pathname.endsWith("/actions/workflows/ci.yml/runs")) {
      return sendJson(res, 200, {
        workflow_runs: [{ id: 303, status: "completed", conclusion: "success" }],
      });
    }
    if (url.pathname.endsWith("/actions/runs/303/jobs")) {
      return sendJson(res, 200, {
        jobs: [{ name: "check", status: "completed", conclusion: "failure" }],
      });
    }
    sendJson(res, 404, {});
  });
  try {
    const cfg = parseArgs([
      "--repo", "mschulkind-oss/hurld",
      "--sha", SHA,
      "--required-jobs", "check",
      "--api-base", srv.base,
    ]);
    await assert.rejects(() => runGate(cfg, { log: () => {} }), /no passing ci.yml run/);
  } finally {
    await srv.close();
  }
});

test("keeps polling when dispatched run has not materialized yet and matches requested/pending", async () => {
  let calls = 0;
  const srv = await startMock((req, url, res) => {
    if (url.pathname.endsWith("/actions/workflows/ci.yml/dispatches") && req.method === "POST") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (url.pathname.endsWith("/actions/workflows/ci.yml/runs")) {
      if (url.searchParams.get("event") === "workflow_dispatch") {
        if (calls < 2) return sendJson(res, 200, { workflow_runs: [] });
        if (calls === 2) {
          return sendJson(res, 200, {
            workflow_runs: [
              { id: 404, event: "workflow_dispatch", status: "requested", name: `CI (sha=${SHA})`, head_sha: OTHER_SHA },
            ],
          });
        }
        return sendJson(res, 200, {
          workflow_runs: [
            { id: 404, event: "workflow_dispatch", status: "completed", conclusion: "success", name: `CI (sha=${SHA})`, head_sha: OTHER_SHA },
          ],
        });
      }
      calls += 1;
      return sendJson(res, 200, { workflow_runs: [] });
    }
    if (url.pathname.endsWith("/actions/runs/404/jobs")) {
      return sendJson(res, 200, {
        jobs: [{ name: "check", status: "completed", conclusion: "success" }],
      });
    }
    sendJson(res, 404, {});
  });
  try {
    const cfg = parseArgs([
      "--repo", "mschulkind-oss/hurld",
      "--sha", SHA.toUpperCase(),
      "--required-jobs", "check",
      "--dispatch-on-missing",
      "--api-base", srv.base,
      "--poll-interval-ms", "5",
      "--timeout-ms", "1000",
    ]);
    assert.equal(cfg.sha, SHA);
    const out = await runGate(cfg, { log: () => {} });
    assert.equal(out.ok, true);
    assert.equal(out.dispatched, true);
    assert.equal(out.runId, 404);
  } finally {
    await srv.close();
  }
});

test("ignores pull_request runs when verifying exact SHA", async () => {
  const srv = await startMock((req, url, res) => {
    if (url.pathname.endsWith("/actions/workflows/ci.yml/runs")) {
      if (url.searchParams.get("event") === "workflow_dispatch") {
        return sendJson(res, 200, { workflow_runs: [] });
      }
      return sendJson(res, 200, {
        workflow_runs: [
          { id: 505, event: "pull_request", status: "completed", conclusion: "success" },
        ],
      });
    }
    sendJson(res, 404, {});
  });
  try {
    const cfg = parseArgs([
      "--repo", "mschulkind-oss/hurld",
      "--sha", SHA,
      "--required-jobs", "check",
      "--api-base", srv.base,
    ]);
    await assert.rejects(() => runGate(cfg, { log: () => {} }), /no passing ci.yml run/);
  } finally {
    await srv.close();
  }
});

test("rejects invalid timeout-ms and poll-interval-ms", () => {
  assert.throws(
    () => parseArgs(["--repo", "o/r", "--sha", SHA, "--timeout-ms", "0"]),
    /--timeout-ms/,
  );
  assert.throws(
    () => parseArgs(["--repo", "o/r", "--sha", SHA, "--timeout-ms", "abc"]),
    /--timeout-ms/,
  );
  assert.throws(
    () => parseArgs(["--repo", "o/r", "--sha", SHA, "--poll-interval-ms", "-5"]),
    /--poll-interval-ms/,
  );
});
