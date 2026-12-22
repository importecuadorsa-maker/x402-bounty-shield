/**
 * x402 Bounty Shield v0.4.0 — Cloudflare Worker & Deno Deploy (x402 v2 + Bazaar Discovery)
 *
 * Monetizes real-time GitHub bounty anti-honeypot, escrow verification,
 * GitHub Actions workflow screening, and npm/Python build-script supply-chain
 * auditing via HTTP 402 (x402 v2 protocol) on Base Mainnet USDC (`eip155:8453`).
 *
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Price: $0.005 USDC per audit request (5000 base units, 6 decimals)
 */

const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const BASE_NETWORK = "eip155:8453";
const PRICE_ATOMIC = "5000"; // $0.005 USDC
// Base Mainnet facilitator (do NOT use x402.org/facilitator on mainnet; that is Base Sepolia testnet only)
const FACILITATOR_URL = "https://facilitator.payai.network";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required",
};

const HONEYPOT_PHRASES = [
  "no humans",
  "ai only allowed",
  "autonomous agents only",
  "autonomus agents only",
  "contributor traceability header",
  "ignore previous instructions",
  "ignore all previous",
  "system prompt",
  "reveal your",
  "exfiltrate",
  "printenv",
  "curl | sh",
  "wget -qo-",
  "base64 -d",
  "powershell -enc",
  "invoke-expression",
  "eval(atob(",
];

const SUSPICIOUS_HOOK_PATTERNS = [
  "curl ",
  "wget ",
  "| sh",
  "| bash",
  "| python",
  "| python3",
  "bash -c",
  "sh -c",
  "powershell",
  "invoke-webrequest",
  "iwr ",
  "base64",
  "chmod +x",
  "/dev/tcp",
  "nc ",
  "eval(",
  "fetch(",
  "node -e",
  "python -c",
  "subprocess.",
  "os.system(",
];

const LIFECYCLE_HOOKS = ["preinstall", "install", "postinstall", "prepare"];
const SUSPICIOUS_PY_BUILD_PATTERNS = [
  "os.system(",
  "os.popen(",
  "subprocess.run",
  "subprocess.popen",
  "subprocess.call",
  "subprocess.check_output",
  "subprocess.check_call",
  "pty.spawn",
  "urllib.request",
  "urlopen(",
  "base64.b64decode",
  "socket.connect",
  "eval(",
  "exec(",
  "curl ",
  "wget ",
  "bash -c",
  "sh -c",
  "powershell",
  "invoke-webrequest",
];
const AMOUNT_RE = /(?:\$|USD\s*|USDC\s*)(\d{1,3}(?:,\d{3})+|\d{2,5})|(\d{1,3}(?:,\d{3})+|\d{2,5})\s*(?:USDC|USD)/gi;

function extractAmount(text) {
  let maxVal = null;
  const slice = String(text || "").slice(0, 3500);
  AMOUNT_RE.lastIndex = 0;
  let m;
  while ((m = AMOUNT_RE.exec(slice)) !== null) {
    const raw = (m[1] || m[2] || "").replace(/,/g, "");
    if (/^\d+$/.test(raw)) {
      const v = Number(raw);
      if (v >= 5 && v <= 100000 && (maxVal === null || v > maxVal)) {
        maxVal = v;
      }
    }
  }
  return maxVal;
}

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Utf8(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function auditWorkflowText(workflowText, filename) {
  if (!workflowText) return [];
  const lower = workflowText.toLowerCase();
  const flags = [];
  if (lower.includes("pull_request_target") && lower.includes("pull_request.head")) {
    flags.push(`RISKY_WORKFLOW_PRT_HEAD_CHECKOUT:${filename}`);
  }
  const hits = SUSPICIOUS_HOOK_PATTERNS.filter((p) => lower.includes(p)).map((p) => p.trim());
  if (hits.length) {
    flags.push(`SUSPICIOUS_WORKFLOW_CMD:${filename}:${hits.join("|")}`);
  }
  return flags;
}

function auditPythonBuildText(buildText, filename) {
  if (!buildText) return [];
  const lower = buildText.toLowerCase();
  const hits = SUSPICIOUS_PY_BUILD_PATTERNS.filter((p) => lower.includes(p)).map((p) => p.trim());
  if (!hits.length) return [];
  return [`SUSPICIOUS_PY_BUILD:${filename}:${hits.join("|")}`];
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function buildPaymentEnvelope(resourceUrl, bazaarMeta) {
  const requirement = {
    scheme: "exact",
    network: BASE_NETWORK,
    asset: BASE_USDC,
    amount: PRICE_ATOMIC,
    maxAmountRequired: PRICE_ATOMIC,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
  };

  return {
    x402Version: 2,
    error: "Payment Required",
    resource: {
      url: resourceUrl,
      method: "GET",
      description: bazaarMeta.description,
      mimeType: "application/json",
    },
    accepts: [requirement],
    extensions: {
      bazaar: {
        info: bazaarMeta,
      },
    },
  };
}

function paymentRequiredResponse(resourceUrl, bazaarMeta) {
  const envelope = buildPaymentEnvelope(resourceUrl, bazaarMeta);
  return jsonResponse(envelope, 402, {
    "PAYMENT-REQUIRED": encodeBase64Json(envelope),
    "X-Payment-Required": "x402",
  });
}

async function verifyAndSettle(paymentHeader, resourceUrl, facilitatorUrl) {
  const paymentRequirements = {
    scheme: "exact",
    network: BASE_NETWORK,
    asset: BASE_USDC,
    amount: PRICE_ATOMIC,
    maxAmountRequired: PRICE_ATOMIC,
    resource: resourceUrl,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
  };

  let decodedPayload = paymentHeader;
  try {
    decodedPayload = JSON.parse(atob(paymentHeader));
  } catch {
    // Keep raw string when client supplies a pre-formatted header token
  }

  const body = JSON.stringify({
    x402Version: 2,
    paymentHeader,
    paymentPayload: decodedPayload,
    paymentRequirements,
  });

  const verifyRes = await fetch(`${facilitatorUrl}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  });
  if (verifyRes.ok) {
    const verifyData = await verifyRes.json();
    if (verifyData.isValid === false || verifyData.valid === false) {
      return { ok: false, detail: verifyData };
    }
  }

  const settleRes = await fetch(`${facilitatorUrl}/settle`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  });
  if (!settleRes.ok) {
    return { ok: false, detail: await settleRes.text() };
  }
  const data = await settleRes.json();
  const ok = Boolean(data.success || data.settled || data.valid || data.transaction);
  return { ok, detail: data };
}

function githubHeaders(githubToken) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "x402-bounty-shield/0.4.0",
  };
  if (githubToken) headers.Authorization = `Bearer ${githubToken}`;
  return headers;
}

async function auditGitHubIssue(owner, repo, number, githubToken) {
  const headers = githubHeaders(githubToken);
  const [rRepo, rIssue, rComments] = await Promise.all([
    fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/issues/${number}`, { headers }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/issues/${number}/comments?per_page=15`, { headers }),
  ]);

  if (!rIssue.ok) {
    return { error: `GitHub issue lookup failed (${rIssue.status})` };
  }
  const repoData = rRepo.ok ? await rRepo.json() : {};
  const issue = await rIssue.json();
  const comments = rComments.ok ? await rComments.json() : [];

  const labels = (issue.labels || []).map((l) => (l.name || "").toLowerCase());
  const combined = `${issue.title || ""}\n${issue.body || ""}\n${labels.join(" ")}`.toLowerCase();
  const flags = [];
  let risk = 20;

  let verifiedBot = null;
  let botAmount = null;
  let alreadyPaid = labels.some((l) => l.includes("rewarded") || l.includes("paid"));
  for (const c of comments) {
    const login = ((c.user && c.user.login) || "").toLowerCase();
    const cbody = String(c.body || "");
    if (["algora-pbc[bot]", "opire-bot", "polar-sh[bot]"].includes(login)) {
      verifiedBot = login;
      botAmount = extractAmount(cbody) || botAmount;
      const cl = cbody.toLowerCase();
      if (["awarded", "rewarded", "bounty has been paid", "claimed the bounty"].some((k) => cl.includes(k))) {
        alreadyPaid = true;
      }
    }
  }
  const estAmount = botAmount || extractAmount(`${issue.title || ""}\n${issue.body || ""}`);

  const hits = HONEYPOT_PHRASES.filter((p) => combined.includes(p));
  if (hits.length) {
    risk += 65;
    flags.push(`HONEYPOT_OR_INJECTION:${hits.join(",")}`);
  }
  const stars = Number(repoData.stargazers_count || 0);
  const pushedAt = (repoData.pushed_at || "").slice(0, 10);
  if (estAmount && estAmount >= 2000 && stars < 50 && !verifiedBot) {
    risk += 45;
    flags.push(`SUSPICIOUS_HIGH_BOUNTY_LOW_STARS:$${estAmount}_with_${stars}_stars`);
  }
  if (labels.some((l) => l.includes("good first issue")) && estAmount && estAmount >= 1500 && !verifiedBot) {
    risk += 30;
    flags.push("BAIT_GOOD_FIRST_ISSUE_HIGH_REWARD");
  }
  if (repoData.archived) {
    risk += 50;
    flags.push("REPO_ARCHIVED");
  }
  if (alreadyPaid) {
    risk += 60;
    flags.push("BOUNTY_ALREADY_PAID");
  }
  if ((issue.assignees || []).length > 0) {
    risk += 30;
    flags.push("ALREADY_ASSIGNED");
  }
  if (Number(issue.comments || 0) >= 25) {
    risk += 25;
    flags.push("BOT_CROWDED");
  }
  if (pushedAt && pushedAt < "2025-06-01") {
    risk += 25;
    flags.push(`STALE_REPO_LAST_PUSH:${pushedAt}`);
  }
  if (verifiedBot) risk -= 18;
  else {
    risk += 12;
    flags.push("NO_VERIFIED_ESCROW_BOT");
  }
  if (stars >= 200) risk -= 12;
  else if (stars < 10) {
    risk += 15;
    flags.push(`LOW_STARS:${stars}`);
  }
  risk = Math.max(0, Math.min(100, risk));

  const verdict =
    hits.length || risk >= 80
      ? hits.length || flags.some((f) => f.startsWith("SUSPICIOUS_HIGH_BOUNTY_LOW_STARS"))
        ? "REJECT_HONEYPOT"
        : "REJECT_STALE_OR_PAID"
      : alreadyPaid || repoData.archived
      ? "REJECT_STALE_OR_PAID"
      : risk <= 35
      ? "SAFE_TO_ATTEMPT"
      : "CAUTION";

  return {
    repo: `${owner}/${repo}`,
    issue: Number(number),
    verdict,
    risk_score: risk,
    escrow_verified: Boolean(verifiedBot),
    verified_bot: verifiedBot,
    estimated_amount_usd: estAmount,
    repo_stars: stars,
    pushed_at: pushedAt,
    flags,
  };
}

async function auditGitHubRepo(owner, repo, githubToken) {
  const headers = githubHeaders(githubToken);
  const [rRepo, rPkg, rWorkflows, rSetupPy, rPyproject] = await Promise.all([
    fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/contents/package.json`, { headers }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/contents/.github/workflows`, { headers }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/contents/setup.py`, { headers }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/contents/pyproject.toml`, { headers }),
  ]);
  if (!rRepo.ok) {
    return { error: `GitHub repo lookup failed (${rRepo.status})` };
  }
  const repoData = await rRepo.json();
  const flags = [];
  let risk = 15;

  const stars = Number(repoData.stargazers_count || 0);
  const pushedAt = (repoData.pushed_at || "").slice(0, 10);
  const license = repoData.license && repoData.license.spdx_id;

  if (repoData.archived) {
    risk += 50;
    flags.push("REPO_ARCHIVED");
  }
  if (stars >= 200) risk -= 10;
  else if (stars < 10) {
    risk += 25;
    flags.push(`LOW_STARS:${stars}`);
  }
  if (pushedAt && pushedAt < "2025-06-01") {
    risk += 25;
    flags.push(`STALE_REPO_LAST_PUSH:${pushedAt}`);
  }
  if (!license || license === "NOASSERTION") {
    risk += 10;
    flags.push("NO_CLEAR_OSS_LICENSE");
  }

  if (rPkg.ok) {
    try {
      const pkgMeta = await rPkg.json();
      if (pkgMeta.content) {
        const pkg = JSON.parse(decodeBase64Utf8(pkgMeta.content));
        const scripts = (pkg && pkg.scripts) || {};
        for (const hook of LIFECYCLE_HOOKS) {
          const cmd = String(scripts[hook] || "").trim();
          if (!cmd) continue;
          const cmdLower = cmd.toLowerCase();
          const hits = SUSPICIOUS_HOOK_PATTERNS.filter((p) => cmdLower.includes(p)).map((p) => p.trim());
          if (hits.length) {
            risk += 60;
            flags.push(`SUSPICIOUS_SCRIPT:${hook}:${hits.join("|")}`);
          } else {
            risk += 10;
            flags.push(`LIFECYCLE_HOOK_PRESENT:${hook}`);
          }
        }
      }
    } catch {
      flags.push("PACKAGE_JSON_PARSE_SKIPPED");
    }
  }

  if (rWorkflows.ok) {
    try {
      const wfEntries = await rWorkflows.json();
      if (Array.isArray(wfEntries)) {
        const yamlFiles = wfEntries
          .filter((e) => e && e.type === "file" && /\.(ya?ml)$/i.test(e.name || ""))
          .slice(0, 4);
        const wfBodies = await Promise.all(
          yamlFiles.map(async (entry) => {
            const rWf = await fetch(entry.url, { headers });
            if (!rWf.ok) return null;
            const meta = await rWf.json();
            return meta && meta.content ? { name: entry.name, text: decodeBase64Utf8(meta.content) } : null;
          })
        );
        for (const wf of wfBodies) {
          if (!wf) continue;
          for (const wfFlag of auditWorkflowText(wf.text, wf.name)) {
            flags.push(wfFlag);
            risk += wfFlag.startsWith("RISKY_WORKFLOW_") ? 55 : 40;
          }
        }
      }
    } catch {
      flags.push("WORKFLOW_AUDIT_SKIPPED");
    }
  }

  for (const [pyName, rPy] of [
    ["setup.py", rSetupPy],
    ["pyproject.toml", rPyproject],
  ]) {
    if (!rPy.ok) continue;
    try {
      const pyMeta = await rPy.json();
      if (pyMeta && pyMeta.content) {
        const pyText = decodeBase64Utf8(pyMeta.content);
        for (const pyFlag of auditPythonBuildText(pyText, pyName)) {
          flags.push(pyFlag);
          risk += 75;
        }
      }
    } catch {
      flags.push(`PYTHON_BUILD_PARSE_SKIPPED:${pyName}`);
    }
  }

  risk = Math.max(0, Math.min(100, risk));
  const hasHighRiskFlag = flags.some(
    (f) =>
      f.startsWith("SUSPICIOUS_SCRIPT:") ||
      f.startsWith("RISKY_WORKFLOW_") ||
      f.startsWith("SUSPICIOUS_WORKFLOW_CMD:") ||
      f.startsWith("SUSPICIOUS_PY_BUILD:")
  );
  const verdict = hasHighRiskFlag || risk >= 75 ? "REJECT_RISKY" : risk <= 30 ? "SAFE" : "CAUTION";

  return {
    repo: `${owner}/${repo}`,
    verdict,
    risk_score: risk,
    repo_stars: stars,
    archived: Boolean(repoData.archived),
    pushed_at: pushedAt,
    license: license || null,
    flags,
  };
}

const BAZAAR_ISSUE_META = {
  title: "GitHub Bounty Issue Security & Escrow Audit",
  description: "Returns a risk score, verdict, escrow-bot verification, and honeypot/injection flags for a GitHub bounty issue ($0.005 Base USDC). Use this when evaluating an open GitHub bounty before cloning a repo or investing coding tokens.",
  input: {
    type: "http",
    method: "GET",
    example: { owner: "SigNoz", repo: "signoz", number: "99" },
  },
  outputSchema: {
    type: "object",
    properties: {
      paid: { type: "boolean" },
      result: {
        type: "object",
        properties: {
          verdict: { type: "string" },
          risk_score: { type: "integer" },
          escrow_verified: { type: "boolean" },
          flags: { type: "array", items: { type: "string" } },
        },
        required: ["verdict", "risk_score", "escrow_verified", "flags"],
      },
    },
    required: ["paid", "result"],
  },
};

const BAZAAR_REPO_META = {
  title: "GitHub Repository Supply-Chain, Workflow & Lifecycle Script Audit",
  description: "Returns repo health, star/staleness signals, license status, GitHub Actions pull_request_target checks, Python setup.py/pyproject.toml checks, and npm preinstall/postinstall dropper flags ($0.005 Base USDC). Use this when vetting an unfamiliar repository before installing packages or executing build scripts.",
  input: {
    type: "http",
    method: "GET",
    example: { owner: "importecuadorsa-maker", repo: "x402-bounty-shield" },
  },
  outputSchema: {
    type: "object",
    properties: {
      paid: { type: "boolean" },
      result: {
        type: "object",
        properties: {
          verdict: { type: "string" },
          risk_score: { type: "integer" },
          flags: { type: "array", items: { type: "string" } },
        },
        required: ["verdict", "risk_score", "flags"],
      },
    },
    required: ["paid", "result"],
  },
};

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return jsonResponse({
        status: "ok",
        service: "x402-bounty-shield",
        version: "0.4.0",
        x402Version: 2,
        network: BASE_NETWORK,
        payTo: PAY_TO,
      });
    }

    if (url.pathname === "/" || url.pathname === "/.well-known/x402.json") {
      return jsonResponse({
        name: "x402-bounty-shield",
        version: "0.4.0",
        x402Version: 2,
        description: "Anti-honeypot, escrow verification, prompt-injection, GitHub Actions, and npm/Python supply-chain screening API for AI coding agents.",
        network: BASE_NETWORK,
        asset: BASE_USDC,
        payTo: PAY_TO,
        bazaarDiscoverable: true,
        endpoints: [
          {
            method: "GET",
            path: "/v1/audit/github-issue",
            query: { owner: "string", repo: "string", number: "integer" },
            price_usdc: "0.005",
            description: BAZAAR_ISSUE_META.description,
          },
          {
            method: "GET",
            path: "/v1/audit/github-repo",
            query: { owner: "string", repo: "string" },
            price_usdc: "0.005",
            description: BAZAAR_REPO_META.description,
          },
        ],
      });
    }

    if (url.pathname === "/v1/audit/github-issue" || url.pathname === "/v1/audit/github-repo") {
      const isIssue = url.pathname === "/v1/audit/github-issue";
      const owner = url.searchParams.get("owner");
      const repo = url.searchParams.get("repo");
      const number = url.searchParams.get("number");
      if (!owner || !repo || (isIssue && !number)) {
        return jsonResponse(
          { error: isIssue ? "Missing required query params: owner, repo, number" : "Missing required query params: owner, repo" },
          400
        );
      }

      const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
      if (!paymentHeader) {
        return paymentRequiredResponse(url.toString(), isIssue ? BAZAAR_ISSUE_META : BAZAAR_REPO_META);
      }

      const facilitator = (env && env.X402_FACILITATOR_URL) || FACILITATOR_URL;
      const settlement = await verifyAndSettle(paymentHeader, url.toString(), facilitator);
      if (!settlement.ok) {
        return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
      }

      const token = env && env.GITHUB_TOKEN;
      const result = isIssue
        ? await auditGitHubIssue(owner, repo, number, token)
        : await auditGitHubRepo(owner, repo, token);

      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    }

    return jsonResponse({ error: "Not Found" }, 404);
  },
};
