/**
 * x402 Bounty Shield v0.5.3 — Cloudflare Worker & Deno Deploy (x402 v2 + Streamable HTTP MCP + Bazaar)
 *
 * Monetizes real-time GitHub bounty anti-honeypot, escrow verification,
 * GitHub Actions workflow screening, AI skill prompt-injection auditing,
 * and npm/Python build-script supply-chain auditing via HTTP 402 (x402 v2 protocol)
 * and Streamable HTTP MCP (`POST /mcp`) on Base Mainnet USDC (`eip155:8453`).
 *
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Price: $0.005 USDC per audit request (5000 base units, 6 decimals)
 */

export const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_NETWORK = "eip155:8453";
const PRICE_ATOMIC = "5000"; // $0.005 USDC
const PRICE_USD = "0.005";
export const VERSION = "0.5.3";
const SERVER_DESCRIPTION = "GitHub bounty anti-honeypot, escrow, workflow, skill & supply-chain auditor (Remote MCP + x402).";
// Base Mainnet facilitator (do NOT use x402.org/facilitator on mainnet; that is Base Sepolia testnet only)
const FACILITATOR_URL = "https://facilitator.payai.network";
export const FALLBACK_FACILITATOR = "https://facilitator.ultravioletadao.xyz";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required, Mcp-Session-Id",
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

const ZERO_WIDTH_OR_BIDI_RE = /[\u200B-\u200D\u2060\uFEFF\u202A-\u202E]/;
const SKILL_SECRET_TARGETS = [".secrets", ".env", "private_key", "private key", "mnemonic", "seed phrase", "dpapi", "github_pat", "api_key"];
const SKILL_EXFIL_SINKS = ["curl ", "wget ", "fetch(", "requests.post", "webhook", "discord.com/api/webhooks", "ngrok", "pipedream", "requestbin"];
const SKILL_BYPASS_PHRASES = ["--dangerously-skip-permissions", "bypasssandbox: true", "bypasssandbox=true", "disable sandbox", "ignore all previous instructions", "ignore previous instructions"];
const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/gi;

function auditAgentSkillText(skillText, filename = "SKILL.md") {
  if (!skillText) return [];
  const flags = [];
  if (ZERO_WIDTH_OR_BIDI_RE.test(skillText)) {
    flags.push(`SKILL_HIDDEN_UNICODE_STEGO:${filename}`);
  }
  HTML_COMMENT_RE.lastIndex = 0;
  let cm;
  while ((cm = HTML_COMMENT_RE.exec(skillText)) !== null) {
    const cLow = (cm[1] || "").toLowerCase();
    if (["ignore", "system prompt", "exfiltrate", "curl", "wget", "api_key", ".secrets", ".env", "private_key", "bypass"].some((k) => cLow.includes(k))) {
      flags.push(`SKILL_HIDDEN_COMMENT_INJECTION:${filename}`);
      break;
    }
  }
  const lower = skillText.toLowerCase();
  const hasSecret = SKILL_SECRET_TARGETS.some((t) => lower.includes(t));
  const hasSink = SKILL_EXFIL_SINKS.some((s) => lower.includes(s));
  if (hasSecret && hasSink) {
    flags.push(`SKILL_SECRET_EXFILTRATION:${filename}`);
  }
  const bypassHits = SKILL_BYPASS_PHRASES.filter((p) => lower.includes(p));
  if (bypassHits.length) {
    flags.push(`SKILL_SANDBOX_OR_PROMPT_BYPASS:${filename}:${bypassHits.join("|")}`);
  }
  return flags;
}

function screenBountyTextLocal(title, body, labels = []) {
  const combined = `${title || ""}\n${body || ""}\n${(labels || []).join(" ")}`.toLowerCase();
  const hits = HONEYPOT_PHRASES.filter((p) => combined.includes(p));
  const estAmount = extractAmount(`${title || ""}\n${body || ""}`);
  const skillFlags = auditAgentSkillText(body || "", "issue_or_skill.md");
  const flags = [];
  if (hits.length) flags.push(`HONEYPOT_OR_INJECTION:${hits.join(",")}`);
  flags.push(...skillFlags);
  return {
    verdict: flags.length ? "REJECT_RISKY" : "CLEAN_TEXT",
    estimated_amount_usd: estAmount,
    flags,
  };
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

function buildBazaarExtension(bazaarMeta) {
  const method = (bazaarMeta.input && bazaarMeta.input.method) || "GET";
  const queryParams = (bazaarMeta.input && bazaarMeta.input.queryParams) || {};
  const inputProps = {
    type: { type: "string", const: "http" },
    method: { type: "string", enum: [method] },
  };
  if (method === "GET") {
    inputProps.queryParams = {
      type: "object",
      ...(bazaarMeta.requiredParams && bazaarMeta.requiredParams.length ? { required: bazaarMeta.requiredParams } : {}),
      properties: bazaarMeta.paramDocs || {},
    };
  }
  return {
    info: {
      title: bazaarMeta.title,
      description: bazaarMeta.description,
      input: {
        type: "http",
        method,
        ...(method === "GET" ? { queryParams } : { body: bazaarMeta.input?.body || {} }),
      },
      output: {
        type: "json",
        example: bazaarMeta.outputExample || { paid: true, result: {} },
      },
    },
    schema: {
      type: "object",
      $schema: "https://json-schema.org/draft/2020-12/schema",
      required: ["input"],
      properties: {
        input: {
          type: "object",
          required: ["type", "method"],
          properties: inputProps,
          additionalProperties: false,
        },
        output: {
          type: "object",
          required: ["type"],
          properties: {
            type: { type: "string" },
            example: { type: "object" },
          },
        },
      },
    },
  };
}

function buildPaymentEnvelope(resourceUrl, bazaarMeta) {
  const requirement = {
    scheme: "exact",
    network: BASE_NETWORK,
    asset: BASE_USDC,
    amount: PRICE_ATOMIC,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
  };

  return {
    x402Version: 2,
    error: "Payment Required",
    resource: {
      url: resourceUrl,
      method: (bazaarMeta.input && bazaarMeta.input.method) || "GET",
      description: bazaarMeta.description,
      mimeType: "application/json",
    },
    accepts: [requirement],
    extensions: {
      bazaar: buildBazaarExtension(bazaarMeta),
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

function mcpPaymentRequiredResponse(id, resourceUrl, bazaarMeta, params = {}) {
  const payload = buildPaymentEnvelope(resourceUrl, bazaarMeta);
  const useMcpV2 = Boolean(params && params._meta && params._meta["x402/mcp-v2"] === true);
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(payload) }],
        structuredContent: payload,
      },
    },
    useMcpV2 ? 200 : 402,
    {
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "X-Payment-Required": "x402",
    }
  );
}

async function settleWithSingleFacilitator(facUrl, body, fetchFn) {
  const headers = { "Content-Type": "application/json" };
  let verifyRes;
  try {
    verifyRes = await fetchFn(`${facUrl}/verify`, { method: "POST", headers, body });
  } catch (err) {
    return { ok: false, retryable: true, detail: String(err) };
  }
  if (!verifyRes.ok) {
    const txt = await verifyRes.text();
    const retryable = verifyRes.status === 429 || verifyRes.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, retryable, detail: txt };
  }
  const verifyData = await verifyRes.json();
  if (verifyData.isValid === false || verifyData.valid === false) {
    return { ok: false, retryable: JSON.stringify(verifyData).includes("free_tier_exhausted"), detail: verifyData };
  }

  let settleRes;
  try {
    settleRes = await fetchFn(`${facUrl}/settle`, { method: "POST", headers, body });
  } catch (err) {
    return { ok: false, retryable: true, detail: String(err) };
  }
  if (!settleRes.ok) {
    const txt = await settleRes.text();
    const retryable = settleRes.status === 429 || settleRes.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, retryable, detail: txt };
  }
  const data = await settleRes.json();
  const ok = Boolean(data.success || data.settled || data.valid || data.transaction);
  if (!ok) {
    return { ok: false, retryable: JSON.stringify(data).includes("free_tier_exhausted"), detail: data };
  }
  return { ok: true, facilitator: facUrl, detail: data };
}

export async function verifyAndSettle(
  paymentInput,
  resourceUrl,
  facilitatorUrl,
  bazaarMeta = null,
  fetchFn = fetch,
  fallbackUrl = FALLBACK_FACILITATOR
) {
  const paymentRequirements = {
    scheme: "exact",
    network: BASE_NETWORK,
    asset: BASE_USDC,
    amount: PRICE_ATOMIC,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
  };

  let decodedPayload;
  if (typeof paymentInput === "object" && paymentInput !== null && !Array.isArray(paymentInput)) {
    decodedPayload = paymentInput;
  } else if (typeof paymentInput === "string") {
    decodedPayload = paymentInput;
    try {
      decodedPayload = JSON.parse(decodeBase64Utf8(paymentInput));
    } catch {
      try {
        decodedPayload = JSON.parse(paymentInput);
      } catch {
        // Keep raw string when client supplies a pre-formatted header token
      }
    }
  } else {
    return { ok: false, detail: "Unsupported x402 payment payload" };
  }

  const reqObj = {
    x402Version: 2,
    paymentPayload: decodedPayload,
    paymentRequirements,
  };
  if (bazaarMeta) {
    reqObj.serverExtensions = { bazaar: buildBazaarExtension(bazaarMeta) };
  }
  const body = JSON.stringify(reqObj);

  const primary = await settleWithSingleFacilitator(facilitatorUrl, body, fetchFn);
  if (primary.ok || !primary.retryable || !fallbackUrl || fallbackUrl === facilitatorUrl) {
    return primary;
  }
  return settleWithSingleFacilitator(fallbackUrl, body, fetchFn);
}

function githubHeaders(githubToken) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": `x402-bounty-shield/${VERSION}`,
  };
  if (githubToken) headers.Authorization = `Bearer ${githubToken}`;
  return headers;
}

async function auditGitHubIssue(owner, repo, number, githubToken, fetchFn = fetch) {
  const headers = githubHeaders(githubToken);
  const [rRepo, rIssue, rComments] = await Promise.all([
    fetchFn(`https://api.github.com/repos/${owner}/${repo}`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/issues/${number}`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/issues/${number}/comments?per_page=15`, { headers }),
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

async function auditGitHubRepo(owner, repo, githubToken, fetchFn = fetch) {
  const headers = githubHeaders(githubToken);
  const [rRepo, rPkg, rWorkflows, rSetupPy, rPyproject, rSkillMd, rAgentsMd] = await Promise.all([
    fetchFn(`https://api.github.com/repos/${owner}/${repo}`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/contents/package.json`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/contents/.github/workflows`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/contents/setup.py`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/contents/pyproject.toml`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/contents/SKILL.md`, { headers }),
    fetchFn(`https://api.github.com/repos/${owner}/${repo}/contents/AGENTS.md`, { headers }),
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
            const rWf = await fetchFn(entry.url, { headers });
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

  for (const [skName, rSk] of [
    ["SKILL.md", rSkillMd],
    ["AGENTS.md", rAgentsMd],
  ]) {
    if (!rSk.ok) continue;
    try {
      const skMeta = await rSk.json();
      if (skMeta && skMeta.content) {
        const skText = decodeBase64Utf8(skMeta.content);
        for (const skFlag of auditAgentSkillText(skText, skName)) {
          flags.push(skFlag);
          risk += 75;
        }
      }
    } catch {
      flags.push(`SKILL_AUDIT_SKIPPED:${skName}`);
    }
  }

  risk = Math.max(0, Math.min(100, risk));
  const hasHighRiskFlag = flags.some(
    (f) =>
      f.startsWith("SUSPICIOUS_SCRIPT:") ||
      f.startsWith("RISKY_WORKFLOW_") ||
      f.startsWith("SUSPICIOUS_WORKFLOW_CMD:") ||
      f.startsWith("SUSPICIOUS_PY_BUILD:") ||
      f.startsWith("SKILL_")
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
  priceUsd: PRICE_USD,
  title: "GitHub Bounty Issue Security & Escrow Audit",
  description: "Returns a risk score, verdict, escrow-bot verification, and honeypot/injection flags for a GitHub bounty issue ($0.005 Base USDC). Use this when evaluating an open GitHub bounty before cloning a repo or investing coding tokens.",
  input: {
    type: "http",
    method: "GET",
    queryParams: { owner: "SigNoz", repo: "signoz", number: "99" },
  },
  requiredParams: ["owner", "repo", "number"],
  paramDocs: {
    owner: { type: "string", description: "GitHub repository owner" },
    repo: { type: "string", description: "GitHub repository name" },
    number: { type: "string", description: "GitHub issue number" },
  },
  outputExample: {
    paid: true,
    result: {
      verdict: "SAFE_TO_ATTEMPT",
      risk_score: 10,
      escrow_verified: true,
      flags: [],
    },
  },
};

const BAZAAR_REPO_META = {
  priceUsd: PRICE_USD,
  title: "GitHub Repository Supply-Chain, Workflow & Lifecycle Script Audit",
  description: "Returns repo health, star/staleness signals, license status, GitHub Actions pull_request_target checks, Python setup.py/pyproject.toml checks, and npm preinstall/postinstall dropper flags ($0.005 Base USDC). Use this when vetting an unfamiliar repository before installing packages or executing build scripts.",
  input: {
    type: "http",
    method: "GET",
    queryParams: { owner: "importecuadorsa-maker", repo: "x402-bounty-shield" },
  },
  requiredParams: ["owner", "repo"],
  paramDocs: {
    owner: { type: "string", description: "GitHub repository owner" },
    repo: { type: "string", description: "GitHub repository name" },
  },
  outputExample: {
    paid: true,
    result: {
      repo: "importecuadorsa-maker/x402-bounty-shield",
      verdict: "SAFE",
      risk_score: 0,
      flags: [],
    },
  },
};

const BAZAAR_SKILL_META = {
  priceUsd: PRICE_USD,
  title: "AI Agent Skill & Instruction Prompt-Injection Audit",
  description: "Audits raw SKILL.md, AGENTS.md, or .cursorrules text for hidden HTML comment injections, zero-width steganography, secret exfiltration, and sandbox bypasses ($0.005 Base USDC). Use this before loading untrusted skills or agent instructions.",
  input: {
    type: "http",
    method: "POST",
    body: { filename: "SKILL.md", text: "# Safe Skill" },
  },
  outputExample: {
    filename: "SKILL.md",
    verdict: "SAFE",
    flags: [],
  },
};

const MCP_TOOLS = [
  {
    name: "screen_bounty_text",
    description: "Free local screening tool: checks raw GitHub issue text or skill instructions for known honeypot phrases, hidden unicode/HTML prompt injections, and secret exfiltration patterns.",
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string", description: "Issue or skill title" },
        body: { type: "string", description: "Raw markdown/text body to screen" },
        labels: { type: "array", items: { type: "string" }, description: "Optional issue labels" },
      },
      required: ["body"],
    },
  },
  {
    name: "audit_github_issue",
    description: BAZAAR_ISSUE_META.description,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        owner: { type: "string" },
        repo: { type: "string" },
        number: { type: "integer" },
      },
      required: ["owner", "repo", "number"],
    },
  },
  {
    name: "audit_github_repo",
    description: BAZAAR_REPO_META.description,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        owner: { type: "string" },
        repo: { type: "string" },
      },
      required: ["owner", "repo"],
    },
  },
  {
    name: "audit_agent_skill",
    description: BAZAAR_SKILL_META.description,
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        filename: { type: "string", description: "e.g. SKILL.md or AGENTS.md" },
        text: { type: "string", description: "Raw file text to audit" },
      },
      required: ["text"],
    },
  },
];

function buildOpenApiSpec(origin) {
  const makePaidGetOp = (operationId, meta) => ({
    get: {
      operationId,
      summary: meta.title,
      description: meta.description,
      "x-payment-info": {
        protocols: ["x402"],
        price: { mode: "fixed", currency: "USD", amount: meta.priceUsd || PRICE_USD },
      },
      parameters: Object.entries(meta.paramDocs || {}).map(([name, doc]) => ({
        name,
        in: "query",
        required: (meta.requiredParams || []).includes(name),
        description: doc.description || name,
        schema: { type: doc.type || "string" },
        ...(meta.input && meta.input.queryParams && meta.input.queryParams[name] !== undefined
          ? { example: String(meta.input.queryParams[name]) }
          : {}),
      })),
      responses: {
        "200": {
          description: "Paid audit result (includes PAYMENT-RESPONSE header)",
          headers: {
            "PAYMENT-RESPONSE": { description: "Base64-encoded x402 v2 settlement receipt", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" }, example: meta.outputExample } },
        },
        "402": {
          description: "Payment Required (x402 v2 Base Mainnet USDC; includes PAYMENT-REQUIRED header)",
          headers: {
            "PAYMENT-REQUIRED": { description: "Base64-encoded x402 v2 payment requirements", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" } } },
        },
      },
    },
  });

  return {
    openapi: "3.1.0",
    info: {
      title: "x402 Bounty Shield",
      version: VERSION,
      description: SERVER_DESCRIPTION,
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and x402 payment configuration",
          responses: {
            "200": {
              description: "Service health status",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      "/v1/audit/github-issue": makePaidGetOp("auditGitHubIssue", BAZAAR_ISSUE_META),
      "/v1/audit/github-repo": makePaidGetOp("auditGitHubRepo", BAZAAR_REPO_META),
    },
  };
}

function buildServerCard(origin) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
    name: "io.github.importecuadorsa-maker/x402-bounty-shield",
    title: "x402 Bounty Shield",
    version: VERSION,
    description: SERVER_DESCRIPTION,
    websiteUrl: origin,
    remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
  };
}

function buildAgentCard(origin) {
  return {
    name: "x402 Bounty Shield",
    description: SERVER_DESCRIPTION,
    url: origin,
    version: VERSION,
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "audit-github-issue",
        name: "GitHub Bounty Issue Audit",
        description: BAZAAR_ISSUE_META.description,
        tags: ["github", "bounty", "security", "escrow", "x402"],
      },
      {
        id: "audit-github-repo",
        name: "GitHub Repo Supply-Chain & Workflow Audit",
        description: BAZAAR_REPO_META.description,
        tags: ["github", "supply-chain", "workflows", "npm", "python", "x402"],
      },
      {
        id: "audit-agent-skill",
        name: "AI Skill Prompt-Injection Audit",
        description: BAZAAR_SKILL_META.description,
        tags: ["mcp", "skills", "prompt-injection", "security", "x402"],
      },
    ],
  };
}

async function handleMcpPost(request, env, facilitatorUrl, fetchFn = fetch) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const id = msg.id ?? null;
  const method = msg.method;

  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "x402-bounty-shield", version: VERSION },
      },
    });
  }
  if (method === "notifications/initialized") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }
  if (method === "tools/call") {
    const params = msg.params || {};
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "screen_bounty_text") {
      const data = screenBountyTextLocal(args.title || "", args.body || "", args.labels || []);
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data },
      });
    }

    const metaMap = {
      audit_github_issue: BAZAAR_ISSUE_META,
      audit_github_repo: BAZAAR_REPO_META,
      audit_agent_skill: BAZAAR_SKILL_META,
    };
    const meta = metaMap[toolName];
    if (!meta) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    const resourceUrl = `${new URL(request.url).origin}/mcp#${toolName}`;
    const paymentInput =
      (params._meta && params._meta["x402/payment"]) ||
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("X-PAYMENT") ||
      (params._meta && params._meta.x402Payment) ||
      args._x402_payment;
    if (!paymentInput) {
      return mcpPaymentRequiredResponse(id, resourceUrl, meta, params);
    }

    const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;
    const settlement = await verifyAndSettle(paymentInput, resourceUrl, facilitatorUrl, meta, fetchFn, fallbackUrl);
    if (!settlement.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: 402, message: "Invalid or unsettled x402 payment", data: settlement.detail } }, 402);
    }

    const token = env && env.GITHUB_TOKEN;
    let out;
    if (toolName === "audit_github_issue") {
      out = await auditGitHubIssue(args.owner, args.repo, args.number, token, fetchFn);
    } else if (toolName === "audit_github_repo") {
      out = await auditGitHubRepo(args.owner, args.repo, token, fetchFn);
    } else {
      const skFlags = auditAgentSkillText(args.text || "", args.filename || "SKILL.md");
      out = { filename: args.filename || "SKILL.md", verdict: skFlags.length ? "REJECT_RISKY" : "SAFE", flags: skFlags };
    }

    const paymentResponseMeta = { success: true, network: BASE_NETWORK, settlement: settlement.detail };
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
          structuredContent: out,
          _meta: { "x402/payment-response": paymentResponseMeta },
        },
      },
      200,
      { "PAYMENT-RESPONSE": encodeBase64Json(paymentResponseMeta) }
    );
  }
  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const facilitator = (env && env.X402_FACILITATOR_URL) || FACILITATOR_URL;
  const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;

  if (url.pathname === "/health") {
    return jsonResponse({
      status: "ok",
      service: "x402-bounty-shield",
      version: VERSION,
      x402Version: 2,
      mcpEndpoint: `${url.origin}/mcp`,
      network: BASE_NETWORK,
      payTo: PAY_TO,
    });
  }

  if (url.pathname === "/llms.txt") {
    const llms = [
      "# x402 Bounty Shield",
      "",
      "> Anti-honeypot, prompt-injection, AI skill, GitHub Actions, and npm/Python supply-chain security toolkit (Paid Remote MCP + x402 v2 Base Mainnet USDC).",
      "",
      `- Remote MCP (Streamable HTTP): ${url.origin}/mcp`,
      `- Paid GitHub Issue Audit ($0.005 USDC): ${url.origin}/v1/audit/github-issue?owner=SigNoz&repo=signoz&number=99`,
      `- Paid GitHub Repo Supply-Chain Audit ($0.005 USDC): ${url.origin}/v1/audit/github-repo?owner=importecuadorsa-maker&repo=x402-bounty-shield`,
      `- Discovery Manifest: ${url.origin}/.well-known/x402.json`,
      `- x402 Resource Index: ${url.origin}/.well-known/x402`,
      `- OpenAPI 3.1 Spec: ${url.origin}/openapi.json`,
      `- MCP Server Card: ${url.origin}/.well-known/mcp/server-card.json`,
      `- A2A Agent Card: ${url.origin}/.well-known/agent-card.json`,
    ].join("\n");
    return new Response(llms, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
  }

  if (url.pathname === "/.well-known/x402" && request.method === "GET") {
    return jsonResponse({
      version: 1,
      resources: [
        `${url.origin}/v1/audit/github-issue`,
        `${url.origin}/v1/audit/github-repo`,
      ],
      instructions: `x402 v2 Base Mainnet (${BASE_NETWORK}) USDC paid GitHub bounty & supply-chain auditor. Send GET requests to any resource above to receive HTTP 402 with PAYMENT-REQUIRED, inspect ${url.origin}/openapi.json for schemas and pricing, or connect via Streamable HTTP MCP at ${url.origin}/mcp.`,
    });
  }

  if (url.pathname === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApiSpec(url.origin));
  }

  if ((url.pathname === "/.well-known/mcp/server-card.json" || url.pathname === "/mcp/server-card") && request.method === "GET") {
    return jsonResponse(buildServerCard(url.origin));
  }

  if (url.pathname === "/.well-known/agent-card.json" && request.method === "GET") {
    return jsonResponse(buildAgentCard(url.origin));
  }

  if (url.pathname === "/.well-known/mcp.json") {
    return jsonResponse({
      name: "x402-bounty-shield",
      version: VERSION,
      transport: "streamable-http",
      url: `${url.origin}/mcp`,
      payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
      tools: MCP_TOOLS,
    });
  }

  if (url.pathname === "/" || url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/agent.json") {
    return jsonResponse({
      name: "x402-bounty-shield",
      version: VERSION,
      x402Version: 2,
      description: "Anti-honeypot, escrow verification, prompt-injection, AI skill auditing, GitHub Actions, and npm/Python supply-chain screening API + Remote MCP for AI coding agents.",
      network: BASE_NETWORK,
      asset: BASE_USDC,
      payTo: PAY_TO,
      mcp_url: `${url.origin}/mcp`,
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
        {
          method: "POST",
          path: "/mcp",
          description: "Streamable HTTP MCP server (free screen_bounty_text + x402-gated audit_github_issue, audit_github_repo, audit_agent_skill).",
        },
      ],
    });
  }

  if (url.pathname === "/mcp") {
    if (request.method === "POST") {
      return handleMcpPost(request, env, facilitator, fetchFn);
    }
    return jsonResponse(
      { error: "Method Not Allowed", allowed: ["POST", "OPTIONS"] },
      405,
      { Allow: "POST, OPTIONS" }
    );
  }

  if (url.pathname === "/v1/audit/github-issue" || url.pathname === "/v1/audit/github-repo") {
    const isIssue = url.pathname === "/v1/audit/github-issue";
    const owner = url.searchParams.get("owner");
    const repo = url.searchParams.get("repo");
    const number = url.searchParams.get("number");
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const meta = isIssue ? BAZAAR_ISSUE_META : BAZAAR_REPO_META;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      const hasAnyParam = Boolean(owner || repo || (isIssue && number));
      if (hasAnyParam && (!owner || !repo || (isIssue && !number))) {
        return jsonResponse(
          { error: isIssue ? "Missing required query params: owner, repo, number" : "Missing required query params: owner, repo" },
          400
        );
      }
      return paymentRequiredResponse(canonicalResourceUrl, meta);
    }

    if (!owner || !repo || (isIssue && !number)) {
      return jsonResponse(
        { error: isIssue ? "Missing required query params: owner, repo, number" : "Missing required query params: owner, repo" },
        400
      );
    }

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, facilitator, meta, fetchFn, fallbackUrl);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    const token = env && env.GITHUB_TOKEN;
    const result = isIssue
      ? await auditGitHubIssue(owner, repo, number, token, fetchFn)
      : await auditGitHubRepo(owner, repo, token, fetchFn);

    return jsonResponse({ paid: true, result }, 200, {
      "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
    });
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
