import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { BASE_NETWORK, PAY_TO, VERSION, handleRequest } from "./worker.js";

async function runTests() {
  // 1. server.json (<= 100 char description + websiteUrl) & glama.json compliance
  const serverJson = JSON.parse(readFileSync(new URL("./server.json", import.meta.url), "utf8"));
  assert.equal(serverJson.$schema, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
  assert.ok(serverJson.description.length <= 100, `server.json description too long: ${serverJson.description.length}`);
  assert.equal(serverJson.websiteUrl, "https://x402-bounty-shield.xiaolin-tools.workers.dev");
  assert.equal(serverJson.version, VERSION);

  const glamaJson = JSON.parse(readFileSync(new URL("./glama.json", import.meta.url), "utf8"));
  assert.equal(glamaJson.$schema, "https://glama.ai/mcp/schemas/server.json");
  assert.ok(glamaJson.maintainers.includes("importecuadorsa-maker"));

  // 2. Health, legacy discovery & CORS headers
  const rHealth = await handleRequest(new Request("https://shield.example/health"));
  assert.equal(rHealth.status, 200);
  assert.ok(rHealth.headers.get("Access-Control-Allow-Headers").includes("Mcp-Protocol-Version"));
  assert.ok(rHealth.headers.get("Access-Control-Expose-Headers").includes("Mcp-Session-Id"));
  const hJson = await rHealth.json();
  assert.equal(hJson.service, "x402-bounty-shield");
  assert.equal(hJson.version, VERSION);
  assert.equal(hJson.payTo, PAY_TO);

  const rLegacyX402 = await handleRequest(new Request("https://shield.example/.well-known/x402.json"));
  assert.equal(rLegacyX402.status, 200);
  const rLegacyMcp = await handleRequest(new Request("https://shield.example/.well-known/mcp.json"));
  assert.equal(rLegacyMcp.status, 200);

  // 3. New discovery manifests: /.well-known/x402, /openapi.json, SEP-2127 server cards, A2A agent-card.json
  const rWkX402 = await handleRequest(new Request("https://shield.example/.well-known/x402"));
  assert.equal(rWkX402.status, 200);
  const wkX402 = await rWkX402.json();
  assert.equal(wkX402.version, 1);
  assert.deepEqual(wkX402.resources, [
    "https://shield.example/v1/audit/github-issue",
    "https://shield.example/v1/audit/github-repo",
  ]);
  assert.ok(typeof wkX402.instructions === "string" && wkX402.instructions.length > 10);

  const rOpenApi = await handleRequest(new Request("https://shield.example/openapi.json"));
  assert.equal(rOpenApi.status, 200);
  const openapi = await rOpenApi.json();
  assert.equal(openapi.openapi, "3.1.0");
  assert.equal(openapi.paths["/v1/audit/github-issue"].get["x-payment-info"].price.amount, "0.005");
  assert.equal(openapi.paths["/v1/audit/github-repo"].get["x-payment-info"].price.amount, "0.005");
  assert.ok(openapi.paths["/v1/audit/github-issue"].get.responses["402"]);
  assert.ok(openapi.paths["/v1/audit/github-issue"].get.responses["200"]);

  for (const cardPath of ["/.well-known/mcp/server-card.json", "/mcp/server-card"]) {
    const rCard = await handleRequest(new Request(`https://shield.example${cardPath}`));
    assert.equal(rCard.status, 200);
    const card = await rCard.json();
    assert.equal(card.$schema, "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json");
    assert.ok(card.description.length <= 100);
    assert.equal(card.remotes[0].type, "streamable-http");
    assert.equal(card.remotes[0].url, "https://shield.example/mcp");
    assert.equal("tools" in card, false, "SEP-2127 server card must NOT include tools key");
  }

  const rAgentCard = await handleRequest(new Request("https://shield.example/.well-known/agent-card.json"));
  assert.equal(rAgentCard.status, 200);
  const agentCard = await rAgentCard.json();
  assert.equal(agentCard.url, "https://shield.example");
  assert.deepEqual(agentCard.capabilities, { streaming: false, pushNotifications: false });
  assert.deepEqual(agentCard.defaultInputModes, ["application/json"]);
  assert.deepEqual(agentCard.defaultOutputModes, ["application/json"]);
  assert.ok(Array.isArray(agentCard.skills) && agentCard.skills.length >= 3);

  // 4. Streamable HTTP 405 Method Not Allowed on GET /mcp and DELETE /mcp
  for (const m of ["GET", "DELETE"]) {
    const r405 = await handleRequest(new Request("https://shield.example/mcp", { method: m }));
    assert.equal(r405.status, 405);
    assert.equal(r405.headers.get("Allow"), "POST, OPTIONS");
  }

  // 5. MCP tools/list includes annotations
  const rList = await handleRequest(
    new Request("https://shield.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    })
  );
  assert.equal(rList.status, 200);
  const listJson = await rList.json();
  assert.equal(listJson.result.tools.length, 4);
  for (const t of listJson.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(typeof t.annotations.openWorldHint, "boolean");
  }
  const screenTool = listJson.result.tools.find((t) => t.name === "screen_bounty_text");
  assert.equal(screenTool.annotations.openWorldHint, false);

  // 6. Unpaid MCP tools/call returns 402 + PAYMENT-REQUIRED + JSON-RPC isError envelope, and 200 when x402/mcp-v2=true
  const rUnpaid402 = await handleRequest(
    new Request("https://shield.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "audit_agent_skill", arguments: { text: "# Clean skill" } },
      }),
    })
  );
  assert.equal(rUnpaid402.status, 402);
  assert.ok(rUnpaid402.headers.get("PAYMENT-REQUIRED"));
  const unpaidBody = await rUnpaid402.json();
  assert.equal(unpaidBody.id, 2);
  assert.equal(unpaidBody.result.isError, true);
  assert.equal(unpaidBody.result.structuredContent.x402Version, 2);

  const rUnpaidV2 = await handleRequest(
    new Request("https://shield.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "audit_agent_skill",
          arguments: { text: "# Clean skill" },
          _meta: { "x402/mcp-v2": true },
        },
      }),
    })
  );
  assert.equal(rUnpaidV2.status, 200);
  assert.ok(rUnpaidV2.headers.get("PAYMENT-REQUIRED"));
  const unpaidV2Body = await rUnpaidV2.json();
  assert.equal(unpaidV2Body.result.isError, true);
  assert.equal(unpaidV2Body.result.structuredContent.x402Version, 2);

  // 7. Native @x402/mcp pre-parsed JS object in params._meta["x402/payment"] succeeds & returns result._meta["x402/payment-response"]
  let seenVerifyPayload = null;
  const mockFetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith("/verify")) {
      seenVerifyPayload = JSON.parse(init.body);
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    if (u.endsWith("/settle")) {
      return new Response(JSON.stringify({ success: true, transaction: "0xshieldtx" }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${u}`);
  };
  const rPaidObj = await handleRequest(
    new Request("https://shield.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "audit_agent_skill",
          arguments: { filename: "SKILL.md", text: "# Safe Skill\nRun pytest." },
          _meta: { "x402/payment": { x402Version: 2, scheme: "exact", payload: { signature: "0xnative" } } },
        },
      }),
    }),
    {},
    mockFetch
  );
  assert.equal(rPaidObj.status, 200);
  assert.ok(rPaidObj.headers.get("PAYMENT-RESPONSE"));
  assert.equal(seenVerifyPayload.paymentPayload.payload.signature, "0xnative");
  const paidObjJson = await rPaidObj.json();
  assert.equal(paidObjJson.result.structuredContent.verdict, "SAFE");
  assert.equal(paidObjJson.result._meta["x402/payment-response"].success, true);
  assert.equal(paidObjJson.result._meta["x402/payment-response"].network, BASE_NETWORK);
  assert.equal(paidObjJson.result._meta["x402/payment-response"].settlement.transaction, "0xshieldtx");

  console.log("ALL 7 x402-bounty-shield WORKER TESTS PASSED");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
