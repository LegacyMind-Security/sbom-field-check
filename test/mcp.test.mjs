// The MCP server through the SDK's own client over stdio, the way an MCP host starts it.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { FIXTURES } from "./report.mjs";

const BIN = fileURLToPath(new URL("../bin/sbom-field-check.mjs", import.meta.url));
const fx = (f) => fileURLToPath(new URL(f, FIXTURES));
let client;

before(async () => {
  client = new Client({ name: "test", version: "0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [BIN, "mcp"], stderr: "ignore" }));
});
after(async () => client?.close());

test("tools/list: one read-only tool with path, content and format", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name), ["check_sbom_fields"]);
  const t = tools[0];
  assert.deepEqual(Object.keys(t.inputSchema.properties).sort(), ["content", "format", "path"]);
  assert.equal(t.annotations.readOnlyHint, true);
  assert.match(t.description, /no statement of conformity/);
});

test("tools/call on PX4 by path: text report, 240/240 licence identifiers", async () => {
  const r = await client.callTool({ name: "check_sbom_fields", arguments: { path: fx("px4-fmu-v6x-1.18.0.spdx23.json") } });
  assert.notEqual(r.isError, true);
  assert.match(r.content[0].text, /SPDX 2\.3 JSON: not accepted for new SBOMs/);
  assert.match(r.content[0].text, /240\/240 components with a licence/);
});

test("tools/call by content, json: the report object", async () => {
  const { readFileSync } = await import("node:fs");
  const r = await client.callTool({
    name: "check_sbom_fields",
    arguments: { content: readFileSync(fx("st-stm32cubef4-1.29.0.cdx.json"), "utf8"), format: "json" },
  });
  const j = JSON.parse(r.content[0].text);
  assert.equal(j.gaps, true);
  assert.equal(j.report.componentCount, 141);
  assert.equal(j.report.licenceIds.valid, 76);
});

test("tools/call errors: neither or both inputs, missing file, no SBOM", async () => {
  const call = (args) => client.callTool({ name: "check_sbom_fields", arguments: args });
  assert.equal((await call({})).isError, true);
  assert.equal((await call({ path: "x", content: "y" })).isError, true);
  assert.equal((await call({ path: "/nonexistent/sbom.json" })).isError, true);
  const r = await call({ content: '{"hello": 1}' });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /not a CycloneDX or SPDX SBOM/);
});
