// MCP server on stdio: one tool, check_sbom_fields. Reads the file the client names (or the
// text it passes), checks it locally and returns the report. Nothing leaves the machine.
import { readFileSync } from "node:fs";
import { stat } from "node:fs/promises";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { checkFile, checkText, hasGaps } from "./run.mjs";
import { toText, ERRORS, WEB } from "./text.mjs";

const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
const MAX_BYTES = 64 * 1024 * 1024;

export function createServer() {
  const server = new McpServer({ name: "sbom-field-check", version: VERSION });
  server.registerTool(
    "check_sbom_fields",
    {
      title: "Check SBOM field coverage (BSI TR-03183-2)",
      description:
        "Checks a CycloneDX (JSON or XML) or SPDX (2.x or 3.0.1 JSON) SBOM against the data fields of BSI " +
        "TR-03183-2 v2.1.0: format (section 4), SBOM and component fields (5.2) and SPDX licence identifiers " +
        "(6.1). Returns per field how many components carry it, which lack it, and where data sits in a field " +
        "the TR does not read. Field coverage, no statement of conformity. Give either path or content.",
      inputSchema: {
        path: z.string().optional().describe("Path to the SBOM file on this machine"),
        content: z.string().optional().describe("The SBOM itself, as JSON or XML text"),
        format: z
          .enum(["text", "json"])
          .optional()
          .describe("text (default): a readable report; json: the full report object"),
      },
      annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
    },
    async ({ path, content, format }) => {
      const fail = (text) => ({ isError: true, content: [{ type: "text", text }] });
      if (!path === !content) return fail("Give either path or content, not both and not neither.");
      if (path) {
        const s = await stat(path).catch(() => null);
        if (!s?.isFile()) return fail(`${path}: ${ERRORS.read}`);
        if (s.size > MAX_BYTES) return fail(`${path}: larger than 64 MB.`);
      }
      const r = path ? await checkFile(path) : checkText(content);
      if (!r.ok) return fail(`${path ?? "content"}: ${ERRORS[r.error] ?? r.error}`);
      const text =
        format === "json"
          ? JSON.stringify({ gaps: hasGaps(r.report), report: r.report }, null, 1)
          : toText(r.report, path ?? "");
      return { content: [{ type: "text", text }] };
    },
  );
  return server;
}

export async function serve() {
  await createServer().connect(new StdioServerTransport());
  console.error(`sbom-field-check ${VERSION} MCP server on stdio (${WEB})`);
}
