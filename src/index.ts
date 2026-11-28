import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { auditUrl } from "./audit.js";
import { auditUrlInputSchema } from "./schema.js";

function createServer(): McpServer {
  const server = new McpServer({
    name: "novaaudit-mcp",
    version: "1.0.1",
  });

  server.registerTool(
    "audit_url",
    {
      description:
        "Audit a public website with a restricted headless Chromium browser. Returns observed Core Web Vitals, technical SEO checks, accessibility signals, and prioritized bottlenecks as Markdown.",
      inputSchema: auditUrlInputSchema,
    },
    async ({ url }) => {
      try {
        const report = await auditUrl(url);
        return { content: [{ type: "text", text: report }] };
      } catch (error) {
        const message = error instanceof Error ? error.message : "Unknown audit error.";
        return {
          isError: true,
          content: [{ type: "text", text: message }],
        };
      }
    },
  );

  return server;
}

const stdio = serveStdio(createServer, {
  onerror: (error) => {
    // stderr is safe for diagnostics; stdout is reserved for MCP messages.
    process.stderr.write(`[novaaudit-mcp] ${error.message}\n`);
  },
});

const shutdown = () => {
  void stdio.close().finally(() => process.exit(0));
};

process.once("SIGINT", shutdown);
process.once("SIGTERM", shutdown);
