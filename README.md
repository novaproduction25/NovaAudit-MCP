# NovaAudit MCP

NovaAudit MCP is a TypeScript server that lets an MCP client run a browser-based check against a public website.

It uses Playwright and Chromium to collect page performance timings and flag common technical SEO and accessibility issues.

## What it checks

- LCP, CLS and observed interaction timing (INP), where the browser session provides a value
- FCP, TTFB and the page load event
- Page title, meta description, canonical URL, language and viewport
- Heading structure, image alt text, link names, robots directives and JSON-LD
- Browser errors and console errors

These are measurements from one browser session. They are not CrUX field data, a ranking prediction or a substitute for testing with real users. INP may be unavailable when the page receives no qualifying interactions.

## Requirements

- Node.js 20.11 or newer
- npm
- Chromium and its system dependencies

## Install

```bash
npm install
npx playwright install --with-deps chromium
```

## Run

Build and start the stdio server:

```bash
npm run build
npm start
```

For development:

```bash
npm run dev
```

## MCP client configuration

Point your MCP client at the compiled entry point:

```json
{
  "mcpServers": {
    "novaaudit": {
      "command": "node",
      "args": ["/absolute/path/to/novaaudit-mcp/dist/index.js"]
    }
  }
}
```

The server exposes one tool: `audit_url`.

Example input:

```json
{
  "url": "https://example.com"
}
```

The tool returns a Markdown report with the observed metrics, page checks and suggested fixes.

## Configuration

Set these environment variables in the process manager or MCP client:

| Variable | Default | Description |
| --- | ---: | --- |
| `AUDIT_MAX_DURATION_MS` | `45000` | Maximum time for one audit (20–90 seconds) |
| `AUDIT_NAVIGATION_TIMEOUT_MS` | `25000` | Initial navigation timeout (5–45 seconds) |
| `MAX_TOTAL_RESPONSE_BYTES` | `30000000` | Response data allowed through the proxy during an audit |
| `MAX_HTML_DOCUMENT_BYTES` | `5000000` | Maximum HTML size inspected by the report |

The repository includes an `.env.example` file. The server does not load dotenv files automatically.

## Network restrictions

Each audit gets a local outbound proxy. The proxy resolves destination names, rejects non-public addresses, and connects to the resolved IP rather than asking Chromium to resolve the name again. It checks redirects and resource requests as they pass through the proxy, limits HTTP methods and ports, and applies a response-byte budget.

The browser blocks service workers, downloads, WebSockets and non-proxied UDP paths. The browser context, browser process and proxy are closed when the audit ends.

These checks are a useful application-level safeguard, but they are not a replacement for network isolation. Run the server in an unprivileged container and configure outbound firewall rules to block private, loopback, link-local and metadata addresses.

## Tests

```bash
npm test
npm run typecheck
npm run build
```

## License

MIT
