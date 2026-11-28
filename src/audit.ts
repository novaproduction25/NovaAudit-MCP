import { chromium, type Browser, type BrowserContext, type Page } from "playwright";
import { assertAllowedHostname, assertPublicHost, validateUrlSyntax } from "./security.js";
import { createRestrictedProxy, type RestrictedProxy } from "./secure-proxy.js";

type Metric = {
  value: number | null;
  rating: "good" | "needs-improvement" | "poor" | "unavailable";
};

type AuditResult = {
  requestedUrl: string;
  finalUrl: string;
  status: number | null;
  title: string;
  description: string;
  language: string;
  viewport: boolean;
  canonical: string;
  h1Count: number;
  headings: string[];
  images: { total: number; missingAlt: number };
  links: { total: number; empty: number; noHref: number };
  robots: string;
  structuredDataBlocks: number;
  metrics: {
    lcp: Metric;
    cls: Metric;
    inp: Metric;
    fcp: Metric;
    ttfb: Metric;
    load: Metric;
  };
  documentBytes: number;
  pageErrors: string[];
  consoleErrors: string[];
  durationMs: number;
};

function boundedEnv(name: string, fallback: number, min: number, max: number): number {
  const parsed = Number(process.env[name]);
  return Number.isFinite(parsed) && parsed > 0
    ? Math.min(Math.max(Math.floor(parsed), min), max)
    : fallback;
}

const maxDurationMs = boundedEnv("AUDIT_MAX_DURATION_MS", 45_000, 20_000, 90_000);
const navigationTimeoutMs = boundedEnv("AUDIT_NAVIGATION_TIMEOUT_MS", 25_000, 5_000, 45_000);
const maxTotalResponseBytes = boundedEnv("MAX_TOTAL_RESPONSE_BYTES", 30_000_000, 1_000_000, 100_000_000);
const maxHtmlDocumentBytes = boundedEnv("MAX_HTML_DOCUMENT_BYTES", 5_000_000, 250_000, 10_000_000);

function metric(value: number | null, good: number, poor: number): Metric {
  if (value === null || !Number.isFinite(value)) {
    return { value: null, rating: "unavailable" };
  }
  return {
    value: Math.round(value * 100) / 100,
    rating: value <= good ? "good" : value <= poor ? "needs-improvement" : "poor",
  };
}

function cleanText(value: string, maxLength = 500): string {
  return value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .replace(/[<>|]/g, " ")
    .replace(/([\\\x60*_{}\[\]()#+.!])/g, "\\$1")
    .trim()
    .slice(0, maxLength);
}

async function withTimeout<T>(operation: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(label)), Math.max(1, timeoutMs));
        timer.unref();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function installMetricObserver(page: Page): Promise<void> {
  await page.addInitScript(() => {
    type MetricStore = {
      lcp: number | null;
      cls: number;
      clsSessionValue: number;
      clsSessionStart: number;
      clsLastShift: number;
      inp: number | null;
      fcp: number | null;
    };

    const store: MetricStore = {
      lcp: null,
      cls: 0,
      clsSessionValue: 0,
      clsSessionStart: 0,
      clsLastShift: 0,
      inp: null,
      fcp: null,
    };
    Object.defineProperty(window, "__novaAuditMetrics", {
      value: store,
      configurable: false,
    });

    try {
      new PerformanceObserver((list) => {
        const latest = list.getEntries().at(-1);
        if (latest) store.lcp = latest.startTime;
      }).observe({ type: "largest-contentful-paint", buffered: true });
    } catch {
      // Browser does not expose the Largest Contentful Paint API.
    }

    try {
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries() as (PerformanceEntry & {
          value?: number;
          hadRecentInput?: boolean;
        })[]) {
          if (entry.hadRecentInput) continue;

          const time = entry.startTime;
          const startsNewSession =
            store.clsSessionStart === 0 ||
            time - store.clsLastShift >= 1_000 ||
            time - store.clsSessionStart > 5_000;

          if (startsNewSession) {
            store.clsSessionValue = 0;
            store.clsSessionStart = time;
          }

          store.clsSessionValue += entry.value ?? 0;
          store.cls = Math.max(store.cls, store.clsSessionValue);
          store.clsLastShift = time;
        }
      }).observe({ type: "layout-shift", buffered: true });
    } catch {
      // Browser does not expose Layout Instability.
    }

    try {
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries() as (PerformanceEntry & {
          duration: number;
          interactionId?: number;
        })[]) {
          if ((entry.interactionId ?? 0) > 0) {
            // With fewer than 50 interactions, the maximum is a practical
            // single-session INP approximation; field INP requires many visits.
            store.inp = Math.max(store.inp ?? 0, entry.duration);
          }
        }
      }).observe({ type: "event", buffered: true, durationThreshold: 16 } as PerformanceObserverInit);
    } catch {
      // Event Timing is not supported by this browser.
    }

    try {
      new PerformanceObserver((list) => {
        const first = list.getEntries().find((entry) => entry.name === "first-contentful-paint");
        if (first) store.fcp = first.startTime;
      }).observe({ type: "paint", buffered: true });
    } catch {
      // Paint Timing is not supported by this browser.
    }
  });
}

async function inspectPage(
  page: Page,
  requestedUrl: string,
  status: number | null,
  startedAt: number,
): Promise<AuditResult> {
  const data = await page.evaluate((htmlLimit) => {
    const html = document.documentElement.outerHTML;
    const documentBytes = new TextEncoder().encode(html).byteLength;
    if (documentBytes > htmlLimit) {
      throw new Error(`HTML document exceeded the configured ${htmlLimit}-byte limit.`);
    }

    const meta = (name: string) =>
      document.querySelector<HTMLMetaElement>(`meta[name="${name}" i]`)?.content?.trim() ?? "";
    const headings = Array.from(document.querySelectorAll("h1,h2,h3,h4,h5,h6"))
      .slice(0, 80)
      .map((node) =>
        `${node.tagName.toLowerCase()}: ${node.textContent?.trim().replace(/\s+/g, " ").slice(0, 160) ?? ""}`,
      );
    const imageNodes = Array.from(document.images);
    const linkNodes = Array.from(document.querySelectorAll("a"));
    const navigation = performance.getEntriesByType("navigation")[0] as
      | PerformanceNavigationTiming
      | undefined;
    const paint = performance.getEntriesByType("paint").find(
      (entry) => entry.name === "first-contentful-paint",
    );
    const store = (
      window as Window & {
        __novaAuditMetrics?: {
          lcp: number | null;
          cls: number;
          inp: number | null;
          fcp: number | null;
        };
      }
    ).__novaAuditMetrics;

    return {
      finalUrl: location.href,
      title: document.title.trim().replace(/\s+/g, " "),
      description: meta("description"),
      language: document.documentElement.lang || "",
      viewport: Boolean(document.querySelector('meta[name="viewport"]')),
      canonical: document.querySelector<HTMLLinkElement>('link[rel="canonical"]')?.href ?? "",
      h1Count: document.querySelectorAll("h1").length,
      headings,
      images: {
        total: imageNodes.length,
        missingAlt: imageNodes.filter(
          (img) => !img.hasAttribute("alt") || img.getAttribute("alt")?.trim() === "",
        ).length,
      },
      links: {
        total: linkNodes.length,
        empty: linkNodes.filter(
          (anchor) =>
            !(
              anchor.textContent?.trim() ||
              anchor.getAttribute("aria-label")?.trim() ||
              anchor.querySelector("img[alt]")
            ),
        ).length,
        noHref: linkNodes.filter((anchor) => !anchor.hasAttribute("href")).length,
      },
      robots: meta("robots"),
      structuredDataBlocks: document.querySelectorAll('script[type="application/ld+json"]').length,
      documentBytes,
      navigation: navigation
        ? {
            // Navigation Timing responseStart is measured from navigation start,
            // unlike responseStart - requestStart (which omits DNS and connection).
            ttfb: navigation.responseStart > 0 ? navigation.responseStart : null,
            load: navigation.loadEventEnd > 0 ? navigation.loadEventEnd : null,
          }
        : { ttfb: null, load: null },
      fcp: store?.fcp ?? paint?.startTime ?? null,
      lcp: store?.lcp ?? null,
      cls: store?.cls ?? null,
      inp: store?.inp ?? null,
    };
  }, maxHtmlDocumentBytes);

  return {
    requestedUrl,
    finalUrl: data.finalUrl,
    status,
    title: data.title,
    description: data.description,
    language: data.language,
    viewport: data.viewport,
    canonical: data.canonical,
    h1Count: data.h1Count,
    headings: data.headings,
    images: data.images,
    links: data.links,
    robots: data.robots,
    structuredDataBlocks: data.structuredDataBlocks,
    metrics: {
      lcp: metric(data.lcp, 2_500, 4_000),
      cls: metric(data.cls, 0.1, 0.25),
      inp: metric(data.inp, 200, 500),
      fcp: metric(data.fcp, 1_800, 3_000),
      ttfb: metric(data.navigation.ttfb, 800, 1_800),
      load: metric(data.navigation.load, 2_500, 4_000),
    },
    documentBytes: data.documentBytes,
    pageErrors: [],
    consoleErrors: [],
    durationMs: Date.now() - startedAt,
  };
}

function formatMetric(name: string, value: Metric, unit: string): string {
  const rendered = value.value === null ? "Not available" : `${value.value}${unit}`;
  return `| ${name} | ${rendered} | ${value.rating} |`;
}

export function renderMarkdown(result: AuditResult): string {
  const findings: string[] = [];

  if (!result.title) findings.push("Add a unique, descriptive page title.");
  if (!result.description) findings.push("Add a concise meta description focused on the page's search intent.");
  if (!result.viewport) findings.push("Add a responsive viewport meta tag.");
  if (!result.language) findings.push("Set the document language with the HTML lang attribute.");
  if (!result.canonical) findings.push("Add a canonical URL to clarify the preferred indexable URL.");
  if (result.h1Count === 0) findings.push("Add one clear primary H1 heading.");
  if (result.h1Count > 1) findings.push(`Review the ${result.h1Count} H1 headings; use a clear primary page heading.`);
  if (result.images.missingAlt > 0) {
    findings.push(`Write useful alt text for ${result.images.missingAlt} of ${result.images.total} images.`);
  }
  if (result.links.empty > 0) {
    findings.push(`Give ${result.links.empty} links an accessible name, such as visible text or an aria-label.`);
  }
  if (result.links.noHref > 0) findings.push(`Review ${result.links.noHref} anchor elements without href attributes.`);
  if (result.structuredDataBlocks === 0) {
    findings.push("No JSON-LD structured data was detected; add relevant schema where appropriate.");
  }
  if (/noindex/i.test(result.robots)) {
    findings.push("The robots meta tag contains noindex; confirm this page is intentionally excluded from search results.");
  }

  for (const [name, value] of Object.entries(result.metrics)) {
    if (value.rating === "poor") {
      findings.push(`${name.toUpperCase()} is in the poor range; investigate its likely bottleneck.`);
    } else if (value.rating === "needs-improvement") {
      findings.push(`${name.toUpperCase()} needs improvement; prioritize optimization before it reaches the poor range.`);
    }
  }

  if (result.pageErrors.length) findings.push(`The page raised ${result.pageErrors.length} uncaught browser error(s).`);
  if (result.consoleErrors.length) findings.push(`The browser console reported ${result.consoleErrors.length} error(s).`);

  const metricRows = [
    formatMetric("LCP", result.metrics.lcp, " ms"),
    formatMetric("CLS", result.metrics.cls, ""),
    formatMetric("INP", result.metrics.inp, " ms"),
    formatMetric("FCP", result.metrics.fcp, " ms"),
    formatMetric("TTFB", result.metrics.ttfb, " ms"),
    formatMetric("Load event", result.metrics.load, " ms"),
  ].join("\n");

  return [
    "# NovaAudit — Website audit",
    "",
    `- **Requested URL:** ${cleanText(result.requestedUrl, 2_048)}`,
    `- **Final URL:** ${cleanText(result.finalUrl, 2_048)}`,
    `- **HTTP status:** ${result.status ?? "Unavailable"}`,
    `- **Audit duration:** ${result.durationMs} ms`,
    "",
    "## Core Web Vitals and performance",
    "",
    "| Metric | Observed value | Assessment |",
    "|---|---:|---|",
    metricRows,
    "",
    "> Field note: LCP, CLS and INP are browser-session observations. INP may be unavailable if no qualifying interactions occur. These measurements are not CrUX field data.",
    "",
    "## SEO and accessibility checks",
    "",
    `- **Title:** ${cleanText(result.title) || "Missing"}`,
    `- **Meta description:** ${cleanText(result.description) || "Missing"}`,
    `- **Language:** ${cleanText(result.language, 64) || "Missing"}`,
    `- **Viewport meta:** ${result.viewport ? "Present" : "Missing"}`,
    `- **Canonical:** ${cleanText(result.canonical, 2_048) || "Missing"}`,
    `- **H1 count:** ${result.h1Count}`,
    `- **Images:** ${result.images.total} total; ${result.images.missingAlt} missing/empty alt`,
    `- **Links:** ${result.links.total} total; ${result.links.empty} without an accessible name; ${result.links.noHref} without href`,
    `- **Robots directive:** ${cleanText(result.robots, 200) || "Not specified"}`,
    `- **JSON-LD blocks:** ${result.structuredDataBlocks}`,
    `- **HTML document size:** ${(result.documentBytes / 1_024).toFixed(1)} KB`,
    "",
    "## Heading outline",
    "",
    ...(result.headings.length
      ? result.headings.map((heading) => `- ${cleanText(heading, 180)}`)
      : ["- No headings detected"]),
    "",
    "## Prioritized bottlenecks",
    "",
    ...(findings.length
      ? findings.map((finding, index) => `${index + 1}. ${finding}`)
      : ["No automated bottlenecks were detected by these checks. A manual review is still recommended."]),
    "",
    "## Browser diagnostics",
    "",
    `- **Page errors:** ${result.pageErrors.length}`,
    `- **Console errors:** ${result.consoleErrors.length}`,
    ...result.pageErrors.slice(0, 5).map((error) => `- Page: ${cleanText(error, 300)}`),
    ...result.consoleErrors.slice(0, 5).map((error) => `- Console: ${cleanText(error, 300)}`),
    "",
    "---",
    "_Generated by novaaudit-mcp. This is a point-in-time browser audit, not a search ranking prediction or a CrUX field report._",
  ].join("\n");
}

export async function auditUrl(input: string): Promise<string> {
  const startedAt = Date.now();
  const deadline = startedAt + maxDurationMs;
  const remainingMs = () => Math.max(1, deadline - Date.now());
  const url = validateUrlSyntax(input);

  let proxy: RestrictedProxy | undefined;
  let browser: Browser | undefined;
  let context: BrowserContext | undefined;

  try {
    await withTimeout(
      assertPublicHost(url.hostname),
      Math.min(4_500, remainingMs()),
      "Public hostname verification timed out.",
    );

    proxy = await createRestrictedProxy(maxTotalResponseBytes);
    browser = await chromium.launch({
      headless: true,
      timeout: Math.min(10_000, remainingMs()),
      proxy: { server: proxy.url },
      // Keep Chromium network traffic on the TCP proxy path; do not let
      // QUIC or WebRTC open direct UDP connections outside the proxy.
      args: [
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
      ],
    });

    const performAudit = async (): Promise<string> => {
      if (!browser) throw new Error("Browser failed to initialize.");

      context = await browser.newContext({
        viewport: { width: 1_365, height: 900 },
        deviceScaleFactor: 1,
        ignoreHTTPSErrors: false,
        javaScriptEnabled: true,
        serviceWorkers: "block",
        acceptDownloads: false,
      });

      // WebSockets are not required for a read-only audit. Block them at the
      // browser-context layer, including sockets opened by popups or frames.
      await context.routeWebSocket("**/*", async (webSocket) => {
        await webSocket.close({
          code: 1008,
          reason: "WebSockets are disabled during a website audit.",
        });
      });

      const page = await context.newPage();
      page.setDefaultTimeout(Math.min(5_000, remainingMs()));
      page.setDefaultNavigationTimeout(Math.min(navigationTimeoutMs, remainingMs()));

      const pageErrors: string[] = [];
      const consoleErrors: string[] = [];
      page.on("pageerror", (error) => pageErrors.push(error.message.slice(0, 300)));
      page.on("console", (message) => {
        if (message.type() === "error") consoleErrors.push(message.text().slice(0, 300));
      });
      page.on("download", (download) => {
        void download.cancel().catch(() => undefined);
      });

      // The proxy pins each outbound socket to the IP it validated. This
      // route layer rejects non-web schemes, local IP literals and odd ports.
      await page.route("**/*", async (route) => {
        try {
          const request = route.request();
          if (
            request.resourceType() === "websocket" ||
            !["GET", "HEAD", "OPTIONS"].includes(request.method())
          ) {
            await route.abort("blockedbyclient");
            return;
          }

          const requestUrl = new URL(request.url());
          if (requestUrl.protocol !== "http:" && requestUrl.protocol !== "https:") {
            await route.abort("blockedbyclient");
            return;
          }
          assertAllowedHostname(requestUrl.hostname);
          const expectedPort = requestUrl.protocol === "https:" ? "443" : "80";
          if (requestUrl.port && requestUrl.port !== expectedPort) {
            await route.abort("blockedbyclient");
            return;
          }
          await route.continue();
        } catch {
          await route.abort("blockedbyclient");
        }
      });

      await installMetricObserver(page);
      const navigationResponse = await page.goto(url.toString(), {
        waitUntil: "domcontentloaded",
        timeout: Math.min(navigationTimeoutMs, remainingMs()),
      });

      if (!navigationResponse) {
        throw new Error("The page did not return a navigable HTTP response.");
      }

      // Wait briefly for late assets without allowing analytics or long-polling
      // connections to consume the full audit deadline.
      await page.waitForLoadState("load", {
        timeout: Math.min(4_000, remainingMs()),
      }).catch(() => undefined);
      await page.waitForLoadState("networkidle", {
        timeout: Math.min(3_000, remainingMs()),
      }).catch(() => undefined);
      await page.waitForTimeout(Math.min(500, remainingMs()));

      const result = await withTimeout(
        inspectPage(page, input, navigationResponse.status(), startedAt),
        remainingMs(),
        "Page inspection exceeded the audit deadline.",
      );
      result.pageErrors = pageErrors.slice(0, 20);
      result.consoleErrors = consoleErrors.slice(0, 20);
      return renderMarkdown(result);
    };

    return await withTimeout(
      performAudit(),
      remainingMs(),
      "The website audit exceeded its overall time limit.",
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unknown audit failure.";
    throw new Error(`Audit failed: ${message}`);
  } finally {
    await context?.close().catch(() => undefined);
    await browser?.close().catch(() => undefined);
    await proxy?.close().catch(() => undefined);
  }
}
