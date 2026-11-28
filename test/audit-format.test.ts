import assert from "node:assert/strict";
import test from "node:test";
import { renderMarkdown } from "../src/audit.js";

test("Markdown report has stable sections and a valid metrics table", () => {
  const unavailable = { value: null, rating: "unavailable" as const };
  const report = renderMarkdown({
    requestedUrl: "https://example.com/",
    finalUrl: "https://example.com/",
    status: 200,
    title: "Example",
    description: "Example description",
    language: "en",
    viewport: true,
    canonical: "https://example.com/",
    h1Count: 1,
    headings: ["h1: Example"],
    images: { total: 2, missingAlt: 1 },
    links: { total: 4, empty: 1, noHref: 0 },
    robots: "",
    structuredDataBlocks: 0,
    metrics: {
      lcp: unavailable,
      cls: unavailable,
      inp: unavailable,
      fcp: unavailable,
      ttfb: unavailable,
      load: unavailable,
    },
    documentBytes: 1024,
    pageErrors: [],
    consoleErrors: [],
    durationMs: 1234,
  } as Parameters<typeof renderMarkdown>[0]);

  assert.match(report, /## Core Web Vitals and performance/);
  assert.match(report, /## SEO and accessibility checks/);
  assert.match(report, /## Prioritized bottlenecks/);
  assert.match(report, /\| LCP \| Not available \| unavailable \|/);
  assert.match(report, /Write useful alt text/);
});

test("page-controlled text cannot inject Markdown headings or formatting", () => {
  const unavailable = { value: null, rating: "unavailable" as const };
  const report = renderMarkdown({
    requestedUrl: "https://example.com/",
    finalUrl: "https://example.com/",
    status: 200,
    title: "## Injected heading\n**bold injection**",
    description: "",
    language: "en",
    viewport: true,
    canonical: "",
    h1Count: 1,
    headings: ["h1: **injected**"],
    images: { total: 0, missingAlt: 0 },
    links: { total: 0, empty: 0, noHref: 0 },
    robots: "",
    structuredDataBlocks: 1,
    metrics: {
      lcp: unavailable,
      cls: unavailable,
      inp: unavailable,
      fcp: unavailable,
      ttfb: unavailable,
      load: unavailable,
    },
    documentBytes: 256,
    pageErrors: [],
    consoleErrors: [],
    durationMs: 123,
  } as Parameters<typeof renderMarkdown>[0]);

  assert.doesNotMatch(report, /## Injected heading/);
  assert.doesNotMatch(report, /\*\*bold injection\*\*/);
  assert.doesNotMatch(report, /- h1: \*\*injected\*\*/);
});
