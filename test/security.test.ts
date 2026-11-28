import assert from "node:assert/strict";
import test from "node:test";
import { assertAllowedHostname, isPublicIp, resolvePublicAddress, validateUrlSyntax } from "../src/security.js";

test("accepts globally routable IPv4 and IPv6 addresses", () => {
  assert.equal(isPublicIp("8.8.8.8"), true);
  assert.equal(isPublicIp("2606:4700:4700::1111"), true);
});

test("rejects private, loopback, link-local, documentation and mapped-private IPs", () => {
  for (const address of [
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "127.0.0.1",
    "169.254.169.254",
    "192.0.2.10",
    "2001:db8::1",
    "fc00::1",
    "fe80::1",
    "::1",
    "::ffff:127.0.0.1",
  ]) {
    assert.equal(isPublicIp(address), false, `${address} should not be considered public`);
  }
});

test("rejects local and internal hostname forms", () => {
  for (const hostname of [
    "localhost",
    "localhost.",
    "app.localhost",
    "printer.local",
    "db.internal",
    "router.home.arpa",
    "test.example",
  ]) {
    assert.throws(() => assertAllowedHostname(hostname));
  }
});

test("accepts public HTTP and HTTPS URLs on standard ports", () => {
  assert.equal(validateUrlSyntax("http://example.com").protocol, "http:");
  assert.equal(validateUrlSyntax("https://example.com:443/path").protocol, "https:");
});

test("rejects non-web schemes, credentials, non-public addresses and non-standard ports", () => {
  for (const url of [
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://user:pass@example.com",
    "http://127.0.0.1",
    "http://10.1.2.3",
    "https://example.com:8443",
    "http://example.com:8080",
  ]) {
    assert.throws(() => validateUrlSyntax(url), (error: unknown) => error instanceof Error, url);
  }
});

test("does not attempt DNS resolution for a private literal", async () => {
  await assert.rejects(() => resolvePublicAddress("169.254.169.254"), /non-public/);
});

import { auditUrlInputSchema } from "../src/schema.js";
import { createRestrictedProxy } from "../src/secure-proxy.js";
import { request as httpRequest } from "node:http";

test("MCP input schema accepts standard public HTTP(S) URL forms", () => {
  assert.equal(auditUrlInputSchema.safeParse({ url: "https://example.com" }).success, true);
  assert.equal(auditUrlInputSchema.safeParse({ url: " https://example.com:443/path " }).success, true);
});

test("MCP input schema rejects non-web schemes, credentials and custom ports", () => {
  for (const url of [
    "file:///etc/passwd",
    "javascript:alert(1)",
    "ftp://example.com",
    "https://user:pass@example.com",
    "https://example.com:8443",
    "http://example.com:8080",
  ]) {
    assert.equal(auditUrlInputSchema.safeParse({ url }).success, false, url);
  }
});

test("restricted proxy refuses a loopback HTTP destination", async () => {
  const proxy = await createRestrictedProxy(1_000_000);
  try {
    const proxyUrl = new URL(proxy.url);
    const status = await new Promise<number>((resolve, reject) => {
      const request = httpRequest(
        {
          hostname: proxyUrl.hostname,
          port: Number(proxyUrl.port),
          method: "GET",
          path: "http://127.0.0.1/",
          headers: { host: "127.0.0.1" },
        },
        (response) => {
          response.resume();
          response.once("end", () => resolve(response.statusCode ?? 0));
        },
      );
      request.once("error", reject);
      request.end();
    });
    assert.equal(status, 403);
  } finally {
    await proxy.close();
  }
});
