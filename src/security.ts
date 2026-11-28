import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata",
  "metadata.google.internal",
]);

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".test",
  ".invalid",
  ".example",
];

function normalizeHostname(hostname: string): string {
  return hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

/**
 * ipaddr.js classifies private, loopback, link-local, multicast, reserved,
 * IPv4-mapped and other special-use ranges. Only globally routable unicast
 * addresses are accepted. Mapped IPv6 addresses are normalized first.
 */
export function isPublicIp(address: string): boolean {
  if (!ipaddr.isValid(address)) return false;
  try {
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

export function assertAllowedHostname(hostnameInput: string): void {
  const hostname = normalizeHostname(hostnameInput);
  if (!hostname || BLOCKED_HOSTNAMES.has(hostname) ||
      BLOCKED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) {
    throw new Error("Request blocked: local or internal hostname.");
  }

  if (isIP(hostname) !== 0 && !isPublicIp(hostname)) {
    throw new Error("Request blocked: non-public IP address.");
  }
}

export function validateUrlSyntax(input: string): URL {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new Error("The supplied URL is not valid.");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Only public HTTP and HTTPS URLs are supported.");
  }
  if (url.username || url.password) {
    throw new Error("URLs containing embedded credentials are not allowed.");
  }

  assertAllowedHostname(url.hostname);
  const expectedPort = url.protocol === "https:" ? "443" : "80";
  if (url.port && url.port !== expectedPort) {
    throw new Error("Only standard HTTP (80) and HTTPS (443) ports are supported.");
  }

  return url;
}

/**
 * Resolves every answer and rejects mixed public/private DNS responses.
 * The returned IP is used by the restricted proxy for the actual socket
 * connection, preventing Chromium from performing a second DNS lookup.
 */
export async function resolvePublicAddress(hostnameInput: string, timeoutMs = 4_000): Promise<string> {
  const hostname = normalizeHostname(hostnameInput);
  assertAllowedHostname(hostname);

  if (isIP(hostname) !== 0) {
    if (!isPublicIp(hostname)) throw new Error("Request blocked: non-public IP address.");
    return ipaddr.process(hostname).toString();
  }

  let timer: NodeJS.Timeout | undefined;
  try {
    const records = await Promise.race([
      lookup(hostname, { all: true, verbatim: true }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("DNS resolution timed out.")), timeoutMs);
        timer.unref();
      }),
    ]);

    if (records.length === 0 || records.some((record) => !isPublicIp(record.address))) {
      throw new Error("Request blocked: hostname resolved to a non-public IP address.");
    }

    // Prefer IPv4 for predictable compatibility, while retaining IPv6 support.
    const selected = records.find((record) => record.family === 4) ?? records[0];
    if (!selected) throw new Error("The hostname did not resolve to a public IP address.");
    return selected.address;
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Request blocked:")) throw error;
    throw new Error(error instanceof Error ? error.message : "Public hostname resolution failed.");
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function assertPublicHost(hostname: string): Promise<void> {
  await resolvePublicAddress(hostname);
}
