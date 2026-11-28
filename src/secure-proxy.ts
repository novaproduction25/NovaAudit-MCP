import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import { connect as connectTcp, type Socket } from "node:net";
import type { Duplex } from "node:stream";
import { Transform } from "node:stream";
import { resolvePublicAddress } from "./security.js";

type ByteBudget = {
  remaining: number;
  consume(bytes: number): boolean;
};

export type RestrictedProxy = {
  url: string;
  close(): Promise<void>;
};

function makeBudget(maxBytes: number): ByteBudget {
  return {
    remaining: maxBytes,
    consume(bytes: number): boolean {
      this.remaining -= bytes;
      return this.remaining >= 0;
    },
  };
}

function respond(socket: Duplex, status: number, message: string): void {
  if (socket.destroyed) return;
  socket.end(`HTTP/1.1 ${status} ${message}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

function safeResponseHeaders(headers: IncomingMessage["headers"]): Record<string, string | string[]> {
  const blocked = new Set([
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
  ]);
  const output: Record<string, string | string[]> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined && !blocked.has(name.toLowerCase())) output[name] = value;
  }
  return output;
}

function createResponseLimiter(budget: ByteBudget): Transform {
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      if (!budget.consume(chunk.length)) {
        callback(new Error("The audit network-response byte budget was exceeded."));
        return;
      }
      callback(null, chunk);
    },
  });
}

function hasRequestBody(request: IncomingMessage): boolean {
  const contentLength = Number(request.headers["content-length"] ?? 0);
  return contentLength > 0 || Boolean(request.headers["transfer-encoding"]);
}

async function handleHttpRequest(
  request: IncomingMessage,
  response: ServerResponse,
  budget: ByteBudget,
): Promise<void> {
  try {
    if (!["GET", "HEAD", "OPTIONS"].includes(request.method ?? "")) {
      response.writeHead(405, { allow: "GET, HEAD, OPTIONS", connection: "close" });
      response.end();
      return;
    }
    if (hasRequestBody(request)) {
      response.writeHead(400, { connection: "close" });
      response.end();
      return;
    }

    const target = new URL(request.url ?? "");
    if (target.protocol !== "http:" || target.username || target.password ||
        (target.port && target.port !== "80")) {
      response.writeHead(403, { connection: "close" });
      response.end();
      return;
    }

    const address = await resolvePublicAddress(target.hostname);
    if (response.destroyed) return;
    const headers: Record<string, string | string[]> = {};
    const blocked = new Set([
      "host", "connection", "keep-alive", "proxy-connection",
      "proxy-authorization", "upgrade", "transfer-encoding",
    ]);
    for (const [name, value] of Object.entries(request.headers)) {
      if (value !== undefined && !blocked.has(name.toLowerCase())) headers[name] = value;
    }
    headers.host = target.host;
    headers.connection = "close";

    const upstream = httpRequest(
      {
        hostname: address,
        port: 80,
        method: request.method,
        path: `${target.pathname}${target.search}`,
        headers,
        agent: false,
      },
      (upstreamResponse) => {
        const declaredLength = Number(upstreamResponse.headers["content-length"] ?? 0);
        if (declaredLength > budget.remaining) {
          upstreamResponse.destroy();
          response.writeHead(502, { connection: "close" });
          response.end();
          return;
        }

        response.writeHead(
          upstreamResponse.statusCode ?? 502,
          safeResponseHeaders(upstreamResponse.headers),
        );
        const limiter = createResponseLimiter(budget);
        limiter.on("error", () => {
          upstreamResponse.destroy();
          response.destroy();
        });
        upstreamResponse.on("error", () => response.destroy());
        upstreamResponse.pipe(limiter).pipe(response);
      },
    );

    upstream.setTimeout(8_000, () => upstream.destroy(new Error("Origin request timed out.")));
    upstream.on("error", () => {
      if (!response.headersSent) {
        response.writeHead(502, { connection: "close" });
        response.end();
      } else {
        response.destroy();
      }
    });

    request.pipe(upstream);
  } catch {
    if (!response.headersSent) {
      response.writeHead(403, { connection: "close" });
      response.end();
    } else {
      response.destroy();
    }
  }
}

async function handleConnect(
  request: IncomingMessage,
  client: Duplex,
  head: Buffer,
  budget: ByteBudget,
): Promise<void> {
  let upstream: Socket | undefined;
  let established = false;
  try {
    const target = new URL(`https://${request.url ?? ""}`);
    if (target.username || target.password || (target.port && target.port !== "443")) {
      respond(client, 403, "Forbidden");
      return;
    }

    const address = await resolvePublicAddress(target.hostname);
    if (client.destroyed) return;

    upstream = connectTcp({ host: address, port: 443 });
    upstream.setTimeout(15_000, () => upstream?.destroy(new Error("Origin tunnel timed out.")));
    upstream.on("error", () => {
      if (!established) respond(client, 502, "Bad Gateway");
      else client.destroy();
    });

    upstream.once("connect", () => {
      if (client.destroyed || !upstream) {
        upstream?.destroy();
        return;
      }

      established = true;
      upstream.setTimeout(60_000, () => upstream?.destroy(new Error("Origin tunnel idle timeout.")));
      client.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: novaaudit-mcp\r\n\r\n");
      if (head.length > 0) upstream.write(head);

      const limiter = createResponseLimiter(budget);
      limiter.on("error", () => {
        upstream?.destroy();
        client.destroy();
      });

      upstream.pipe(limiter).pipe(client);
      client.pipe(upstream);
    });

    client.once("error", () => upstream?.destroy());
    client.once("close", () => upstream?.destroy());
    upstream.once("close", () => client.destroy());
  } catch {
    respond(client, 403, "Forbidden");
  }
}

/**
 * A loopback-only forward proxy. HTTP requests are sent to a validated IP
 * address with the original Host header. HTTPS CONNECT tunnels use a socket
 * connected to the validated IP while Chromium retains the original hostname
 * for TLS SNI and certificate verification. Chromium does not resolve the
 * destination hostname a second time.
 */
export async function createRestrictedProxy(maxResponseBytes: number): Promise<RestrictedProxy> {
  const budget = makeBudget(maxResponseBytes);
  const sockets = new Set<Socket>();
  const server = createServer((request, response) => {
    void handleHttpRequest(request, response, budget);
  });

  server.maxConnections = 128;
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 1_000;

  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  server.on("connect", (request, socket, head) => {
    void handleConnect(request, socket, head, budget);
  });
  server.on("upgrade", (_request, socket) => socket.destroy());
  server.on("clientError", (_error, socket) => respond(socket, 400, "Bad Request"));

  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    server.once("error", onError);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", onError);
      resolve();
    });
  });

  const address = server.address();
  if (!address || typeof address === "string") {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    throw new Error("Unable to start the restricted browser proxy.");
  }

  return {
    url: `http://127.0.0.1:${address.port}`,
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
