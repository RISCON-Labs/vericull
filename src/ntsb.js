// SPDX-License-Identifier: MIT OR Apache-2.0

import { readBoundedBytes } from "./request-body.js";

function resolveNtsbOrigin(env) {
  const raw = env?.VERICULL_NTSB_ORIGIN;
  if (typeof raw !== "string" || !raw.trim()) return null;
  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || !parsed.hostname || parsed.pathname !== "/" || parsed.search || parsed.hash) {
    return null;
  }
  return parsed.origin;
}
const evidencePath = "/api/evidence";
const operatorAuthorization = /^Bearer [A-Za-z0-9_-]{32,128}$/i;
const evidenceMetadata = /^[A-Za-z0-9_-]{1,8192}$/;
const routes = new Map([
  ["/api/ntsb/forensics/health", { path: "/api/forensics/health", methods: ["GET"], maxBytes: 0 }],
  ["/api/ntsb/forensics/investigate", { path: "/api/forensics/investigate", methods: ["POST"], maxBytes: 64 * 1024 }],
  ["/api/ntsb/evidence", { path: evidencePath, methods: ["GET", "POST"], maxBytes: 4 * 1024 * 1024 }],
]);

// Every response this forwarder builds, success or error, carries the same security headers as
// the Worker's own JSON responses (SECURITY_HEADERS in worker.js): it is data or a download,
// never a document, so it may not be framed and may load nothing if a browser renders it.
const privateResponseHeaders = {
  "cache-control": "private, no-store",
  "x-content-type-options": "nosniff",
  "strict-transport-security": "max-age=31536000",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

function errorResponse(code, status, headers = {}) {
  return Response.json({ ok: false, error: { code } }, {
    status,
    headers: { ...privateResponseHeaders, ...headers },
  });
}

export async function forwardNtsbApi(request, url, env = undefined) {
  const upstreamOrigin = resolveNtsbOrigin(env);
  if (!upstreamOrigin) return errorResponse("ENGINE_UNAVAILABLE", 503);
  const route = routes.get(url.pathname);
  if (!route) return errorResponse("NOT_FOUND", 404);
  if (!route.methods.includes(request.method)) {
    return errorResponse("METHOD_NOT_ALLOWED", 405, { allow: route.methods.join(", ") });
  }

  const evidence = route.path === evidencePath;
  const headers = new Headers({ accept: evidence ? "application/json, application/octet-stream" : "application/json" });
  if (evidence) {
    const authorization = request.headers.get("authorization") ?? "";
    if (!operatorAuthorization.test(authorization)) return errorResponse("UNAUTHORIZED", 401);
    headers.set("authorization", authorization);
  }

  let body;
  if (request.method === "POST") {
    const contentType = request.headers.get("content-type") ?? "";
    const mediaType = contentType.split(";", 1)[0].trim().toLowerCase();
    if (mediaType !== (evidence ? "application/octet-stream" : "application/json")) {
      return errorResponse("INVALID_CONTENT_TYPE", 415);
    }
    headers.set("content-type", contentType);
    if (evidence) {
      const metadata = request.headers.get("x-evidence-metadata") ?? "";
      if (url.search || !evidenceMetadata.test(metadata)) return errorResponse("INVALID_REQUEST", 400);
      headers.set("x-evidence-metadata", metadata);
    }
    const bounded = await readBoundedBytes(request, route.maxBytes);
    if (bounded.status) {
      return errorResponse(bounded.status === 413 ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST", bounded.status);
    }
    body = bounded.bytes;
  }

  const target = new URL(route.path, upstreamOrigin);
  target.search = url.search;
  let upstream;
  try {
    upstream = await fetch(target, {
      method: request.method, headers, body, redirect: "manual", cache: "no-store", signal: request.signal,
    });
  } catch {
    return errorResponse("ENGINE_UNAVAILABLE", 502);
  }

  const contentType = upstream.headers.get("content-type") ?? "";
  const mediaType = contentType.split(";", 1)[0].trim().toLowerCase();
  const original = evidence && request.method === "GET" && url.searchParams.get("view") === "original"
    && upstream.status === 200 && mediaType === "application/octet-stream";
  if ((upstream.status >= 300 && upstream.status < 400) || (!original && mediaType !== "application/json")) {
    await upstream.body?.cancel().catch(() => {});
    return errorResponse("ENGINE_UNAVAILABLE", 502);
  }

  const responseHeaders = new Headers({ ...privateResponseHeaders, "content-type": contentType });
  const disposition = upstream.headers.get("content-disposition");
  if (original && disposition) responseHeaders.set("content-disposition", disposition);
  return new Response(upstream.body, { status: upstream.status, headers: responseHeaders });
}
