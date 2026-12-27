import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_URL,
  DOCKERGUARD_GUIDES,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  auditCompose,
  auditDockerfile,
  auditPublicGithubRepo,
  generateContainerFixtures,
  generateContainerHardenPlan,
  getSampleComposeAudit,
  getSampleDockerfileAudit,
  getSampleHardenPlan,
  validateContainerInput,
} from "./containerEngine.js";
import { buildLlmsTxt, buildMcpManifest, buildOpenApiSpec, buildX402Catalog } from "./discovery.js";
import { MCP_TOOLS, handleMcpRequest } from "./mcp.js";
import { renderBadgeSvg, renderGuidePage, renderHomePage, renderReportPage } from "./pages.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  getKitManifest,
  verifyKitToken,
  verifyOnChainStablecoinOrder,
} from "./txVerifier.js";
import {
  buildCompactPaymentHeader,
  buildPaymentRequiredBody,
  encodeBase64Json,
  extractPaymentHeader,
  verifyAndSettleX402,
} from "./x402.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, Authorization",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extra,
  };
}

function sendRaw(req, res, statusCode, body, headers = {}) {
  res.writeHead(statusCode, corsHeaders(headers));
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  res.end(body);
}

function sendJson(req, res, statusCode, data, extraHeaders = {}) {
  sendRaw(req, res, statusCode, JSON.stringify(data, null, 2), {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
}

function sendHtml(req, res, statusCode, html) {
  sendRaw(req, res, statusCode, html, {
    "Content-Type": "text/html; charset=utf-8",
  });
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function getBaseUrl(req) {
  const host = req.headers["x-forwarded-host"] || req.headers.host || "";
  if (host.includes("dockerguard.psyverse.fun")) return CANONICAL_URL;
  if (!host) return CANONICAL_URL;
  const proto =
    req.headers["x-forwarded-proto"] ||
    (host.startsWith("127.0.0.1") || host.startsWith("localhost") ? "http" : "https");
  return `${proto}://${host}`;
}

async function handlePaidX402Route({
  req,
  res,
  baseUrl,
  amountAtomic,
  description,
  bazaarMeta,
  validateInput,
  runner,
}) {
  const resourceUrl = `${baseUrl}${new URL(req.url, baseUrl).pathname}`;
  const paymentPayload = extractPaymentHeader(req.headers);

  if (!paymentPayload) {
    const body = buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta });
    const encoded = encodeBase64Json(body);
    return sendJson(req, res, 402, body, {
      "PAYMENT-REQUIRED":
        encoded.length <= 8192 ? encoded : buildCompactPaymentHeader({ amountAtomic, resourceUrl, description }),
    });
  }

  const inputError = validateInput ? validateInput() : null;
  if (inputError) {
    return sendJson(req, res, 400, { error: inputError });
  }

  let settled;
  try {
    settled = await verifyAndSettleX402({
      paymentPayload,
      amountAtomic,
      resourceUrl,
      description,
    });
  } catch (err) {
    return sendJson(req, res, 400, { error: err?.message || "Invalid payment payload" });
  }

  if (!settled.ok) {
    const body = {
      ...buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta }),
      verificationFailedReason: settled.reason,
    };
    const encoded = encodeBase64Json(body);
    return sendJson(req, res, 402, body, {
      "PAYMENT-REQUIRED":
        encoded.length <= 8192 ? encoded : buildCompactPaymentHeader({ amountAtomic, resourceUrl, description }),
    });
  }

  const result = await runner();
  const receiptHeader = encodeBase64Json({
    success: true,
    payer: settled.payer,
    settlement: settled.settlement,
  });
  return sendJson(req, res, 200, { ...result, paymentSettled: true, payer: settled.payer }, {
    "PAYMENT-RESPONSE": receiptHeader,
    "X-PAYMENT-RESPONSE": receiptHeader,
  });
}

function servePublicAsset(req, res, filename, contentType) {
  const filePath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(filePath)) return false;
  const buf = fs.readFileSync(filePath);
  sendRaw(req, res, 200, buf, {
    "Content-Type": contentType,
    "Cache-Control": "public, max-age=3600",
  });
  return true;
}

export async function routeRequest(req, res) {
  try {
    if (req.method === "OPTIONS") {
      res.writeHead(204, corsHeaders());
      res.end();
      return;
    }

    const baseUrl = getBaseUrl(req);
    const parsedUrl = new URL(req.url || "/", baseUrl);
    const pathname = parsedUrl.pathname;

    if (pathname === "/" && (req.method === "GET" || req.method === "HEAD")) {
      return sendHtml(req, res, 200, renderHomePage());
    }

    if (pathname === "/icon.svg" && (req.method === "GET" || req.method === "HEAD")) {
      if (servePublicAsset(req, res, "icon.svg", "image/svg+xml")) return;
    }
    if (pathname === "/og.png" && (req.method === "GET" || req.method === "HEAD")) {
      if (servePublicAsset(req, res, "og.png", "image/png")) return;
    }

    if (pathname === "/robots.txt" && (req.method === "GET" || req.method === "HEAD")) {
      return sendRaw(
        req,
        res,
        200,
        `User-agent: *\nAllow: /\nSitemap: ${CANONICAL_URL}/sitemap.xml\n`,
        { "Content-Type": "text/plain; charset=utf-8" }
      );
    }

    if (pathname === "/sitemap.xml" && (req.method === "GET" || req.method === "HEAD")) {
      const urls = [
        `${CANONICAL_URL}/`,
        `${CANONICAL_URL}/report`,
        ...DOCKERGUARD_GUIDES.map((g) => `${CANONICAL_URL}/guides/${g.slug}`),
      ];
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
        .map((u) => `  <url><loc>${u}</loc></url>`)
        .join("\n")}\n</urlset>\n`;
      return sendRaw(req, res, 200, xml, { "Content-Type": "application/xml; charset=utf-8" });
    }

    if (pathname === "/llms.txt" && (req.method === "GET" || req.method === "HEAD")) {
      return sendRaw(req, res, 200, buildLlmsTxt(baseUrl), { "Content-Type": "text/plain; charset=utf-8" });
    }

    if (
      (pathname === "/.well-known/x402.json" || pathname === "/.well-known/x402") &&
      (req.method === "GET" || req.method === "HEAD")
    ) {
      return sendJson(req, res, 200, buildX402Catalog(baseUrl));
    }

    if (pathname === "/.well-known/mcp.json" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, buildMcpManifest(baseUrl));
    }

    if (pathname === "/openapi.json" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, buildOpenApiSpec(baseUrl));
    }

    if (pathname.startsWith("/guides/") && (req.method === "GET" || req.method === "HEAD")) {
      const slug = pathname.replace("/guides/", "").replace(/\/$/, "");
      const guide = DOCKERGUARD_GUIDES.find((g) => g.slug === slug);
      if (!guide) return sendJson(req, res, 404, { error: "Guide not found" });
      return sendHtml(req, res, 200, renderGuidePage(guide));
    }

    if (pathname === "/badge.svg" && (req.method === "GET" || req.method === "HEAD")) {
      const scenario = parsedUrl.searchParams.get("scenario") || "root_secret_bake_dockerfile";
      const svg = renderBadgeSvg({ label: `DockerGuard ${scenario}`, status: "Base x402 · $0.002" });
      return sendRaw(req, res, 200, svg, {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "public, max-age=300",
      });
    }

    if (pathname === "/report" && (req.method === "GET" || req.method === "HEAD")) {
      const scenario = parsedUrl.searchParams.get("scenario") || "root_secret_bake_dockerfile";
      const report =
        scenario === "docker_sock_privileged_compose" || scenario === "exposed_db_port_no_cap_drop"
          ? getSampleComposeAudit(scenario)
          : scenario === "harden"
          ? getSampleHardenPlan("root_secret_bake_dockerfile")
          : scenario === "fixtures"
          ? generateContainerFixtures({ scenario: "all" })
          : getSampleDockerfileAudit(scenario);
      return sendHtml(req, res, 200, renderReportPage({ scenario, report }));
    }

    if (pathname === "/api/health" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, {
        ok: true,
        service: SERVICE_ID,
        name: SERVICE_NAME,
        version: SERVICE_VERSION,
        canonicalUrl: CANONICAL_URL,
        payTo: PAY_TO_ADDRESS,
        network: "eip155:8453",
        runtime: "pure-node-zero-dep",
        mcpTools: MCP_TOOLS.length,
        paidEndpoints: [
          { path: "/api/container/audit-dockerfile", usd: PRICING.auditDockerfileUsd },
          { path: "/api/container/audit-compose", usd: PRICING.auditComposeUsd },
          { path: "/api/container/harden-plan", usd: PRICING.hardenPlanUsd },
          { path: "/api/container/fixtures", usd: PRICING.fixturesUsd },
        ],
      });
    }

    if (pathname === "/api/sample/dockerfile" && (req.method === "GET" || req.method === "HEAD")) {
      const scenario = parsedUrl.searchParams.get("scenario") || "root_secret_bake_dockerfile";
      return sendJson(req, res, 200, getSampleDockerfileAudit(scenario));
    }

    if (pathname === "/api/sample/compose" && (req.method === "GET" || req.method === "HEAD")) {
      const scenario = parsedUrl.searchParams.get("scenario") || "docker_sock_privileged_compose";
      return sendJson(req, res, 200, getSampleComposeAudit(scenario));
    }

    if (pathname === "/api/sample/harden-plan" && (req.method === "GET" || req.method === "HEAD")) {
      const scenario = parsedUrl.searchParams.get("scenario") || "root_secret_bake_dockerfile";
      return sendJson(req, res, 200, getSampleHardenPlan(scenario));
    }

    if (pathname === "/api/sample/fixtures" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, generateContainerFixtures({ scenario: "all" }));
    }

    if (pathname === "/api/preview" && req.method === "POST") {
      const body = await readJsonBody(req);
      if (body.repo) {
        const err = validateContainerInput(body);
        if (err) return sendJson(req, res, 400, { error: err });
        return sendJson(req, res, 200, await auditPublicGithubRepo(body.repo));
      }
      const mode = body.mode || "dockerfile";
      if (mode === "compose") {
        if (body.compose || body.content) {
          const err = validateContainerInput(body);
          if (err) return sendJson(req, res, 400, { error: err });
          return sendJson(req, res, 200, auditCompose({ compose: body.compose || body.content, filename: body.filename }));
        }
        return sendJson(req, res, 200, getSampleComposeAudit(body.scenario || "docker_sock_privileged_compose"));
      }
      if (mode === "harden") {
        if (body.dockerfile || body.compose || body.content) {
          const err = validateContainerInput(body);
          if (err) return sendJson(req, res, 400, { error: err });
          return sendJson(
            req,
            res,
            200,
            generateContainerHardenPlan({
              dockerfile: body.dockerfile || body.content || null,
              compose: body.compose || null,
              dockerignore: body.dockerignore ?? "",
              filename: body.filename || "Dockerfile",
            })
          );
        }
        return sendJson(req, res, 200, getSampleHardenPlan(body.scenario || "root_secret_bake_dockerfile"));
      }
      if (mode === "fixtures") {
        return sendJson(req, res, 200, generateContainerFixtures({ scenario: body.scenario || "all" }));
      }
      if (body.dockerfile || body.content) {
        const err = validateContainerInput(body);
        if (err) return sendJson(req, res, 400, { error: err });
        return sendJson(
          req,
          res,
          200,
          auditDockerfile({
            dockerfile: body.dockerfile || body.content,
            dockerignore: body.dockerignore ?? "",
            filename: body.filename || "Dockerfile",
          })
        );
      }
      return sendJson(req, res, 200, getSampleDockerfileAudit(body.scenario || "root_secret_bake_dockerfile"));
    }

    if (pathname === "/api/kit-manifest" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, getKitManifest());
    }

    if (pathname === "/api/sample-kit" && (req.method === "GET" || req.method === "HEAD")) {
      const zip = buildSampleZipBuffer();
      return sendRaw(req, res, 200, zip, {
        "Content-Type": "application/zip",
        "Content-Disposition": 'attachment; filename="dockerguard-sample-kit.zip"',
      });
    }

    if (pathname === "/api/verify-tx" && req.method === "POST") {
      const body = await readJsonBody(req);
      const verified = await verifyOnChainStablecoinOrder({ chain: body.chain, txHash: body.txHash });
      return sendJson(req, res, verified.status, verified);
    }

    if (pathname === "/api/download-kit" && (req.method === "GET" || req.method === "HEAD")) {
      const token = parsedUrl.searchParams.get("token") || "";
      const check = verifyKitToken(token);
      if (!check.valid) return sendJson(req, res, 401, { error: check.reason });
      const zip = buildZipBuffer();
      return sendRaw(req, res, 200, zip, {
        "Content-Type": "application/zip",
        "Content-Disposition": 'attachment; filename="dockerguard-container-kit-v1.0.zip"',
      });
    }

    if (pathname === "/api/container/audit-dockerfile" && (req.method === "GET" || req.method === "POST")) {
      const body = req.method === "POST" ? await readJsonBody(req) : {};
      return handlePaidX402Route({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.auditDockerfileAtomic,
        description: "Deterministic Dockerfile security & layer-secret audit ($0.002 Base USDC)",
        bazaarMeta: {
          name: "DockerGuard Dockerfile Firewall",
          method: req.method,
          bodyParams: {
            dockerfile: "FROM node:20\nARG OPENAI_API_KEY=sk-demo\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
            filename: "Dockerfile",
          },
          requiredParams: ["dockerfile"],
          outputExample: getSampleDockerfileAudit("root_secret_bake_dockerfile"),
        },
        validateInput: () => validateContainerInput(body),
        runner: async () => {
          if (body.sample) return getSampleDockerfileAudit("root_secret_bake_dockerfile");
          if (body.repo) return auditPublicGithubRepo(body.repo);
          return auditDockerfile({
            dockerfile: body.dockerfile || body.content,
            dockerignore: body.dockerignore ?? "",
            filename: body.filename || "Dockerfile",
          });
        },
      });
    }

    if (pathname === "/api/container/audit-compose" && (req.method === "GET" || req.method === "POST")) {
      const body = req.method === "POST" ? await readJsonBody(req) : {};
      return handlePaidX402Route({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.auditComposeAtomic,
        description: "Docker Compose escape & port-exposure audit ($0.002 Base USDC)",
        bazaarMeta: {
          name: "DockerGuard Compose Firewall",
          method: req.method,
          bodyParams: {
            compose: "services:\n  app:\n    image: node:20\n    privileged: true\n",
            filename: "docker-compose.yml",
          },
          requiredParams: ["compose"],
          outputExample: getSampleComposeAudit("docker_sock_privileged_compose"),
        },
        validateInput: () => validateContainerInput(body),
        runner: async () => {
          if (body.sample) return getSampleComposeAudit("docker_sock_privileged_compose");
          return auditCompose({ compose: body.compose || body.content, filename: body.filename || "docker-compose.yml" });
        },
      });
    }

    if (pathname === "/api/container/harden-plan" && (req.method === "GET" || req.method === "POST")) {
      const body = req.method === "POST" ? await readJsonBody(req) : {};
      return handlePaidX402Route({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.hardenPlanAtomic,
        description: "Container multi-stage non-root hardening plan ($0.003 Base USDC)",
        bazaarMeta: {
          name: "DockerGuard Multi-Stage Harden Planner",
          method: req.method,
          bodyParams: {
            dockerfile: "FROM node:20\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
            filename: "Dockerfile",
          },
          requiredParams: ["dockerfile"],
          outputExample: {
            ok: true,
            dockerfileAudit: { verdict: "BLOCK", grade: "F", riskScore: 70, findingsCount: 4 },
            patches: {
              hardenedDockerfile: "FROM node:20.18.1-alpine@sha256:c13b26...\nUSER 10001:10001\n",
              hardenedDockerignore: ".git\n.env\n.env.*\n*.pem\n",
            },
          },
        },
        validateInput: () => validateContainerInput(body),
        runner: async () =>
          body.sample
            ? getSampleHardenPlan("root_secret_bake_dockerfile")
            : generateContainerHardenPlan({
                dockerfile: body.dockerfile || body.content || null,
                compose: body.compose || null,
                dockerignore: body.dockerignore ?? "",
                filename: body.filename || "Dockerfile",
              }),
      });
    }

    if (pathname === "/api/container/fixtures" && (req.method === "GET" || req.method === "POST")) {
      const body = req.method === "POST" ? await readJsonBody(req) : {};
      const scenario = body.scenario || parsedUrl.searchParams.get("scenario") || "all";
      return handlePaidX402Route({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.fixturesAtomic,
        description: "Calibrated container security chaos fixtures ($0.002 Base USDC)",
        bazaarMeta: {
          name: "DockerGuard Container Fixtures",
          method: req.method,
          queryParams: { scenario: "all" },
          bodyParams: { scenario: "all" },
          requiredParams: [],
          outputExample: generateContainerFixtures({ scenario: "root_secret_bake_dockerfile" }),
        },
        validateInput: () => null,
        runner: async () => generateContainerFixtures({ scenario }),
      });
    }

    if (pathname === "/mcp" && req.method === "POST") {
      const rpc = await readJsonBody(req);
      const reply = await handleMcpRequest(rpc, { baseUrl, headers: req.headers });
      if (reply === null) {
        res.writeHead(204, corsHeaders());
        res.end();
        return;
      }
      return sendJson(req, res, 200, reply);
    }

    if (pathname === "/mcp" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, {
        protocol: "mcp-streamable-http",
        endpoint: `${baseUrl}/mcp`,
        tools: MCP_TOOLS.map((t) => t.name),
      });
    }

    return sendJson(req, res, 404, { error: "Not found", path: pathname });
  } catch (err) {
    return sendJson(req, res, 500, { error: err?.message || "Internal Server Error" });
  }
}
