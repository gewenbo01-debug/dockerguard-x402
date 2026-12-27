import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  DOCKERGUARD_GUIDES,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  generateContainerFixtures,
  getSampleComposeAudit,
  getSampleDockerfileAudit,
  getSampleHardenPlan,
} from "./containerEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/container/audit-dockerfile`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic Dockerfile firewall: blocks root UID 0 execution, ENV/ARG secret baking, unpinned :latest tags, curl|sh, and missing .dockerignore ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditDockerfileAtomic,
        "Dockerfile security & OCI layer-secret audit ($0.002 Base USDC)",
        `${baseUrl}/api/container/audit-dockerfile`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/container/audit-compose`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic docker-compose.yml firewall: blocks privileged: true, docker.sock mounts, host namespaces, 0.0.0.0 DB port leaks & missing cap_drop ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditComposeAtomic,
        "Docker Compose escape & port-exposure audit ($0.002 Base USDC)",
        `${baseUrl}/api/container/audit-compose`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/container/harden-plan`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Audit Dockerfile + Compose and emit hardened multi-stage non-root Dockerfile, strict .dockerignore & cap_drop Compose overlay ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenPlanAtomic,
        "Container multi-stage non-root hardening plan ($0.003 Base USDC)",
        `${baseUrl}/api/container/harden-plan`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/container/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated Dockerfile & Compose supply-chain security chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated container security chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/container/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic Dockerfile, Compose & Container-Escape Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/dockerfile`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Dockerfile & docker-compose.yml firewall catching root execution, ENV/ARG layer secrets, docker.sock mounts, privileged mode & 0.0.0.0 DB leaks.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/container/audit-dockerfile", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditDockerfileAtomic },
        { path: "/api/container/audit-compose", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditComposeAtomic },
        { path: "/api/container/harden-plan", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenPlanAtomic },
        { path: "/api/container/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleDf = getSampleDockerfileAudit("root_secret_bake_dockerfile");
  const sampleCmp = getSampleComposeAudit("docker_sock_privileged_compose");
  const sampleHarden = getSampleHardenPlan("root_secret_bake_dockerfile");
  const sampleFixtures = generateContainerFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic Dockerfile, docker-compose.yml & .dockerignore supply-chain, layer-secret & container-escape firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/dockerfile, /api/sample/compose, /api/sample/harden-plan, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 DockerGuard Container Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/dockerfile": {
        get: {
          operationId: "getSampleDockerfileAudit",
          summary: "Calibrated offline Dockerfile security audit sample",
          security: [],
          responses: {
            "200": { description: "Sample Dockerfile audit JSON", content: { "application/json": { example: sampleDf } } },
          },
        },
      },
      "/api/sample/compose": {
        get: {
          operationId: "getSampleComposeAudit",
          summary: "Calibrated offline docker-compose.yml escape & port-leak sample",
          security: [],
          responses: {
            "200": { description: "Sample Compose audit JSON", content: { "application/json": { example: sampleCmp } } },
          },
        },
      },
      "/api/sample/harden-plan": {
        get: {
          operationId: "getSampleHardenPlan",
          summary: "Calibrated multi-stage non-root Dockerfile & Compose hardening patch sample",
          security: [],
          responses: {
            "200": { description: "Sample harden plan JSON", content: { "application/json": { example: sampleHarden } } },
          },
        },
      },
      "/api/container/audit-dockerfile": {
        post: {
          operationId: "auditDockerfile",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit a Dockerfile & .dockerignore",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    dockerfile: { type: "string", description: "Raw Dockerfile content" },
                    dockerignore: { type: "string", description: "Optional .dockerignore content" },
                    repo: { type: "string", description: "Optional public GitHub owner/repo" },
                    filename: { type: "string", default: "Dockerfile" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  dockerfile: "FROM node:20\nARG OPENAI_API_KEY=sk-demo\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
                  filename: "Dockerfile",
                },
              },
            },
          },
          responses: {
            "200": { description: "Dockerfile audit JSON", content: { "application/json": { example: sampleDf } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/container/audit-compose": {
        post: {
          operationId: "auditDockerCompose",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit a docker-compose.yml",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    compose: { type: "string", description: "Raw docker-compose.yml YAML content" },
                    filename: { type: "string", default: "docker-compose.yml" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  compose: "services:\n  app:\n    image: node:20\n    privileged: true\n",
                  filename: "docker-compose.yml",
                },
              },
            },
          },
          responses: {
            "200": { description: "Compose audit JSON", content: { "application/json": { example: sampleCmp } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/container/harden-plan": {
        post: {
          operationId: "generateContainerHardenPlan",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to emit hardened multi-stage Dockerfile & Compose overlay",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    dockerfile: { type: "string" },
                    compose: { type: "string" },
                    dockerignore: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  dockerfile: "FROM node:20\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
                },
              },
            },
          },
          responses: {
            "200": { description: "Hardened container patch plan JSON", content: { "application/json": { example: sampleHarden } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/container/fixtures": {
        get: {
          operationId: "getContainerFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 container security chaos fixtures",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          parameters: [{ name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } }],
          responses: {
            "200": { description: "Container security fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    `> Deterministic sub-5ms Dockerfile, docker-compose.yml & .dockerignore supply-chain, OCI layer-secret & container-escape firewall via Base USDC x402 ($0.002–$0.003), Remote/Stdio MCP, and $19 self-hosted MIT kit.`,
    "",
    "## Free Discovery & Preview Endpoints",
    `- Health & pricing: ${baseUrl}/api/health`,
    `- Sample Dockerfile audit: ${baseUrl}/api/sample/dockerfile`,
    `- Sample Compose audit: ${baseUrl}/api/sample/compose`,
    `- Sample Harden Plan: ${baseUrl}/api/sample/harden-plan`,
    `- Sample Fixtures: ${baseUrl}/api/sample/fixtures`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- x402 Catalog: ${baseUrl}/.well-known/x402.json`,
    `- MCP Streamable HTTP: ${baseUrl}/mcp`,
    "",
    "## Paid x402 Endpoints (Base Mainnet USDC)",
    `- POST ${baseUrl}/api/container/audit-dockerfile ($0.002 USDC)`,
    `- POST ${baseUrl}/api/container/audit-compose ($0.002 USDC)`,
    `- POST ${baseUrl}/api/container/harden-plan ($0.003 USDC)`,
    `- GET ${baseUrl}/api/container/fixtures ($0.002 USDC)`,
    "",
    "## Guides",
    ...DOCKERGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`),
    "",
    "## Self-Hosted Kit & Bundle",
    `- $19 DockerGuard Container Kit (6 zero-dep files): ${baseUrl}/#kit`,
    `- Sovereign AI All-84-Kit Bundle ($59): ${HUB_URL}`,
    `- Unified Payment Portal: ${PAYMENT_PORTAL}`,
  ].join("\n");
}
