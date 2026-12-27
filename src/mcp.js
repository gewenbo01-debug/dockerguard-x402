import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditCompose,
  auditDockerfile,
  generateContainerFixtures,
  generateContainerHardenPlan,
  getSampleComposeAudit,
  getSampleDockerfileAudit,
  getSampleHardenPlan,
  validateContainerInput,
} from "./containerEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_dockerfile",
    description:
      "Deterministic pre-build Dockerfile firewall: detects missing non-root USER, ENV/ARG layer-baked secrets, unpinned :latest images, curl|sh installers, COPY . . without .dockerignore, and bloated apt/npm layers.",
    annotations: {
      title: "Dockerfile Security & Layer-Secret Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        dockerfile: { type: "string", maxLength: 131072, description: "Raw Dockerfile content" },
        dockerignore: { type: "string", maxLength: 32768, description: "Optional .dockerignore content" },
        filename: { type: "string", description: "Optional path label (default Dockerfile)" },
        sample: { type: "boolean", description: "Return calibrated root + secret-bake sample audit" },
      },
    },
  },
  {
    name: "audit_docker_compose",
    description:
      "Deterministic docker-compose.yml firewall: detects privileged: true, /var/run/docker.sock mounts, host pid/network/ipc namespaces, SYS_ADMIN capabilities, 0.0.0.0 DB port leaks bypassing UFW, and missing cap_drop: [ALL].",
    annotations: {
      title: "Docker Compose Escape & Port-Exposure Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        compose: { type: "string", maxLength: 131072, description: "Raw docker-compose.yml content" },
        filename: { type: "string", description: "Optional path label (default docker-compose.yml)" },
        sample: { type: "boolean", description: "Return calibrated docker.sock escape sample audit" },
      },
    },
  },
  {
    name: "generate_container_harden_plan",
    description:
      "Audit Dockerfile and Compose inputs and generate deterministic multi-stage non-root Dockerfile, strict .dockerignore, and cap_drop: [ALL] Compose hardening patches.",
    annotations: {
      title: "Container Multi-Stage & Non-Root Harden Planner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        dockerfile: { type: "string", maxLength: 131072, description: "Raw Dockerfile content" },
        compose: { type: "string", maxLength: 131072, description: "Optional docker-compose.yml content" },
        dockerignore: { type: "string", maxLength: 32768, description: "Optional .dockerignore content" },
        filename: { type: "string", description: "Optional path label" },
        sample: { type: "boolean", description: "Return calibrated hardening plan sample" },
      },
    },
  },
  {
    name: "get_dockerguard_health",
    description: "Check DockerGuard x402 service health, Base USDC treasury address, and deterministic container rule engine status.",
    annotations: {
      title: "DockerGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_dockerguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_dockerfile") {
      const dockerfile = args.dockerfile;
      if (!args.sample && !dockerfile) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'dockerfile' string or set sample: true" }],
        });
      }
      if (dockerfile) {
        const err = validateContainerInput({ dockerfile });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/container/audit-dockerfile",
        amountAtomic: PRICING.auditDockerfileAtomic,
        description: "Dockerfile security & OCI layer-secret audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !dockerfile
            ? getSampleDockerfileAudit("root_secret_bake_dockerfile")
            : auditDockerfile({
                dockerfile,
                dockerignore: args.dockerignore ?? "",
                filename: args.filename || "Dockerfile",
              }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_docker_compose") {
      const compose = args.compose;
      if (!args.sample && !compose) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'compose' string or set sample: true" }],
        });
      }
      if (compose) {
        const err = validateContainerInput({ compose });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/container/audit-compose",
        amountAtomic: PRICING.auditComposeAtomic,
        description: "Docker Compose escape & port-exposure audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !compose
            ? getSampleComposeAudit("docker_sock_privileged_compose")
            : auditCompose({ compose, filename: args.filename || "docker-compose.yml" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "generate_container_harden_plan") {
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/container/harden-plan",
        amountAtomic: PRICING.hardenPlanAtomic,
        description: "Container multi-stage non-root hardening plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || (!args.dockerfile && !args.compose)
            ? getSampleHardenPlan("root_secret_bake_dockerfile")
            : generateContainerHardenPlan({
                dockerfile: args.dockerfile || null,
                compose: args.compose || null,
                dockerignore: args.dockerignore ?? "",
                filename: args.filename || "Dockerfile",
              }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Unsupported method: ${method}`);
}
