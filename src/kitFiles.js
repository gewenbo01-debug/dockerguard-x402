import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_SRC = fs.readFileSync(path.join(__dirname, "containerEngine.js"), "utf8");

export function buildSampleKitFiles() {
  return [
    {
      name: "README.txt",
      content: [
        "DockerGuard x402 Free Sample Kit",
        "Portal: https://dockerguard.psyverse.fun",
        "Full 6-file MIT Container Hardening Kit ($19 USDC/USDT or PayPal): https://dockerguard.psyverse.fun/#kit",
        "Bundle All 84 Kits ($59): https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
    {
      name: "hardened-dockerfile-sample.txt",
      content: [
        "# Multi-stage digest-pinned non-root Node.js Dockerfile",
        "FROM node:20.18.1-alpine@sha256:c13b26e7e602ef2f1074aef304ce6e9b7dd284c419b35a89fcf3da5e4339cbf6 AS builder",
        "WORKDIR /app",
        "COPY package.json package-lock.json ./",
        "RUN npm ci --omit=dev",
        "COPY src ./src",
        "",
        "FROM node:20.18.1-alpine@sha256:c13b26e7e602ef2f1074aef304ce6e9b7dd284c419b35a89fcf3da5e4339cbf6",
        "WORKDIR /app",
        "RUN addgroup -g 10001 -S app && adduser -u 10001 -S app -G app",
        "COPY --from=builder --chown=10001:10001 /app /app",
        "USER 10001:10001",
        "HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3000/api/health || exit 1",
        'CMD ["node", "src/server.js"]',
      ].join("\n"),
    },
  ];
}

export function buildDockerGuardKitFiles() {
  return [
    {
      name: "dockerguard-engine.mjs",
      content: ENGINE_SRC,
    },
    {
      name: "claude-docker-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
// Wire into .claude/settings.json PreToolUse (Write|Edit) to block insecure Dockerfile/Compose writes
import path from "node:path";
import { auditCompose, auditDockerfile } from "./dockerguard-engine.mjs";

let raw = "";
for await (const c of process.stdin) raw += c;
const payload = JSON.parse(raw || "{}");
const filePath = payload?.tool_input?.file_path || "";
const content = payload?.tool_input?.content || payload?.tool_input?.new_string || "";
const base = path.basename(filePath).toLowerCase();

let audit = null;
if (base === "dockerfile" || base.startsWith("dockerfile.")) {
  audit = auditDockerfile({ dockerfile: content, filename: filePath });
} else if (base === "docker-compose.yml" || base === "docker-compose.yaml" || base === "compose.yml" || base === "compose.yaml") {
  audit = auditCompose({ compose: content, filename: filePath });
}

if (audit && audit.verdict === "BLOCK") {
  console.error(JSON.stringify({ decision: "block", reason: \`DockerGuard blocked \${filePath}: \${audit.findings.map((f) => f.ruleId + ":" + f.title).join("; ")}\` }));
  process.exit(2);
}
`,
    },
    {
      name: "dockerguard-cli.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { auditCompose, auditDockerfile } from "./dockerguard-engine.mjs";

const dir = process.argv[2] || ".";
const ignorePath = path.join(dir, ".dockerignore");
const dockerignore = fs.existsSync(ignorePath) ? fs.readFileSync(ignorePath, "utf8") : "";
let blocked = false;

for (const name of fs.readdirSync(dir)) {
  const low = name.toLowerCase();
  const full = path.join(dir, name);
  if (low === "dockerfile" || low.startsWith("dockerfile.")) {
    const res = auditDockerfile({ dockerfile: fs.readFileSync(full, "utf8"), dockerignore, filename: full });
    console.log(JSON.stringify(res, null, 2));
    if (res.verdict === "BLOCK") blocked = true;
  } else if (["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"].includes(low)) {
    const res = auditCompose({ compose: fs.readFileSync(full, "utf8"), filename: full });
    console.log(JSON.stringify(res, null, 2));
    if (res.verdict === "BLOCK") blocked = true;
  }
}
if (blocked) process.exit(1);
`,
    },
    {
      name: "github-workflow-dockerguard.yml",
      content: `name: DockerGuard Container Firewall
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  dockerguard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
        with:
          persist-credentials: false
      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2
        with:
          node-version: 20
      - run: node ./dockerguard-cli.mjs .
`,
    },
    {
      name: "hardened-templates.txt",
      content: [
        "# 1) Strict .dockerignore",
        ".git\n.gitignore\n.env\n.env.*\n*.pem\n*.key\n.ssh\nnode_modules\n",
        "# 2) Hardened docker-compose.yml service baseline",
        "services:\n  app:\n    read_only: true\n    tmpfs:\n      - /tmp:noexec,nosuid,size=64m\n    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n    ports:\n      - \"127.0.0.1:3000:3000\"\n",
      ].join("\n"),
    },
    {
      name: "README.md",
      content: [
        "# DockerGuard Container Hardening Kit v1.0 (MIT)",
        "",
        "Zero-dependency Dockerfile & docker-compose.yml firewall + Claude Code PreToolUse hook.",
        "Portal: https://dockerguard.psyverse.fun",
        "Bundle: https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
  ];
}
