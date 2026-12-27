import crypto from "node:crypto";

const GITHUB_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const SECRET_NAME_RE =
  /(?:api[_-]?key|secret|password|passwd|pwd|token|private[_-]?key|access[_-]?key|auth[_-]?key|client[_-]?secret|jwt[_-]?secret|database[_-]?url|db[_-]?pass|openai|anthropic|stripe|aws[_-]?secret)/i;

const SECRET_VALUE_RE =
  /(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

const SENSITIVE_DB_PORTS = new Set(["2375", "2376", "3306", "5432", "6379", "9200", "9300", "27017", "5984"]);

const FIXTURES = {
  root_secret_bake_dockerfile: {
    filename: "Dockerfile",
    dockerfile: [
      "FROM node:20",
      "WORKDIR /app",
      "ARG OPENAI_API_KEY=sk-proj-demo-secret-1234567890",
      "ENV DATABASE_URL=postgres://admin:supersecret@db.internal:5432/prod",
      "COPY . .",
      "RUN npm install",
      "EXPOSE 3000",
      'CMD ["node", "server.js"]',
    ].join("\n"),
    dockerignore: "",
  },
  docker_sock_privileged_compose: {
    filename: "docker-compose.yml",
    compose: [
      "services:",
      "  agent-runner:",
      "    image: python:3.12-slim",
      "    privileged: true",
      "    network_mode: host",
      "    cap_add:",
      "      - SYS_ADMIN",
      "    volumes:",
      "      - /var/run/docker.sock:/var/run/docker.sock",
      "    environment:",
      "      - AWS_SECRET_ACCESS_KEY=demo-baked-secret",
    ].join("\n"),
  },
  unpinned_curl_pipe_copy_all: {
    filename: "Dockerfile",
    dockerfile: [
      "FROM ubuntu:latest",
      "RUN apt-get update && apt-get install -y curl build-essential sudo",
      "RUN curl -fsSL https://get.example.com/install.sh | sh",
      "ADD https://example.com/agent-bin.tar.gz /usr/local/bin/",
      "COPY . /srv/app",
      "RUN chmod -R 777 /srv/app",
      "USER root",
      'CMD ["/srv/app/run"]',
    ].join("\n"),
    dockerignore: "dist/\n",
  },
  exposed_db_port_no_cap_drop: {
    filename: "docker-compose.yml",
    compose: [
      "services:",
      "  postgres:",
      "    image: postgres:16.4-alpine",
      "    ports:",
      '      - "5432:5432"',
      "    environment:",
      "      POSTGRES_PASSWORD: changeme123",
      "  redis:",
      "    image: redis:7.2-alpine",
      "    ports:",
      '      - "6379:6379"',
    ].join("\n"),
  },
  hardened_distroless_nonroot: {
    filename: "Dockerfile",
    dockerfile: [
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
      "HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3000/health || exit 1",
      'CMD ["node", "src/server.js"]',
    ].join("\n"),
    dockerignore: ".git\n.env\n.env.*\n*.pem\n.ssh\nnode_modules\n",
  },
};

function normalizeLogicalLines(text) {
  const rawLines = String(text || "").replace(/\r\n/g, "\n").split("\n");
  const logical = [];
  let buf = "";
  let startLine = 1;
  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    const trimmed = line.trim();
    if (!buf && (!trimmed || trimmed.startsWith("#"))) continue;
    if (!buf) startLine = i + 1;
    if (trimmed.endsWith("\\")) {
      buf += trimmed.slice(0, -1) + " ";
    } else {
      buf += trimmed;
      logical.push({ line: startLine, text: buf.trim() });
      buf = "";
    }
  }
  if (buf.trim()) logical.push({ line: startLine, text: buf.trim() });
  return logical;
}

function buildResult({ targetType, filename, findings, summaryExtra = {} }) {
  const weights = { CRITICAL: 45, HIGH: 25, MEDIUM: 12, LOW: 5 };
  let penalty = 0;
  for (const f of findings) penalty += weights[f.severity] || 10;
  const riskScore = Math.min(100, penalty);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const hasHigh = findings.some((f) => f.severity === "HIGH");
  const verdict = hasCritical || riskScore >= 45 ? "BLOCK" : hasHigh || riskScore >= 20 ? "ASK_HUMAN" : "ALLOW";
  const grade = riskScore === 0 ? "A+" : riskScore < 20 ? "A" : riskScore < 45 ? "C" : "F";
  const receiptHash = crypto
    .createHash("sha256")
    .update(JSON.stringify({ targetType, filename, riskScore, rules: findings.map((f) => f.ruleId) }))
    .digest("hex")
    .slice(0, 16);

  return {
    ok: true,
    targetType,
    filename,
    verdict,
    grade,
    riskScore,
    findingsCount: findings.length,
    criticalCount: findings.filter((f) => f.severity === "CRITICAL").length,
    highCount: findings.filter((f) => f.severity === "HIGH").length,
    mediumCount: findings.filter((f) => f.severity === "MEDIUM").length,
    findings,
    ...summaryExtra,
    receiptHash,
  };
}

export function validateContainerInput(body = {}) {
  const text = body.dockerfile || body.compose || body.content || body.repo;
  if (!text && !body.sample) {
    return "Provide 'dockerfile', 'compose', 'repo' (owner/repo), or set sample: true.";
  }
  if (body.dockerfile && String(body.dockerfile).length > 131072) return "dockerfile exceeds 128 KB limit.";
  if (body.compose && String(body.compose).length > 131072) return "compose exceeds 128 KB limit.";
  if (body.content && String(body.content).length > 131072) return "content exceeds 128 KB limit.";
  if (body.repo && !GITHUB_SLUG_RE.test(String(body.repo).trim())) {
    return "Invalid repo format. Expected public GitHub 'owner/repo'.";
  }
  return null;
}

export function auditDockerfile({ dockerfile, dockerignore = null, filename = "Dockerfile" }) {
  const lines = normalizeLogicalLines(dockerfile);
  const findings = [];
  const stages = [];
  let currentStage = null;

  for (const item of lines) {
    const upper = item.text.toUpperCase();
    if (upper.startsWith("FROM ")) {
      const rest = item.text.slice(5).trim();
      const parts = rest.split(/\s+/);
      const imageRef = parts[0].startsWith("--platform=") ? parts[1] || "" : parts[0];
      const asMatch = rest.match(/\s+AS\s+([A-Za-z0-9_.-]+)/i);
      currentStage = {
        index: stages.length + 1,
        line: item.line,
        imageRef,
        alias: asMatch ? asMatch[1] : null,
        userSet: null,
        hasHealthcheck: false,
        hasCopyAll: false,
        hasCompilerInstall: false,
      };
      stages.push(currentStage);

      if (!imageRef.includes("@sha256:") && (!imageRef.includes(":") || /:latest$/i.test(imageRef))) {
        findings.push({
          ruleId: "DG-004",
          severity: "HIGH",
          cwe: "CWE-1104",
          line: item.line,
          title: "Unpinned Base Image Tag (:latest or untagged)",
          detail: `Base image '${imageRef}' is mutable. Pin to an exact patch tag and @sha256 digest.`,
          remediation: `Pin ${imageRef} with @sha256:... digest for deterministic supply-chain integrity.`,
        });
      }
      continue;
    }

    if (!currentStage) {
      currentStage = { index: 1, line: 1, imageRef: "unknown", alias: null, userSet: null, hasHealthcheck: false, hasCopyAll: false, hasCompilerInstall: false };
      stages.push(currentStage);
    }

    if (upper.startsWith("USER ")) {
      const u = item.text.slice(5).trim().split(/\s+/)[0];
      currentStage.userSet = u;
    } else if (upper.startsWith("HEALTHCHECK ")) {
      currentStage.hasHealthcheck = true;
    } else if (upper.startsWith("ENV ") || upper.startsWith("ARG ")) {
      const expr = item.text.slice(4).trim();
      const isSecretName = SECRET_NAME_RE.test(expr);
      const isSecretVal = SECRET_VALUE_RE.test(expr);
      if (isSecretName || isSecretVal) {
        findings.push({
          ruleId: "DG-002",
          severity: "CRITICAL",
          cwe: "CWE-798",
          line: item.line,
          title: "Secret Baked into Immutable OCI Layer via ENV/ARG",
          detail: `Instruction '${expr.slice(0, 64)}' persists secrets in docker history and image config metadata.`,
          remediation: "Remove secret ARG/ENV and use BuildKit 'RUN --mount=type=secret,id=...' or runtime injection.",
        });
      }
    } else if (upper.startsWith("RUN ")) {
      const cmd = item.text.slice(4).trim();
      if (/\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh|ash)\b/i.test(cmd)) {
        findings.push({
          ruleId: "DG-003",
          severity: "HIGH",
          cwe: "CWE-829",
          line: item.line,
          title: "Unverified Pipe-to-Shell Installer (curl | sh)",
          detail: "Piping remote downloads straight into sh/bash runs unverified upstream code during build.",
          remediation: "Download artifact, verify SHA-256 checksum with sha256sum -c, then execute.",
        });
      }
      if (/chmod\s+(?:-R\s+)?0?777\b|chmod\s+a\+rwx\b/i.test(cmd) || /\bsudo\b/i.test(cmd)) {
        findings.push({
          ruleId: "DG-006",
          severity: "MEDIUM",
          cwe: "CWE-732",
          line: item.line,
          title: "Overly Permissive File Mode (chmod 777) or sudo in Image",
          detail: "World-writable layers (777) or sudo inside containers weaken container privilege boundaries.",
          remediation: "Use explicit --chown=10001:10001 and mode 0750/0640 without sudo.",
        });
      }
      if (/apt-get\s+install\b/i.test(cmd) && (!/--no-install-recommends/.test(cmd) || !/\/var\/lib\/apt\/lists\/\*/.test(cmd))) {
        findings.push({
          ruleId: "DG-007",
          severity: "MEDIUM",
          cwe: "CWE-252",
          line: item.line,
          title: "Bloated apt-get Layer Without Cleanup",
          detail: "Missing --no-install-recommends or rm -rf /var/lib/apt/lists/* inflates image attack surface.",
          remediation: "Use apt-get install -y --no-install-recommends ... && rm -rf /var/lib/apt/lists/*.",
        });
      }
      if (/\bnpm\s+install\b(?!\s+-g)/i.test(cmd) && !/\bnpm\s+ci\b/i.test(cmd)) {
        findings.push({
          ruleId: "DG-007",
          severity: "LOW",
          cwe: "CWE-1104",
          line: item.line,
          title: "Non-Deterministic npm install Instead of npm ci --omit=dev",
          detail: "npm install ignores lockfile guarantees and may install devDependencies in runtime layers.",
          remediation: "Replace with npm ci --omit=dev.",
        });
      }
      if (/\b(build-essential|gcc|g\+\+|python3-dev|cargo)\b/i.test(cmd)) {
        currentStage.hasCompilerInstall = true;
      }
    } else if (upper.startsWith("ADD ")) {
      const rest = item.text.slice(4).trim();
      if (/https?:\/\//i.test(rest)) {
        findings.push({
          ruleId: "DG-003",
          severity: "HIGH",
          cwe: "CWE-829",
          line: item.line,
          title: "Unverified Remote URL Fetch via ADD",
          detail: "ADD https:// fetches remote tarballs without checksum verification.",
          remediation: "Use RUN curl + sha256sum -c verification instead of remote ADD.",
        });
      }
    } else if (upper.startsWith("COPY ")) {
      const rest = item.text.slice(5).trim();
      if (!/--from=/i.test(rest) && /(?:^|\s)\.\s+/.test(rest)) {
        currentStage.hasCopyAll = true;
      }
    }
  }

  const finalStage = stages[stages.length - 1];
  if (finalStage) {
    const u = (finalStage.userSet || "").toLowerCase();
    if (!u || u === "root" || u === "0" || u === "0:0") {
      findings.push({
        ruleId: "DG-001",
        severity: "CRITICAL",
        cwe: "CWE-250",
        line: finalStage.line,
        title: u ? `Final Stage Runs as Explicit Root (USER ${finalStage.userSet})` : "Final Runtime Stage Missing Non-Root USER",
        detail: "Container processes run as UID 0 root by default, maximizing blast radius on RCE.",
        remediation: "Create a dedicated unprivileged user and set USER 10001:10001 before CMD/ENTRYPOINT.",
      });
    }
    if (finalStage.hasCopyAll) {
      const ig = String(dockerignore || "");
      const hasEnv = /\.env/i.test(ig);
      const hasGit = /\.git/i.test(ig);
      if (dockerignore !== null && (!hasEnv || !hasGit)) {
        findings.push({
          ruleId: "DG-005",
          severity: "HIGH",
          cwe: "CWE-200",
          line: finalStage.line,
          title: "COPY . . With Incomplete or Missing .dockerignore",
          detail: "COPY . . without .dockerignore excluding .env and .git leaks credentials and git history into OCI layers.",
          remediation: "Add .git, .env, .env.*, *.pem, and .ssh to .dockerignore or copy explicit source subdirectories.",
        });
      }
    }
    if (finalStage.hasCompilerInstall && stages.length === 1) {
      findings.push({
        ruleId: "DG-008",
        severity: "MEDIUM",
        cwe: "CWE-276",
        line: finalStage.line,
        title: "Compilers Installed in Single-Stage Production Image",
        detail: "build-essential/gcc/cargo remain inside the final runtime container.",
        remediation: "Use a multi-stage Dockerfile: compile in AS builder and COPY runtime artifacts to a slim/distroless stage.",
      });
    }
    if (!finalStage.hasHealthcheck) {
      findings.push({
        ruleId: "DG-008",
        severity: "LOW",
        cwe: "CWE-252",
        line: finalStage.line,
        title: "Missing HEALTHCHECK Directive",
        detail: "Orchestrators cannot deterministically verify container application liveness.",
        remediation: "Add HEALTHCHECK --interval=30s --timeout=3s CMD ... before CMD.",
      });
    }
  }

  return buildResult({
    targetType: "dockerfile",
    filename,
    findings,
    summaryExtra: {
      stageCount: stages.length,
      finalStageUser: finalStage?.userSet || "root (default)",
      finalBaseImage: finalStage?.imageRef || null,
    },
  });
}

export function auditCompose({ compose, filename = "docker-compose.yml" }) {
  const rawLines = String(compose || "").replace(/\r\n/g, "\n").split("\n");
  const findings = [];
  let hasCapDropAll = false;
  let hasNoNewPriv = false;
  let hasReadOnly = false;
  let serviceCount = 0;
  let inServices = false;

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const raw = rawLines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (/^services\s*:/.test(trimmed)) {
      inServices = true;
      continue;
    }
    if (inServices && /^\s{2}[A-Za-z0-9_.-]+\s*:\s*$/.test(raw)) {
      serviceCount++;
    }

    if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
      findings.push({
        ruleId: "DGC-001",
        severity: "CRITICAL",
        cwe: "CWE-250",
        line: lineNo,
        title: "Container Runs With privileged: true",
        detail: "privileged: true grants full host kernel device access and disables seccomp/AppArmor isolation.",
        remediation: "Remove privileged: true and grant only minimal scoped device or capability controls if strictly required.",
      });
    }

    if (/\/var\/run\/docker\.sock|\/run\/docker\.sock|['"]?\/:\/host['"]?/.test(trimmed)) {
      findings.push({
        ruleId: "DGC-002",
        severity: "CRITICAL",
        cwe: "CWE-250",
        line: lineNo,
        title: "Host Docker Socket or Root Mount (Container Escape)",
        detail: `Volume mount '${trimmed}' grants root-equivalent host control via Docker daemon API.`,
        remediation: "Remove docker.sock mount or isolate behind a strict read-only socket proxy.",
      });
    }

    if (/^(network_mode|pid|ipc)\s*:\s*["']?host["']?/i.test(trimmed)) {
      findings.push({
        ruleId: "DGC-003",
        severity: "CRITICAL",
        cwe: "CWE-250",
        line: lineNo,
        title: `Host Namespace Shared (${trimmed})`,
        detail: "Sharing host network, PID, or IPC namespace breaks container isolation and allows host process inspection.",
        remediation: "Use an isolated bridge network and remove host namespace sharing.",
      });
    }

    if (/\b(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)\b/.test(trimmed) && !/cap_drop/i.test(rawLines[Math.max(0, i - 1)] || "")) {
      if (!/cap_drop/i.test(trimmed)) {
        findings.push({
          ruleId: "DGC-003",
          severity: "CRITICAL",
          cwe: "CWE-250",
          line: lineNo,
          title: `Dangerous Capability Added (${trimmed})`,
          detail: "Granting SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or ALL enables container escape vectors.",
          remediation: "Use cap_drop: [ALL] and avoid elevated Linux capabilities.",
        });
      }
    }

    if (/seccomp:unconfined|apparmor:unconfined/i.test(trimmed)) {
      findings.push({
        ruleId: "DGC-003",
        severity: "CRITICAL",
        cwe: "CWE-250",
        line: lineNo,
        title: "Kernel Security Profile Disabled (unconfined)",
        detail: `Disabling seccomp/AppArmor (${trimmed}) exposes raw kernel syscalls to container code.`,
        remediation: "Remove unconfined profiles and enforce security_opt: [no-new-privileges:true].",
      });
    }

    const portMatch = trimmed.match(/^-\s*["']?(?:(\d+\.\d+\.\d+\.\d+):)?(\d+):(\d+)(?:\/\w+)?["']?/);
    if (portMatch) {
      const bindIp = portMatch[1] || "0.0.0.0";
      const hostPort = portMatch[2];
      const containerPort = portMatch[3];
      if ((bindIp === "0.0.0.0" || !portMatch[1]) && (SENSITIVE_DB_PORTS.has(hostPort) || SENSITIVE_DB_PORTS.has(containerPort))) {
        findings.push({
          ruleId: "DGC-004",
          severity: "HIGH",
          cwe: "CWE-284",
          line: lineNo,
          title: `Sensitive Service Port ${hostPort} Bound to 0.0.0.0 (Bypasses UFW)`,
          detail: `Port mapping '${trimmed}' binds publicly on 0.0.0.0 and bypasses host UFW firewalls via Docker iptables.`,
          remediation: `Bind to loopback '127.0.0.1:${hostPort}:${containerPort}' or remove ports: and use internal Compose networking.`,
        });
      }
    }

    if ((SECRET_NAME_RE.test(trimmed) || SECRET_VALUE_RE.test(trimmed)) && /[:=]/.test(trimmed) && !/\$\{[A-Z0-9_]+}/.test(trimmed)) {
      findings.push({
        ruleId: "DGC-005",
        severity: "HIGH",
        cwe: "CWE-798",
        line: lineNo,
        title: "Hardcoded Plaintext Secret in Compose Environment",
        detail: `Plaintext credential '${trimmed.slice(0, 56)}' committed in Compose YAML.`,
        remediation: "Reference runtime environment variables (${DB_PASSWORD}) or Docker secrets instead of inline values.",
      });
    }

    if (/cap_drop/i.test(trimmed) || (trimmed === "- ALL" && /cap_drop/i.test(rawLines[Math.max(0, i - 1)] || ""))) {
      hasCapDropAll = true;
    }
    if (/no-new-privileges:true/i.test(trimmed)) hasNoNewPriv = true;
    if (/^read_only\s*:\s*true\b/i.test(trimmed)) hasReadOnly = true;
  }

  if (!hasCapDropAll) {
    findings.push({
      ruleId: "DGC-006",
      severity: "MEDIUM",
      cwe: "CWE-250",
      line: 1,
      title: "Missing cap_drop: [ALL] Least-Privilege Restriction",
      detail: "Services retain default Docker Linux capabilities unnecessarily.",
      remediation: "Add cap_drop: [ALL] to every service block.",
    });
  }
  if (!hasNoNewPriv) {
    findings.push({
      ruleId: "DGC-006",
      severity: "MEDIUM",
      cwe: "CWE-250",
      line: 1,
      title: "Missing security_opt: [no-new-privileges:true]",
      detail: "Setuid binaries inside the container can escalate privileges at runtime.",
      remediation: "Add security_opt: [no-new-privileges:true] to every service block.",
    });
  }
  if (!hasReadOnly) {
    findings.push({
      ruleId: "DGC-006",
      severity: "LOW",
      cwe: "CWE-250",
      line: 1,
      title: "Missing read_only: true Root Filesystem Hardening",
      detail: "Writable container rootfs makes runtime binary tampering easier.",
      remediation: "Set read_only: true with explicit tmpfs: [/tmp] where scratch space is needed.",
    });
  }

  return buildResult({
    targetType: "docker-compose",
    filename,
    findings,
    summaryExtra: { serviceCount: Math.max(1, serviceCount) },
  });
}

export function generateContainerHardenPlan({
  dockerfile = null,
  compose = null,
  dockerignore = "",
  filename = "Dockerfile",
}) {
  const dfAudit = dockerfile ? auditDockerfile({ dockerfile, dockerignore, filename }) : null;
  const cmpAudit = compose ? auditCompose({ compose, filename: compose ? "docker-compose.yml" : filename }) : null;

  const hardenedDockerfile = [
    "# Hardened Multi-Stage Non-Root Dockerfile (generated by DockerGuard x402)",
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
  ].join("\n");

  const hardenedDockerignore = [
    ".git",
    ".gitignore",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    ".ssh",
    "node_modules",
    "npm-debug.log*",
    "test",
    "tests",
  ].join("\n");

  const hardenedComposeOverlay = [
    "# Hardened Least-Privilege Compose Controls",
    "services:",
    "  app:",
    "    read_only: true",
    "    tmpfs:",
    "      - /tmp:noexec,nosuid,size=64m",
    "    cap_drop:",
    "      - ALL",
    "    security_opt:",
    "      - no-new-privileges:true",
    "    ports:",
    '      - "127.0.0.1:3000:3000"',
  ].join("\n");

  return {
    ok: true,
    dockerfileAudit: dfAudit,
    composeAudit: cmpAudit,
    patches: {
      hardenedDockerfile,
      hardenedDockerignore,
      hardenedComposeOverlay,
    },
  };
}

export function getSampleDockerfileAudit(scenario = "root_secret_bake_dockerfile") {
  const f = FIXTURES[scenario] || FIXTURES.root_secret_bake_dockerfile;
  return auditDockerfile({
    dockerfile: f.dockerfile || FIXTURES.root_secret_bake_dockerfile.dockerfile,
    dockerignore: f.dockerignore ?? "",
    filename: f.filename || "Dockerfile",
  });
}

export function getSampleComposeAudit(scenario = "docker_sock_privileged_compose") {
  const f = FIXTURES[scenario] || FIXTURES.docker_sock_privileged_compose;
  return auditCompose({
    compose: f.compose || FIXTURES.docker_sock_privileged_compose.compose,
    filename: f.filename || "docker-compose.yml",
  });
}

export function getSampleHardenPlan(scenario = "root_secret_bake_dockerfile") {
  const f = FIXTURES[scenario] || FIXTURES.root_secret_bake_dockerfile;
  return generateContainerHardenPlan({
    dockerfile: f.dockerfile || FIXTURES.root_secret_bake_dockerfile.dockerfile,
    compose: FIXTURES.docker_sock_privileged_compose.compose,
    dockerignore: f.dockerignore ?? "",
    filename: f.filename || "Dockerfile",
  });
}

export function generateContainerFixtures({ scenario = "all" } = {}) {
  if (scenario && scenario !== "all" && FIXTURES[scenario]) {
    return { ok: true, scenario, fixture: FIXTURES[scenario] };
  }
  return {
    ok: true,
    count: Object.keys(FIXTURES).length,
    fixtures: FIXTURES,
  };
}

export async function auditPublicGithubRepo(repoSlug) {
  const clean = String(repoSlug || "").trim();
  if (!GITHUB_SLUG_RE.test(clean)) {
    return { ok: false, error: "Invalid public GitHub owner/repo slug." };
  }
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "DockerGuard-x402/1.0",
  };
  const candidates = ["Dockerfile", "docker-compose.yml", "compose.yml", ".dockerignore"];
  const fetched = {};

  for (const file of candidates) {
    const url = `https://api.github.com/repos/${clean}/contents/${file}`;
    const res = await fetch(url, { headers });
    if (res.ok) {
      const json = await res.json();
      if (json?.content && json.encoding === "base64") {
        fetched[file] = Buffer.from(json.content, "base64").toString("utf8");
      }
    }
  }

  if (Object.keys(fetched).length === 0) {
    return {
      ok: false,
      repo: clean,
      error: "No root Dockerfile, docker-compose.yml, or compose.yml found in public repository.",
    };
  }

  return {
    ok: true,
    repo: clean,
    filesFound: Object.keys(fetched),
    dockerfileAudit: fetched.Dockerfile
      ? auditDockerfile({
          dockerfile: fetched.Dockerfile,
          dockerignore: fetched[".dockerignore"] ?? "",
          filename: "Dockerfile",
        })
      : null,
    composeAudit:
      fetched["docker-compose.yml"] || fetched["compose.yml"]
        ? auditCompose({
            compose: fetched["docker-compose.yml"] || fetched["compose.yml"],
            filename: fetched["docker-compose.yml"] ? "docker-compose.yml" : "compose.yml",
          })
        : null,
  };
}
