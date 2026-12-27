export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/dockerguard-x402";
export const SERVICE_NAME = "DockerGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://dockerguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/dockerguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/dockerguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/dockerguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "dockerguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditDockerfileUsd: 0.002,
  auditDockerfileAtomic: "2000",
  auditComposeUsd: 0.002,
  auditComposeAtomic: "2000",
  hardenPlanUsd: 0.003,
  hardenPlanAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: {
      USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "dockerfile", scenario: "root_secret_bake_dockerfile", label: "Root User + ENV Secret Bake + COPY . . Leak (BLOCK)" },
  { mode: "compose", scenario: "docker_sock_privileged_compose", label: "docker.sock Mount + privileged: true Escape (BLOCK)" },
  { mode: "dockerfile", scenario: "unpinned_curl_pipe_copy_all", label: "FROM :latest + curl | sh Supply-Chain Risk (BLOCK)" },
  { mode: "compose", scenario: "exposed_db_port_no_cap_drop", label: "0.0.0.0:5432 DB Exposure + Missing cap_drop (ASK_HUMAN)" },
  { mode: "dockerfile", scenario: "hardened_distroless_nonroot", label: "Hardened Multi-Stage Digest-Pinned Non-Root (ALLOW)" },
  { mode: "harden", scenario: "root_secret_bake_dockerfile", label: "Generate Multi-Stage Non-Root Harden Plan" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 Container Security Chaos Fixtures" },
];

export const DOCKERGUARD_GUIDES = [
  {
    slug: "dockerfile-root-and-layer-secret-leaks",
    title: "Stop Dockerfile Root Execution & Immutable ENV/ARG Secret Baking",
    description:
      "Deterministic sub-5ms scanner catching missing non-root USER directives and ENV/ARG secret baking preserved forever in OCI docker history.",
    summary:
      "AI coding assistants routinely emit single-stage Dockerfiles that pass docker build cleanly while running Node or Python as UID 0 root and baking API keys via ENV or ARG into readable image layers.",
    competitor: "docker build exit codes or manual layer inspection",
    competitorRule:
      "docker build returns exit code 0 even when ENV OPENAI_API_KEY is baked into OCI layers and containers run as root UID 0.",
    pitfalls: [
      "Setting ENV or ARG with API keys, tokens, or database passwords leaves credentials readable in docker history and registry manifests even after RUN unset or rm.",
      "Omitting a non-root USER directive runs application processes as root UID 0 inside the container, turning any app RCE into privileged file access.",
      "Running COPY . . without a strict .dockerignore pulls local .env, .git, and .ssh files directly into the published container layer.",
    ],
    rows: [
      ["Audit Latency", "< 5 ms deterministic Dockerfile & Compose parser", "15-35 min manual docker history & Compose audit"],
      ["Secret & Escape Coverage", "15 deterministic rules (ENV/ARG secrets, root, docker.sock, 0.0.0.0 DB)", "Syntax build check only"],
      ["Agent Enforcement", "Claude Code PreToolUse hook + Streamable HTTP & stdio MCP", "Post-deploy registry leak cleanup"],
    ],
    takeaways: [
      "Use BuildKit secret mounts (RUN --mount=type=secret) instead of ARG or ENV for build-time tokens.",
      "Create and switch to an unprivileged non-root USER (e.g. USER 10001:10001 or USER node) in the final runtime stage.",
      "Pair every COPY . . with a .dockerignore excluding .env*, .git, *.pem, and local keys.",
    ],
    faqs: [
      {
        q: "Does RUN rm or multi-stage unset remove ENV or ARG secrets from a Dockerfile?",
        a: "No. Every Dockerfile instruction creates an immutable OCI layer or config metadata entry. Secrets passed via ARG or ENV remain visible in docker history and image JSON unless replaced with BuildKit --mount=type=secret.",
      },
      {
        q: "How can AI coding agents validate Dockerfiles before building?",
        a: "Run dockerguard-x402 via npx or wire claude-docker-pretooluse-hook.mjs into .claude/settings.json to block unsafe Dockerfile and docker-compose.yml edits pre-commit.",
      },
    ],
  },
  {
    slug: "docker-compose-socket-mount-and-container-escape",
    title: "Block docker.sock Mounts, privileged: true & Host Namespace Escapes in Compose",
    description:
      "Detect critical container-escape primitives in docker-compose.yml including /var/run/docker.sock mounts, SYS_ADMIN capabilities, and host namespaces.",
    summary:
      "Convenient local dev templates often mount /var/run/docker.sock or set privileged: true and network_mode: host, giving any compromised container full root control over the host daemon.",
    competitor: "docker compose config syntax validation",
    competitorRule:
      "docker compose config validates YAML schema only and passes privileged: true, pid: host, and docker.sock mounts without warning.",
    pitfalls: [
      "Mounting /var/run/docker.sock lets a container spawn a privileged host-mounted container in one HTTP call to the Docker daemon.",
      "Adding SYS_ADMIN or setting security_opt: seccomp:unconfined strips kernel namespace isolation.",
      "Omitting cap_drop: [ALL] and no-new-privileges:true leaves dozens of unnecessary Linux capabilities active in production.",
    ],
    rows: [
      ["Escape Rule Coverage", "privileged, docker.sock, pid/network/ipc host, cap_add, seccomp", "Schema syntax validation only"],
      ["Remediation Output", "Ready-to-paste cap_drop: [ALL] & read_only hardening patch", "None"],
      ["Runtime Overhead", "Zero network, zero daemon, <5ms local CLI or x402 API", "Requires running Docker daemon"],
    ],
    takeaways: [
      "Never mount /var/run/docker.sock into internet-facing or untrusted agent containers.",
      "Always set cap_drop: [ALL], security_opt: [no-new-privileges:true], and read_only: true on production services.",
      "Replace network_mode: host with isolated user-defined Compose bridge networks.",
    ],
    faqs: [
      {
        q: "Why is mounting /var/run/docker.sock equivalent to host root?",
        a: "The Docker socket grants unauthenticated root-equivalent daemon API access; any process inside the container can start a new container mounting the host / filesystem.",
      },
      {
        q: "Can DockerGuard audit both compose.yml and Dockerfile together?",
        a: "Yes. Use --scan-dir via CLI or call POST /api/container/harden-plan to audit both files and generate unified remediation patches.",
      },
    ],
  },
  {
    slug: "docker-compose-exposed-database-ports-0-0-0-0",
    title: "Stop Docker Compose From Bypassing UFW & Exposing Postgres/Redis on 0.0.0.0",
    description:
      "Catch bare port bindings like 5432:5432 and 6379:6379 in docker-compose.yml that bind databases to 0.0.0.0 and bypass host UFW firewall rules.",
    summary:
      "Docker's iptables NAT rules bypass UFW by default, meaning a bare ports: '5432:5432' or '6379:6379' entry in docker-compose.yml immediately exposes your database to the public internet.",
    competitor: "Assuming host UFW firewall blocks container ports",
    competitorRule:
      "UFW INPUT chains do not block Docker DOCKER-USER DNAT rules when ports omit a 127.0.0.1 bind IP.",
    pitfalls: [
      "Publishing 5432:5432, 3306:3306, 6379:6379, or 27017:27017 binds on 0.0.0.0 across every host network interface.",
      "Exposing port 2375 opens unauthenticated plain-HTTP Docker daemon control to public cryptojacking bots.",
      "Hardcoding POSTGRES_PASSWORD or REDIS_PASSWORD in Compose YAML exposes database secrets in git history.",
    ],
    rows: [
      ["Port Exposure Audit", "Detects bare 5432/6379/3306/27017/9200/2375 bindings", "No bind-address check"],
      ["Firewall Bypass Awareness", "Flags missing 127.0.0.1 bind prefix automatically", "Silent public exposure"],
      ["Price & Speed", "< 5 ms deterministic audit ($0.002 Base USDC or MIT kit)", "Discovered via Shodan scan"],
    ],
    takeaways: [
      "Bind internal service ports explicitly to loopback: 127.0.0.1:5432:5432, or omit ports: and use internal networks.",
      "Load database passwords from Docker secrets or runtime .env files excluded from git.",
      "Run DockerGuard in CI to block unpinned 0.0.0.0 database port bindings before merge.",
    ],
    faqs: [
      {
        q: "Why does Docker bypass UFW on Ubuntu servers?",
        a: "Docker inserts PREROUTING/FORWARD iptables rules before UFW's INPUT chain, routing traffic straight to published 0.0.0.0 container ports.",
      },
      {
        q: "How should internal Postgres or Redis services be exposed in Compose?",
        a: "Remove the host ports mapping completely so only containers on the same Compose bridge network reach the port, or bind strictly to 127.0.0.1.",
      },
    ],
  },
  {
    slug: "pin-docker-base-images-sha256-digest",
    title: "Pin Dockerfile FROM Base Images & Block Unverified curl | sh Supply-Chain Attacks",
    description:
      "Audit mutable FROM :latest tags, remote ADD URLs, and unverified curl | sh installers across Dockerfiles with deterministic multi-stage fix plans.",
    summary:
      "Pulling FROM node:latest or piping remote scripts into sh inside RUN breaks deterministic builds and lets upstream tag compromises inject malware into production containers.",
    competitor: "Default :latest or floating major image tags",
    competitorRule:
      "Floating tags like :latest or :20-alpine resolve differently across builds and offer zero digest integrity guarantee.",
    pitfalls: [
      "FROM ubuntu or FROM node:latest silently changes OS libraries and introduces breaking CVEs between builds.",
      "RUN curl -fsSL https://... | sh executes unverified remote payloads directly as root during image build.",
      "Installing build-essential, gcc, or cargo inside a single-stage image bloats attack surface and leaves compilers in production.",
    ],
    rows: [
      ["Digest & Tag Check", "Flags :latest, untagged FROM, and missing @sha256 digests", "Pulls silently"],
      ["Installer Hygiene", "Detects curl|sh, wget|bash, remote ADD, chmod 777", "Uninspected RUN layers"],
      ["Multi-Stage Fix", "Emits hardened builder + non-root runtime Dockerfile", "Manual rewrite"],
    ],
    takeaways: [
      "Pin production FROM images to immutable @sha256:... digests or exact patch tags.",
      "Verify downloaded binaries with sha256sum -c instead of piping curl output into sh.",
      "Move compilers and dev dependencies into a builder stage and copy only runtime artifacts.",
    ],
    faqs: [
      {
        q: "Why does DockerGuard flag ADD with an https:// URL?",
        a: "ADD implicitly downloads remote files without checksum verification and auto-extracts archives. Prefer COPY or curl with explicit sha256sum verification.",
      },
      {
        q: "What does /api/container/harden-plan return?",
        a: "It returns your full finding breakdown plus a hardened multi-stage non-root Dockerfile, strict .dockerignore, and cap_drop Compose patch.",
      },
    ],
  },
  {
    slug: "dockerignore-env-git-leak-prevention",
    title: "Prevent .env and .git Leaks via .dockerignore & Non-Root Multi-Stage Builds",
    description:
      "Verify that every COPY . . Dockerfile pairs with a .dockerignore blocking .env, .git, SSH keys, and node_modules from image layers.",
    summary:
      "Without a .dockerignore file, COPY . . uploads your entire .git commit history, local .env secrets, and private keys into the Docker build context and final image.",
    competitor: "Assuming .gitignore also applies to docker build",
    competitorRule:
      "Docker ignores .gitignore completely; only .dockerignore filters files sent to COPY . . during image builds.",
    pitfalls: [
      "Missing .dockerignore bundles .git/ objects, historical secrets, and .env files directly into the container filesystem.",
      "Including node_modules from macOS/Windows breaks native bindings and bloats image size by hundreds of megabytes.",
      "Using npm install instead of npm ci --omit=dev pulls unpinned devDependencies into production images.",
    ],
    rows: [
      [".dockerignore Audit", "Verifies exclusions for .env, .git, *.pem, .ssh, node_modules", "Docker ignores .gitignore silently"],
      ["Package Hygiene", "Flags npm install, missing --no-cache-dir, missing apt cleanup", "Bloated layers"],
      ["Zero-Cost Preview", "Free CLI --scan-dir + web scanner + $0.002 x402 API", "Manual tar context inspection"],
    ],
    takeaways: [
      "Always place a .dockerignore next to every Dockerfile excluding .git, .env*, *.key, *.pem, and tests.",
      "Prefer explicit COPY package*.json ./ and COPY src ./ over blanket COPY . . when possible.",
      "Use npm ci --omit=dev and pip install --no-cache-dir inside deterministic builder stages.",
    ],
    faqs: [
      {
        q: "Does Docker read .gitignore automatically?",
        a: "No. Docker only reads .dockerignore. Any project with COPY . . and no .dockerignore risks shipping .env and .git inside the container image.",
      },
      {
        q: "How does DockerGuard work offline in CI?",
        a: "Install or run npx -y github:gewenbo01-debug/dockerguard-x402 --scan-dir . to fail CI with exit code 1 on critical findings with zero network calls.",
      },
    ],
  },
];
