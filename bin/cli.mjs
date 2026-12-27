#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  auditCompose,
  auditDockerfile,
  generateContainerFixtures,
  generateContainerHardenPlan,
  getSampleComposeAudit,
  getSampleDockerfileAudit,
  getSampleHardenPlan,
} from "../src/containerEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "root_secret_bake_dockerfile");
  if (args.includes("--sample") || !target) {
    const out =
      scenario.includes("compose")
        ? getSampleComposeAudit(scenario)
        : getSampleDockerfileAudit(scenario);
    console.log(JSON.stringify(out, null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const isCompose = /compose\.ya?ml$/i.test(target) || /^\s*services\s*:/m.test(text);
    const out = isCompose
      ? auditCompose({ compose: text, filename: target })
      : auditDockerfile({ dockerfile: text, dockerignore: "", filename: target });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const ignorePath = path.join(dir, ".dockerignore");
  const dockerignore = fs.existsSync(ignorePath) ? fs.readFileSync(ignorePath, "utf8") : "";
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    const full = path.join(dir, name);
    if (low === "dockerfile" || low.startsWith("dockerfile.")) {
      results.push(auditDockerfile({ dockerfile: fs.readFileSync(full, "utf8"), dockerignore, filename: full }));
    } else if (["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"].includes(low)) {
      results.push(auditCompose({ compose: fs.readFileSync(full, "utf8"), filename: full }));
    }
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("root_secret_bake_dockerfile"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(generateContainerHardenPlan({ dockerfile: text, filename: target }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateContainerFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`DockerGuard x402 CLI (https://dockerguard.psyverse.fun)
Usage:
  dockerguard-x402 --stdio
  dockerguard-x402 --audit <Dockerfile|docker-compose.yml>
  dockerguard-x402 --audit --sample [--scenario root_secret_bake_dockerfile]
  dockerguard-x402 --scan-dir .
  dockerguard-x402 --harden <Dockerfile>
  dockerguard-x402 --fixtures [all|root_secret_bake_dockerfile|...]`);
}
