#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { inspectBytes } from "../lib/redaction-leak-scanner.mjs";

const SUPPORTED_EXT = new Set([".png", ".jpg", ".jpeg", ".webp", ".pdf"]);

function parseList(raw, fallback) {
  const src = (raw ?? fallback).trim();
  return src ? src.split(",").map((s) => s.trim()).filter(Boolean) : [];
}

function collectFiles(targets, excludes) {
  const excludeSet = new Set(excludes);
  const files = [];
  function walk(p) {
    if (!fs.existsSync(p)) return;
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      const base = path.basename(p);
      if (excludeSet.has(base)) return;
      for (const entry of fs.readdirSync(p)) {
        if (excludeSet.has(entry)) continue;
        walk(path.join(p, entry));
      }
    } else if (st.isFile()) {
      const ext = path.extname(p).toLowerCase();
      if (SUPPORTED_EXT.has(ext) && st.size <= 25 * 1024 * 1024) files.push(p);
    }
  }
  for (const t of targets) walk(t);
  return files;
}

function meetsThreshold(severity, failOn) {
  if (failOn === "none") return false;
  if (failOn === "medium") return severity === "high" || severity === "medium";
  return severity === "high";
}

function main() {
  const cliArgs = process.argv.slice(2);
  const pathsInput = process.env.INPUT_PATHS || (cliArgs.length ? cliArgs.join(",") : ".");
  const failOn = (process.env.INPUT_FAIL_ON || process.env["INPUT_FAIL-ON"] || "high").toLowerCase();
  const excludes = parseList(process.env.INPUT_EXCLUDE, "node_modules,.git,.next,dist,build,vendor");
  const targets = parseList(pathsInput, ".");
  const files = collectFiles(targets, excludes);

  let failingFindings = 0;
  const rows = [];

  for (const file of files) {
    const buf = new Uint8Array(fs.readFileSync(file));
    const report = inspectBytes(buf, file);
    for (const f of report.findings) {
      const fails = meetsThreshold(f.severity, failOn);
      if (fails) failingFindings++;
      rows.push({ file, severity: f.severity, id: f.id, title: f.title, fails });
      if (process.env.GITHUB_ACTIONS === "true") {
        const level = f.severity === "high" ? "error" : "warning";
        console.log(`::${level} file=${file}::[${f.id}] ${f.title}`);
      } else {
        console.log(`[${f.severity.toUpperCase()}] ${file}: ${f.title}`);
      }
    }
  }

  console.log(`Scanned ${files.length} file(s); ${rows.length} total finding(s); ${failingFindings} failing (threshold: ${failOn}).`);

  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `files-scanned=${files.length}\nleaks-found=${failingFindings}\n`);
  }

  if (process.env.GITHUB_STEP_SUMMARY) {
    const lines = [
      "### Screenshot & PDF Redaction Leak Check",
      "",
      `Scanned **${files.length}** file(s) · **${rows.length}** finding(s) · **${failingFindings}** at or above \`${failOn}\`.`,
      "",
    ];
    if (rows.length > 0) {
      lines.push("| Severity | File | Finding |", "| --- | --- | --- |");
      for (const r of rows.slice(0, 50)) {
        lines.push(`| ${r.severity.toUpperCase()} | \`${r.file}\` | ${r.title} |`);
      }
      lines.push(
        "",
        "Strip metadata and verify files locally in your browser: [SnapApp Redaction Leak Inspector](https://snapapp.im/from/github-action?to=redact&surface=summary) · Permanent on-device redaction for Mac teams: [SnapApp Mac Team Licences](https://snapapp.im/from/github-action?to=teams&surface=summary).",
      );
    } else {
      lines.push("No trailing-byte, metadata, or unflattened PDF redaction leaks detected.");
    }
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`);
  }

  if (failingFindings > 0) process.exit(1);
}

main();
