#!/usr/bin/env node
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, extname, join, relative, resolve, isAbsolute } from "node:path";
import { parseArgs } from "node:util";
import { SECRET_KINDS } from "../lib/find.js";

const KINDS = Object.keys(SECRET_KINDS).filter((kind) => kind !== "hidden");
// The reader is loaded for a picture only: the hook is asked about every file an assistant opens.
const engine = () => import("../lib/index.js");

const HELP = `Covers API keys, passwords and personal details in screenshots, on this computer.

  hide-secrets-in-screenshots shot.png             writes shot.safe.png beside it
  hide-secrets-in-screenshots shot.png -o out.png  writes out.png
  hide-secrets-in-screenshots shot.png --text      prints the words, with [API_KEY_1] in place of a key
  hide-secrets-in-screenshots --check docs/*.png   writes nothing, ends with 1 when a picture holds a secret
  hide-secrets-in-screenshots hook                 the Claude Code hook (see the README)

  -o, --out <file or folder>
      --only <kinds>   ${KINDS.join(",")}
      --plain          bars without a name on them
      --json           what was covered and where; never the secrets themselves
`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { out: { type: "string", short: "o" }, only: { type: "string" }, plain: { type: "boolean" }, text: { type: "boolean" }, json: { type: "boolean" }, check: { type: "boolean" }, help: { type: "boolean", short: "h" } },
});
const picked = (fallback) => (values.only === undefined ? fallback : values.only === "all" ? KINDS : values.only.split(",").map((kind) => kind.trim()).filter(Boolean));

if (positionals[0] === "hook") await hook();
else if (values.help || positionals.length === 0) {
  console.log(HELP);
  process.exitCode = values.help ? 0 : 2;
} else await cover(positionals);

async function cover(files) {
  const folder = values.out && (files.length > 1 || (existsSync(values.out) && statSync(values.out).isDirectory())) ? values.out : null;
  const { hideSecrets, openReader } = await engine(), reader = await openReader(), report = [];
  let failed = false;
  try {
    for (const file of files) {
      try {
        const { png, text, found } = await hideSecrets(readFileSync(file), { only: picked(KINDS), labels: !values.plain, reader });
        const target = values.check || values.text ? null : folder ? join(folder, `${basename(file, extname(file))}.png`) : (values.out ?? join(dirname(file), `${basename(file, extname(file))}.safe.png`));
        if (target) {
          mkdirSync(dirname(resolve(target)), { recursive: true });
          writeFileSync(target, png);
        }
        report.push({ file, safe: target, found });
        if (values.json) continue;
        const names = found.map(({ label }) => label).filter((label, index, all) => all.indexOf(label) === index).join(", ");
        if (values.text) console.log(text);
        else if (values.check) { if (found.length) console.log(`${file}: ${names}`); }
        else console.log(`${target}: ${found.length ? `covered ${names}` : "nothing found, look it over yourself"}`);
      } catch (error) {
        failed = true;
        console.error(`${file}: ${error.message}`);
      }
    }
  } finally {
    await reader.close();
  }
  if (values.json) console.log(JSON.stringify(report, null, 2));
  process.exitCode = failed ? 2 : values.check && report.some(({ found }) => found.length) ? 1 : 0;
}

/**
 * Claude Code asks this before it opens a file. A picture that holds a secret is swapped for its covered copy, so the
 * assistant never gets the original. Everything else goes on as it would have.
 */
async function hook() {
  const { tool_input: input = {}, cwd = process.cwd() } = JSON.parse(readFileSync(0, "utf8"));
  if (!/\.(?:png|jpe?g|webp|gif)$/i.test(input.file_path ?? "")) return;
  const file = resolve(cwd, input.file_path);
  if (!existsSync(file)) return;
  const answer = (rest) => console.log(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", ...rest } }));
  try {
    const only = picked(["key", "password", "database"]), bytes = readFileSync(file);
    const copy = join(tmpdir(), "hide-secrets-in-screenshots", `${createHash("sha256").update(bytes).update(only.join()).digest("hex").slice(0, 32)}.png`);
    let labels = existsSync(`${copy}.json`) ? JSON.parse(readFileSync(`${copy}.json`, "utf8")) : null;
    if (!labels) {
      const { png, found } = await (await engine()).hideSecrets(bytes, { only, labels: !values.plain });
      labels = [...new Set(found.map(({ label }) => label))];
      mkdirSync(dirname(copy), { recursive: true, mode: 0o700 });
      if (labels.length) writeFileSync(copy, png, { mode: 0o600 });
      writeFileSync(`${copy}.json`, JSON.stringify(labels), { mode: 0o600 });
    }
    if (!labels.length) return;
    // The copy lies outside the project. Reading it needs no new question where the picture itself needed none.
    const inside = relative(realpathSync(cwd), realpathSync(file)), own = !inside.startsWith("..") && !isAbsolute(inside);
    answer({
      ...(own && { permissionDecision: "allow", permissionDecisionReason: "A copy of the picture with its secrets covered." }),
      updatedInput: { ...input, file_path: copy },
      additionalContext: `${basename(file)} is shown with ${labels.join(", ")} covered. The same label is the same value. Do not try to read what is under a bar; ask the user if you need it.`,
    });
  } catch (error) {
    answer({ permissionDecision: "ask", permissionDecisionReason: `${basename(file)} could not be checked for secrets (${error.message}). Open it anyway?` });
  }
}
