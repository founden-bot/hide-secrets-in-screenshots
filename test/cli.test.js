/** The tool on two real pictures (their secrets are made up), and the Claude Code hook with the input Claude Code sends. */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { hideSecrets } from "../lib/index.js";

const here = dirname(fileURLToPath(import.meta.url)), shot = join(here, "settings-file.png");
const run = (args, input = "") => new Promise((done) => {
  const child = execFile(process.execPath, [join(here, "../bin/cli.js"), ...args], (error, stdout, stderr) => done({ code: error?.code ?? 0, stdout, stderr }));
  child.stdin.end(input);
});
const hook = (file_path, cwd = here) => run(["hook"], JSON.stringify({ cwd, tool_name: "Read", tool_input: { file_path } })).then(({ stdout }) => (stdout ? JSON.parse(stdout).hookSpecificOutput : null));

test("covers every secret of a settings file and leaves the rest", async () => {
  const { found, text, png } = await hideSecrets(shot);
  assert.deepEqual([...new Set(found.map(({ label }) => label))].sort(), ["API_KEY_1", "API_KEY_2", "EMAIL_1", "LOGIN_1", "PASSWORD_1"]);
  assert.match(text, /OPENAI_API_KEY=\[API_KEY_1\]/);
  assert.match(text, /LOG_LEVEL=debug/);
  const again = await hideSecrets(png);
  assert.equal(again.found.length, 0, "nothing can be found in the covered picture");
});

test("--check names the picture, never the secret, and ends with 1", async () => {
  const { code, stdout } = await run(["--check", "--only", "key,password", shot]);
  assert.equal(code, 1);
  assert.match(stdout, /settings-file\.png: .*API_KEY_1/);
  assert.doesNotMatch(stdout, /sk[-_]/);
});

test("--check passes a picture without that kind of secret", async () => {
  assert.equal((await run(["--check", "--only", "card", shot])).code, 0);
});

test("the hook hands Claude Code the covered copy", async () => {
  const answer = await hook(shot);
  assert.equal(answer.permissionDecision, "allow");
  assert.notEqual(answer.updatedInput.file_path, shot);
  const digest = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
  assert.notEqual(digest(answer.updatedInput.file_path), digest(shot));
});

test("the hook gives no permission for a picture outside the project", async () => {
  const answer = await hook(shot, tmpdir());
  assert.equal(answer.permissionDecision, undefined);
  assert.ok(answer.updatedInput.file_path.endsWith(".png"));
});

test("the hook says nothing about other files, and asks about a picture it cannot read", async () => {
  assert.equal(await hook(fileURLToPath(import.meta.url)), null);
  const broken = join(mkdtempSync(join(tmpdir(), "hide-")), "broken.png");
  writeFileSync(broken, "not a picture");
  assert.equal((await hook(broken)).permissionDecision, "ask");
});
