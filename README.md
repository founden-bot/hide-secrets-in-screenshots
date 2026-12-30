# Hide secrets in screenshots

Covers API keys, passwords, logins, emails and other private details in a screenshot, so you can give it to ChatGPT, Claude, Cursor or a pull request. It runs on your computer: the picture is never sent anywhere, and it works without a network once installed.

| Before | After |
| --- | --- |
| ![A settings file with keys in it](images/before.png) | ![The same settings file with each secret under a black bar that names it](images/after.png) |

(The keys in these pictures are made up.)

The bars are solid, so there is nothing under them to recover, as there can be with a blur. Each one says what was there. `[API_KEY_1]` is the same key everywhere in the picture, so an assistant can still follow the log and tell you which key was refused.

No install, in the browser: [snapapp.im/tools/hide-secrets-in-screenshot](https://snapapp.im/tools/hide-secrets-in-screenshot?utm_source=github&utm_medium=readme&utm_campaign=hide-secrets)

## Use it

```sh
npm install -g github:founden-bot/hide-secrets-in-screenshots

hide-secrets-in-screenshots shot.png             # writes shot.safe.png beside it
hide-secrets-in-screenshots shot.png -o out.png
hide-secrets-in-screenshots shot.png --text      # the words of the picture, with [API_KEY_1] in place of the key
hide-secrets-in-screenshots shot.png --only key,password
```

It needs Node 20 or newer. A picture takes about one to three seconds.

`--only` takes any of `key`, `password`, `database`, `email`, `phone`, `card`, `iban`, `id`, `ip`, `user`. `--plain` leaves the names off the bars. `--json` prints what was covered and where, never the secrets.

## Claude Code: cover a screenshot before Claude opens it

Add this to `~/.claude/settings.json` (or to `.claude/settings.json` in one project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read",
        "hooks": [{ "type": "command", "command": "hide-secrets-in-screenshots hook", "timeout": 60 }]
      }
    ]
  }
}
```

When Claude is about to open a PNG, JPEG, WebP or GIF that holds a key, a password or a login, it gets a covered copy instead, and is told which labels stand in it. Other files and pictures without secrets are opened as before. If a picture cannot be checked, Claude Code asks you first.

- It covers files that Claude opens with its Read tool. **A picture you paste into the chat yourself goes straight to Claude**, so cover that one first, with the command above or [in the browser](https://snapapp.im/tools/hide-secrets-in-screenshot?utm_source=github&utm_medium=readme&utm_campaign=hide-secrets).
- Emails, phone numbers and IP addresses stay readable, because Claude often needs them to check a screen of your app. To cover those too: `hide-secrets-in-screenshots hook --only all`.

## Other coding agents

[`skills/hide-secrets-in-screenshots/SKILL.md`](skills/hide-secrets-in-screenshots/SKILL.md) tells an agent to cover a screenshot before it goes into a pull request, an issue or the docs. Copy the folder to `.claude/skills/`, or point your `AGENTS.md` at it.

## Find secrets in the pictures of a repository

Secret scanners read text files. This one reads the pictures. It ends with 1 when one of them holds a secret, and prints the file and the kind, never the secret:

```sh
hide-secrets-in-screenshots --check --only key,password,database docs/images/*.png
```

With [pre-commit](https://pre-commit.com):

```yaml
repos:
  - repo: https://github.com/founden-bot/hide-secrets-in-screenshots
    rev: v1.0.0
    hooks:
      - id: hide-secrets-in-screenshots
```

## From Node

```js
import { hideSecrets } from "hide-secrets-in-screenshots";

const { png, text, found } = await hideSecrets("shot.png", { only: ["key", "password"] });
// found: [{ kind: "key", label: "API_KEY_1", x: 133, y: 61, w: 301, h: 19 }]
```

It takes a file, an address or the bytes of a picture, so it also fits behind `page.screenshot()` in Playwright or Puppeteer. For many pictures, open one reader with `openReader()` and pass it along.

## What it finds, and how often

API keys and tokens of OpenAI, Anthropic, Stripe, GitHub, GitLab, AWS, Google, Slack, npm, Hugging Face and about thirty more, signed web tokens (JWT), private keys, any long random string, passwords after a name such as `SMTP_PASSWORD=`, logins in an address (`postgres://user:password@host`), emails, phone numbers, card numbers, IBANs, US social security numbers, IP addresses, and your user name in a path.

On December 26, 2026 it covered 670 of 672 made-up secrets completely in 112 test screenshots: terminals, settings files, code, tickets, tables and chats, light and dark, letters of 11 to 16 pixels. The two it missed were a Google key and an email address whose letters were misread. **So look a picture over before you share it.** It reads the Latin alphabet, and it does not look for names, street addresses or faces.

Benchmark dataset & raw per-seed outputs (DOI): [10.5281/zenodo.25643298](https://zenodo.org/records/25643298).

If a key has already been in a public picture, replace the key. Covering the picture does not take it back.

## Who makes it

[SnapApp](https://snapapp.im/redact-screenshot-mac?utm_source=github&utm_medium=readme&utm_campaign=hide-secrets), a screenshot app for the Mac that covers emails, phone numbers and card numbers while you take the snip. The text is read by [Tesseract.js](https://github.com/naptha/tesseract.js).

Found a secret it misses? [Open an issue](https://github.com/founden-bot/hide-secrets-in-screenshots/issues) with the kind of secret and the program it was in, never the real secret.

MIT licence.
## GitHub Action: catch screenshot & PDF redaction leaks in PRs

Add `.github/workflows/redaction-check.yml` to block unflattened PDF black boxes over live text, Acropalypse (`CVE-2023-21036`) trailing bytes after PNG `IEND` / JPEG `EOI`, and EXIF/GPS/Author metadata leaks in `docs/`, `public/`, and pull requests (100% local Node 20, zero dependencies):

```yaml
name: Screenshot & PDF Redaction Check
on:
  pull_request:
    paths: ["docs/**", "public/**", "**/*.png", "**/*.jpg", "**/*.webp", "**/*.pdf"]

jobs:
  redaction-leak-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: founden-bot/hide-secrets-in-screenshots@v1.1.0
        with:
          paths: "docs,public"
          fail-on: "high"
```

- **Browser inspector & 1-click metadata stripper (zero upload):** [snapapp.im/from/github-action?to=redact](https://snapapp.im/from/github-action?to=redact&surface=readme)
- **Permanent on-device redaction & SOP guides for Mac teams:** [SnapApp Mac Team Licences](https://snapapp.im/from/github-action?to=teams&surface=readme) ($79 for 5 Macs, $139 for 10, $299 unlimited, paid once with instant Stripe VAT/EIN invoice)
- **Embed safe client-side redaction & screenshot annotation inside your own web app:** [SnapApp Annotate SDK](https://snapapp.im/from/github-action?to=annotate&surface=readme) (24 KB gzipped, zero dependencies, strict-CSP safe, free with a small mark or $199 once)


## Drop-in GitHub Actions workflow & QA guide

- Copy-paste PR & docs screenshot CI gate: [`examples/pr-screenshot-redaction-check.yml`](examples/pr-screenshot-redaction-check.yml)
- QA, pull request & help-center redaction workflow guide: [`docs/qa-and-docs-screenshot-workflow.md`](docs/qa-and-docs-screenshot-workflow.md)

## Try Redacted Bug-Report & Editor Workflows Live

- **Zero-Install Redacted Bug-Report Demo (runs locally in your browser):** [https://snapapp.im/s/demo-bug-report](https://snapapp.im/s/demo-bug-report) (includes 20% off Mac Team Packs with `TEAMSHARE20`, bringing 5 Macs from $79 to $63.20 once).
- **Embed Irreversible Redaction Inside Tiptap 2 & 3 (`tiptap-image-editor@1.0.0`, MIT on npm):** `npm install tiptap-image-editor` | [npm package](https://www.npmjs.com/package/tiptap-image-editor) | [live demo](https://snapapp.im/annotate/tiptap) | [StackBlitz sandbox](https://stackblitz.com/github/founden-bot/snapapp-annotate/tree/main/examples/tiptap-react).
- **Native macOS Desktop App for Engineering, QA & Docs Teams (v0.3.46, 100% local):** `brew tap founden-bot/tap && brew install --cask snapapp` | [Team Lifetime Packs ($79 / $139 / $299 once)](https://snapapp.im/teams).
- **Create a Free SnapApp Workspace Account (instant access):** [https://snapapp.im/login?mode=signup&next=/app](https://snapapp.im/login?mode=signup&next=/app).

## Agency & Creator Partner Program (30% Commission)

Building client apps, starter kits, or developer tutorials? Earn **30%** on every referred SnapApp Annotate license (**$59.70** One Product / **$149.70** Studio / **$447** Tools for Developers; 60-day cookie, instant self-serve link, monthly payout from $25) at [snapapp.im/creators](https://snapapp.im/creators?utm_source=github&utm_medium=readme&utm_campaign=framework-partner).
