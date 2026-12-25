---
name: hide-secrets-in-screenshots
description: Covers API keys, passwords, emails and other secrets in a screenshot on this computer. Use before a screenshot goes anywhere others can see it (a pull request, an issue, docs, a chat, another model), or when asked to redact, blur or anonymise a screenshot, or to check pictures in a repository for leaked keys.
license: MIT
---

# Hide secrets in screenshots

`npx -y github:founden-bot/hide-secrets-in-screenshots` (or `hide-secrets-in-screenshots` when it is installed) reads a picture on this computer and paints a solid bar over each secret. The bar names what was there: `[API_KEY_1]` is the same key everywhere in the picture.

- Cover one: `hide-secrets-in-screenshots shot.png -o shot.safe.png`. Then share `shot.safe.png`, never `shot.png`.
- Only some kinds: `--only key,password,database`. The others are `email`, `phone`, `card`, `iban`, `id`, `ip`, `user`.
- As text instead of a picture: `--text`. A log or an error is often easier to use that way.
- Check a repository: `hide-secrets-in-screenshots --check --only key,password,database docs/**/*.png`. It ends with 1 when a picture holds a secret, and prints the file and the kind.

It misses one now and then, and it does not look for names, street addresses or faces. Open the covered picture and look it over before you share it. If a real key was already public in a picture, say so: that key has to be replaced, covering the picture does not take it back.

Do not blur a secret instead. Blurred and pixelated text can often be read back.
