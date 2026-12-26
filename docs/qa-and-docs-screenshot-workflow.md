# QA, Pull Request & Technical Documentation Screenshot Security Workflow

Engineering, QA, and documentation teams routinely attach screenshots to GitHub pull requests, Linear tickets, Jira issues, and Intercom/Zendesk help articles. Four silent leaks cause most screenshot security incidents:

1. **Reversible Gaussian blur or pixelation**: Short fixed-format strings (card numbers, tokens, numeric IDs) can be read back from standard blur or pixelation. Use irreversible solid blackout or synthetic pixel replacement instead.
2. **Live text hidden under PDF black rectangles**: Drawing a black box over PDF text in Preview or generic editors leaves the underlying text selectable and extractable in the PDF stream.
3. **Acropalypse-style trailing PNG bytes**: Some mobile and legacy editors leave original uncropped image bytes after the PNG `IEND` chunk.
4. **EXIF and PNG text chunks**: Metadata headers can leak device identifiers, OS versions, file paths, or timestamps.

## Recommended 3-Step Team Workflow (100% Local, Zero Cloud Uploads)

1. **Annotate & permanently redact locally**:
   - Instant browser preview (no install): [snapapp.im/pr-bug-screenshots](https://snapapp.im/pr-bug-screenshots) or [snapapp.im/tools/hide-secrets-in-screenshot](https://snapapp.im/tools/hide-secrets-in-screenshot)
   - Documentation Light/Dark framing: [snapapp.im/docs-screenshots](https://snapapp.im/docs-screenshots)
   - Native macOS app (`brew tap founden-bot/tap && brew install --cask snapapp`): [snapapp.im/download](https://snapapp.im/download)
2. **Gate pull requests automatically in GitHub Actions**:
   - Drop [`examples/pr-screenshot-redaction-check.yml`](../examples/pr-screenshot-redaction-check.yml) into `.github/workflows/` to run `founden-bot/hide-secrets-in-screenshots@v1.1.0` on every PR with PNG, JPEG, WebP, or PDF changes.
   - Or inspect any single file locally in your browser at [snapapp.im/tools/redaction-leak-check](https://snapapp.im/tools/redaction-leak-check).
3. **Equip your Mac team or embed inside your own web app (pay once)**:
   - **Mac Team Licences**: $149 for 5 Macs, $249 for 10 Macs, or $299 Unlimited Org (paid once on Stripe with instant VAT/EIN invoice): [snapapp.im/teams](https://snapapp.im/teams)
   - **In-App Screenshot Editor SDK**: `npm install snapapp-annotate` (24 KB gzipped, zero dependencies, strict CSP, free with a small mark or $199 once): [snapapp.im/annotate](https://snapapp.im/annotate)
