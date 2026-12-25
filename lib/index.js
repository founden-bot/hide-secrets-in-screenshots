/**
 * Reads a picture on this computer, finds the secrets in it and paints them over. Nothing is sent anywhere: the text
 * reader and its English letters are installed with the package.
 */
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { createCanvas, loadImage } from "@napi-rs/canvas";
import { SECRET_KINDS, findSecrets, safeText } from "./find.js";
import { barOver, inkOnly, linesOf, paintBar, readingScale } from "./picture.js";

const require = createRequire(import.meta.url);
const LETTERS = join(dirname(require.resolve("@tesseract.js-data/eng/package.json")), "4.0.0_best_int");

export const KINDS = Object.keys(SECRET_KINDS).filter((kind) => kind !== "hidden");

/** Two readers, each with its own way of looking at a page: one misses words that the other gets. */
export async function openReader() {
  const { createWorker, PSM } = require("tesseract.js");
  const workers = await Promise.all([PSM.SPARSE_TEXT, PSM.SINGLE_BLOCK].map(async (mode) => {
    const worker = await createWorker("eng", 1, { langPath: LETTERS, cacheMethod: "none" });
    await worker.setParameters({ tessedit_pageseg_mode: mode });
    return worker;
  }));
  return {
    read: (png) => Promise.all(workers.map(async (worker) => (await worker.recognize(png, {}, { blocks: true, text: false })).data)),
    close: () => Promise.all(workers.map((worker) => worker.terminate())),
  };
}

/**
 * @param {string | URL | Buffer | Uint8Array} picture a file, an address or the bytes of a PNG, JPEG, WebP or GIF
 * @param {{ only?: string[], labels?: boolean, reader?: Awaited<ReturnType<typeof openReader>> }} [options]
 */
export async function hideSecrets(picture, { only = KINDS, labels = true, reader } = {}) {
  const unknown = only.filter((kind) => !KINDS.includes(kind));
  if (unknown.length) throw new Error(`Unknown kind: ${unknown.join(", ")}. The kinds are ${KINDS.join(", ")}.`);
  const image = await loadImage(picture), { width, height } = image;
  const scale = readingScale(width, height), large = createCanvas(Math.round(width * scale), Math.round(height * scale)), pen = large.getContext("2d");
  pen.fillStyle = "#fff";
  pen.fillRect(0, 0, large.width, large.height);
  pen.imageSmoothingQuality = "high";
  pen.drawImage(image, 0, 0, large.width, large.height);
  const pixels = pen.getImageData(0, 0, large.width, large.height);
  pixels.data.set(inkOnly(pixels));
  pen.putImageData(pixels, 0, 0);

  const own = reader ?? (await openReader());
  let readings;
  try {
    readings = (await own.read(large.toBuffer("image/png"))).map((page) => linesOf(page, scale));
  } finally {
    if (!reader) await own.close();
  }
  const secrets = findSecrets(...readings).filter(({ kind }) => only.includes(kind));

  const out = createCanvas(width, height), paint = out.getContext("2d");
  paint.drawImage(image, 0, 0);
  const found = secrets.map(({ kind, label, box }) => ({ kind, label, ...barOver(box, width, height) }));
  for (const { label, ...bar } of found) paintBar(paint, bar, labels ? label : null, "Menlo, Consolas, 'DejaVu Sans Mono', monospace");
  const fullest = readings.reduce((a, b) => (count(b) > count(a) ? b : a));
  return { png: out.toBuffer("image/png"), text: safeText(fullest, secrets), found, width, height };
}

const count = (lines) => lines.reduce((sum, line) => sum + line.words.reduce((all, word) => all + word.text.length, 0), 0);
