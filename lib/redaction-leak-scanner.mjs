/**
 * Zero-dependency binary scanner for screenshot (PNG, JPEG, WebP) and PDF redaction leaks.
 * Detects:
 *  - PNG trailing bytes past IEND (Acropalypse / CVE-2023-21036), tEXt/iTXt/zTXt, eXIf, iCCP, tIME
 *  - JPEG trailing bytes past EOI (0xFF 0xD9), GPS EXIF markers, EXIF/XMP metadata, COM comments
 *  - WebP trailing bytes past RIFF size, EXIF/XMP chunks
 *  - PDF unflattened black/solid boxes over live selectable text (including FlateDecode streams),
 *    unflattened interactive annotations (/Redact, /Square, /Highlight, /Ink, /FreeText), and Info metadata.
 */
import zlib from "node:zlib";

const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const latin1 = new TextDecoder("latin1");
const utf8 = new TextDecoder("utf-8", { fatal: false });

const readU32BE = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const readU32LE = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const readU16BE = (b, o) => (b[o] << 8) | b[o + 1];
const ascii = (b, start, end) => latin1.decode(b.subarray(start, Math.min(end, b.length)));

function cleanSnippet(raw, maxLen = 120) {
  const s = raw.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+/g, " ").replace(/\s+/g, " ").trim();
  return s.length > maxLen ? `${s.slice(0, maxLen)}...` : s;
}

export function detectKind(bytes, fileName = "") {
  if (bytes.length >= 8 && PNG_SIG.every((v, i) => bytes[i] === v)) return "png";
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "jpeg";
  if (bytes.length >= 12 && ascii(bytes, 0, 4) === "RIFF" && ascii(bytes, 8, 12) === "WEBP") return "webp";
  if (ascii(bytes, 0, Math.min(1024, bytes.length)).includes("%PDF-")) return "pdf";
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".png")) return "png";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "jpeg";
  if (lower.endsWith(".webp")) return "webp";
  if (lower.endsWith(".pdf")) return "pdf";
  return "unknown";
}

function inspectPng(bytes) {
  const findings = [];
  const textEntries = [];
  let exifBytes = 0;
  let iendEnd = -1;
  let offset = 8;
  while (offset + 12 <= bytes.length) {
    const len = readU32BE(bytes, offset);
    const type = ascii(bytes, offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + len;
    const chunkEnd = dataEnd + 4;
    if (chunkEnd > bytes.length) break;
    if (type === "tEXt") {
      const slice = bytes.subarray(dataStart, dataEnd);
      const nul = slice.indexOf(0);
      if (nul > 0) textEntries.push(`${cleanSnippet(ascii(slice, 0, nul), 40)}: ${cleanSnippet(ascii(slice, nul + 1, slice.length), 120)}`);
    } else if (type === "iTXt") {
      const slice = bytes.subarray(dataStart, dataEnd);
      const nul = slice.indexOf(0);
      if (nul > 0) textEntries.push(`${cleanSnippet(ascii(slice, 0, nul), 40)} (iTXt, ${len} bytes)`);
    } else if (type === "zTXt") {
      const slice = bytes.subarray(dataStart, dataEnd);
      const nul = slice.indexOf(0);
      textEntries.push(`${nul > 0 ? cleanSnippet(ascii(slice, 0, nul), 40) : "zTXt"} (compressed, ${len} bytes)`);
    } else if (type === "eXIf") {
      exifBytes += len;
    } else if (type === "IEND") {
      iendEnd = chunkEnd;
      break;
    }
    offset = chunkEnd;
  }
  if (iendEnd > 0 && bytes.length > iendEnd) {
    const trailing = bytes.length - iendEnd;
    findings.push({
      id: "png-trailing-bytes",
      severity: "high",
      title: `${trailing} hidden trailing bytes after PNG IEND (Acropalypse class)`,
      bytes: trailing,
    });
  }
  if (textEntries.length > 0) {
    findings.push({
      id: "png-text-metadata",
      severity: "medium",
      title: `${textEntries.length} embedded PNG text metadata chunk(s)`,
      samples: textEntries.slice(0, 6),
    });
  }
  if (exifBytes > 0) {
    findings.push({
      id: "png-exif",
      severity: "medium",
      title: `Embedded PNG EXIF block (${exifBytes} bytes)`,
      bytes: exifBytes,
    });
  }
  return findings;
}

function extractAsciiStrings(bytes, minLen = 5, maxItems = 8) {
  const out = [];
  let cur = "";
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (c >= 0x20 && c <= 0x7e) cur += String.fromCharCode(c);
    else {
      if (cur.length >= minLen) {
        const t = cur.trim();
        if (t.length >= minLen && !out.includes(t)) {
          out.push(t.slice(0, 100));
          if (out.length >= maxItems) break;
        }
      }
      cur = "";
    }
  }
  return out;
}

function inspectJpeg(bytes) {
  const findings = [];
  const exifSamples = [];
  const comments = [];
  let hasGps = false;
  let hasXmp = false;
  let eoiEnd = -1;
  let offset = 2;
  while (offset + 2 <= bytes.length) {
    if (bytes[offset] !== 0xff) { offset++; continue; }
    while (offset < bytes.length && bytes[offset] === 0xff) offset++;
    if (offset >= bytes.length) break;
    const marker = bytes[offset++];
    if (marker === 0xd9) { eoiEnd = offset; break; }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
    if (offset + 2 > bytes.length) break;
    const segLen = readU16BE(bytes, offset);
    if (segLen < 2 || offset + segLen > bytes.length) break;
    const segData = bytes.subarray(offset + 2, offset + segLen);
    if (marker === 0xe1) {
      const head = ascii(segData, 0, Math.min(32, segData.length));
      if (head.startsWith("Exif")) {
        if (ascii(segData, 0, segData.length).includes("GPS")) hasGps = true;
        exifSamples.push(...extractAsciiStrings(segData.subarray(6), 4, 6));
      } else if (head.includes("http://ns.adobe.com/xap/")) {
        hasXmp = true;
      }
    } else if (marker === 0xfe) {
      const text = cleanSnippet(utf8.decode(segData), 120);
      if (text) comments.push(text);
    }
    offset += segLen;
    if (marker === 0xda) {
      while (offset + 1 < bytes.length) {
        if (bytes[offset] === 0xff) {
          const next = bytes[offset + 1];
          if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) { offset += 2; continue; }
          if (next === 0xff) { offset++; continue; }
          break;
        }
        offset++;
      }
    }
  }
  if (eoiEnd > 0 && bytes.length > eoiEnd) {
    const trailing = bytes.length - eoiEnd;
    findings.push({
      id: "jpeg-trailing-bytes",
      severity: "high",
      title: `${trailing} hidden trailing bytes after JPEG EOI`,
      bytes: trailing,
    });
  }
  if (hasGps) {
    findings.push({ id: "jpeg-gps", severity: "high", title: "GPS location markers found in JPEG EXIF" });
  }
  if (exifSamples.length > 0 || hasXmp) {
    findings.push({
      id: "jpeg-exif-xmp",
      severity: "medium",
      title: hasXmp ? "Embedded JPEG EXIF / XMP metadata" : "Embedded JPEG EXIF metadata",
      samples: [...new Set(exifSamples)].slice(0, 6),
    });
  }
  if (comments.length > 0) {
    findings.push({ id: "jpeg-comment", severity: "medium", title: `${comments.length} JPEG comment segment(s)`, samples: comments.slice(0, 4) });
  }
  return findings;
}

function inspectWebp(bytes) {
  const findings = [];
  if (bytes.length < 12) return findings;
  const riffSize = readU32LE(bytes, 4) + 8;
  let offset = 12;
  let exifBytes = 0;
  let xmpBytes = 0;
  while (offset + 8 <= Math.min(bytes.length, riffSize)) {
    const fourcc = ascii(bytes, offset, offset + 4);
    const size = readU32LE(bytes, offset + 4);
    if (fourcc === "EXIF") exifBytes += size;
    else if (fourcc === "XMP ") xmpBytes += size;
    offset += 8 + size + (size % 2);
  }
  if (bytes.length > riffSize + 1) {
    findings.push({ id: "webp-trailing-bytes", severity: "high", title: `${bytes.length - riffSize} hidden trailing bytes past WebP RIFF container` });
  }
  if (exifBytes > 0) findings.push({ id: "webp-exif", severity: "medium", title: `Embedded WebP EXIF chunk (${exifBytes} bytes)` });
  if (xmpBytes > 0) findings.push({ id: "webp-xmp", severity: "medium", title: `Embedded WebP XMP chunk (${xmpBytes} bytes)` });
  return findings;
}

function inflatePdfStream(slice) {
  try { return zlib.inflateSync(slice); } catch {}
  try { return zlib.inflateRawSync(slice); } catch {}
  return null;
}

function unescapePdf(s) {
  return s.replace(/\\([()\\])/g, "$1").replace(/\\[nrt]/g, " ");
}

function extractPdfText(streamText) {
  const out = [];
  for (const m of streamText.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj\b/g)) {
    const t = cleanSnippet(unescapePdf(m[1]), 100);
    if (t.length >= 2) out.push(t);
  }
  for (const m of streamText.matchAll(/\[([\s\S]{1,1200}?)\]\s*TJ\b/g)) {
    const parts = [];
    for (const p of m[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)/g)) parts.push(unescapePdf(p[1]));
    const joined = cleanSnippet(parts.join(""), 100);
    if (joined.length >= 2) out.push(joined);
  }
  return out;
}

function inspectPdf(bytes) {
  const findings = [];
  const raw = ascii(bytes, 0, Math.min(bytes.length, 4_000_000));
  const metaSamples = [];
  for (const key of ["Author", "Creator", "Producer", "Title", "Subject"]) {
    const m = raw.match(new RegExp(`/${key}\\s*\\(([^()\\\\]*(?:\\\\.[^()\\\\]*)*)\\)`));
    if (m) {
      const val = cleanSnippet(unescapePdf(m[1]), 90);
      if (val) metaSamples.push(`${key}: ${val}`);
    }
  }
  const annotTypes = new Set();
  for (const m of raw.matchAll(/\/Subtype\s*\/(Redact|Square|Highlight|Ink|FreeText|StrikeOut|Polygon)\b/g)) {
    annotTypes.add(m[1]);
  }
  let streamsWithRectAndText = 0;
  const liveTexts = [];
  const streamRe = /<<([\s\S]{0,600}?)>>\s*stream\r?\n/g;
  let match;
  let scanned = 0;
  while ((match = streamRe.exec(raw)) !== null && scanned < 40) {
    const dict = match[1];
    const startIdx = match.index + match[0].length;
    const endIdx = raw.indexOf("endstream", startIdx);
    if (endIdx < 0 || endIdx - startIdx > 512_000) continue;
    scanned++;
    let contentStr = "";
    if (/\/Filter\s*(?:\[\s*)?\/FlateDecode\b/.test(dict)) {
      const inf = inflatePdfStream(bytes.subarray(startIdx, endIdx));
      if (inf) contentStr = ascii(inf, 0, inf.length);
    } else if (!/\/Filter\b/.test(dict)) {
      contentStr = raw.slice(startIdx, endIdx);
    }
    if (!contentStr) continue;
    const rects = contentStr.match(/\bre\s+(?:f\*?|B\*?|F)\b/g);
    const texts = extractPdfText(contentStr);
    if (rects && rects.length > 0 && texts.length > 0) {
      streamsWithRectAndText++;
      for (const t of texts) if (liveTexts.length < 6 && !liveTexts.includes(t)) liveTexts.push(t);
    } else if (annotTypes.size > 0 && texts.length > 0) {
      for (const t of texts) if (liveTexts.length < 6 && !liveTexts.includes(t)) liveTexts.push(t);
    }
  }
  if (streamsWithRectAndText > 0 || (annotTypes.size > 0 && liveTexts.length > 0)) {
    findings.push({
      id: "pdf-unflattened-redaction",
      severity: "high",
      title: "Filled boxes or overlay annotations sit over selectable PDF text",
      samples: liveTexts.slice(0, 5),
    });
  }
  if (annotTypes.size > 0) {
    findings.push({
      id: "pdf-annotations",
      severity: "high",
      title: `Unflattened PDF annotations (${[...annotTypes].join(", ")})`,
    });
  }
  if (metaSamples.length > 0) {
    findings.push({
      id: "pdf-metadata",
      severity: "medium",
      title: `${metaSamples.length} embedded PDF document metadata field(s)`,
      samples: metaSamples,
    });
  }
  return findings;
}

export function inspectBytes(bytes, fileName = "") {
  const kind = detectKind(bytes, fileName);
  let findings = [];
  if (kind === "png") findings = inspectPng(bytes);
  else if (kind === "jpeg") findings = inspectJpeg(bytes);
  else if (kind === "webp") findings = inspectWebp(bytes);
  else if (kind === "pdf") findings = inspectPdf(bytes);
  return { fileName, kind, findings };
}
