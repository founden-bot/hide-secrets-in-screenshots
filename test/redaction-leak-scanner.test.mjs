import assert from "node:assert/strict";
import { inspectBytes } from "../lib/redaction-leak-scanner.mjs";

const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c ^= bytes[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const out = new Uint8Array(12 + data.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  dv.setUint32(8 + data.length, crc32(out.subarray(4, 8 + data.length)), false);
  return out;
}
function cat(parts) {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let pos = 0;
  for (const p of parts) { out.set(p, pos); pos += p.length; }
  return out;
}

const ihdr = new Uint8Array([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
const idat = new Uint8Array([0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00]);
const cleanPng = cat([PNG_SIG, chunk("IHDR", ihdr), chunk("IDAT", idat), chunk("IEND", new Uint8Array(0))]);
assert.equal(inspectBytes(cleanPng, "clean.png").findings.length, 0, "clean PNG should have 0 findings");

const enc = new TextEncoder();
const leakyPng = cat([
  PNG_SIG,
  chunk("IHDR", ihdr),
  chunk("tEXt", enc.encode("Comment\0https://internal.example/admin")),
  chunk("IDAT", idat),
  chunk("IEND", new Uint8Array(0)),
  new Uint8Array(128).fill(0x5a),
]);
const pngRep = inspectBytes(leakyPng, "leaky.png");
assert.ok(pngRep.findings.some((f) => f.id === "png-trailing-bytes" && f.severity === "high"), "should catch PNG trailing bytes");
assert.ok(pngRep.findings.some((f) => f.id === "png-text-metadata" && f.severity === "medium"), "should catch PNG tEXt");

const stream = "BT /F1 12 Tf 72 720 Td (SSN: 123-45-6789) Tj ET\n0 0 0 rg 70 715 160 18 re f";
const leakyPdf = enc.encode(
  `%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R /Annots [5 0 R] >> endobj\n4 0 obj << /Length ${stream.length} >> stream\n${stream}\nendstream endobj\n5 0 obj << /Type /Annot /Subtype /Square >> endobj\n6 0 obj << /Author (HR Team) >> endobj\n%%EOF`
);
const pdfRep = inspectBytes(leakyPdf, "leaky.pdf");
assert.ok(pdfRep.findings.some((f) => f.id === "pdf-unflattened-redaction" && f.severity === "high"), "should catch unflattened PDF box");
assert.ok(pdfRep.findings.some((f) => f.id === "pdf-metadata" && f.severity === "medium"), "should catch PDF metadata");

const leakyJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xfe, 0x00, 0x08, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0xff, 0xd9, 0xaa, 0xbb, 0xcc, 0xdd]);
const jpgRep = inspectBytes(leakyJpeg, "leaky.jpg");
assert.ok(jpgRep.findings.some((f) => f.id === "jpeg-trailing-bytes" && f.severity === "high"), "should catch JPEG trailing bytes");
assert.ok(jpgRep.findings.some((f) => f.id === "jpeg-comment" && f.severity === "medium"), "should catch JPEG COM");

console.log("ALL 4 REDACTION SCANNER TESTS PASSED");
