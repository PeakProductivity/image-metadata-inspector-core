# image-metadata-inspector-core

Zero-dependency browser and Node.js ESM binary engine + CLI for **image metadata auditing** (EXIF, GPS, XMP, IPTC, ICC, AI prompt graphs, C2PA Content Credentials) and **lossless binary metadata stripping** across **JPEG**, **PNG**, and **WebP**.

- **100% Browser-Local Web Workbench:** [Apps66 Image Metadata Inspector](https://apps66.com/image-metadata-inspector) (runs completely in-memory via `Uint8Array` with zero server uploads, Privacy Risk Grading, 1-click lossless stripping, ICC profile retention toggle, and Markdown/JSON/CSV audit exports)
- **Technical Reference Guide:** [Hidden Metadata in JPEG, PNG, and WebP: EXIF GPS, ComfyUI Prompts, and C2PA Markers Explained (2026)](https://apps66.com/blog/hidden-image-metadata-exif-gps-comfyui-c2pa-2026)

## Why Binary Container Stripping?

Re-encoding an image through an HTML5 `<canvas>` or a lossy image processor changes pixel values, degrades JPEG quality, alters PNG compression, or breaks animated WebP frames. `image-metadata-inspector-core` parses and rewrites container structures at the byte level so pixel bitstreams stay untouched.

### Container Map

| Format | Magic Header | Metadata Parsed | Lossless Stripper Behavior |
| :--- | :--- | :--- | :--- |
| **JPEG** | `FF D8` (`SOI`) | `APP1` (`Exif\0\0` IFD0/ExifIFD/GPS IFD in `II*` & `MM*` endianness, XMP XML), `APP2` (single & multi-chunk `ICC_PROFILE`), `APP11` (JUMBF/C2PA hints), `APP13` (Photoshop `8BIM` IPTC-IIM), `COM` comments, `SOF0..SOF15` dimensions | Removes `APP1..APP15` and `COM` while preserving `SOI`, `APP0`, `DQT`, `DHT`, `SOF`, `DRI`, `SOS`, stuffed entropy scan bytes, and `EOI`. Optional `preserveIcc: true` retains `APP2` `ICC_PROFILE`. |
| **PNG** | `89 50 4E 47 0D 0A 1A 0A` | `IHDR`, `tEXt`, `zTXt` & compressed `iTXt` (via built-in pure-JS RFC 1950/1951 zlib inflater), `eXIf`, `iCCP`, `pHYs` DPI, `tIME`, `caBX` (C2PA JUMBF) | Retains strictly `IHDR`, `PLTE`, `tRNS`, `IDAT`, `IEND` (plus `iCCP`/`sRGB`/`gAMA` when requested) and recomputes fresh IEEE 802.3 `CRC32` checksums (`0xedb88320`) on every chunk. |
| **WebP** | `RIFF....WEBP` | `VP8 `, `VP8L`, `VP8X` bitmasks (`ICC 0x40`, `Alpha 0x20`, `EXIF 0x10`, `XMP 0x08`, `ANIM 0x04`), `EXIF`, `XMP `, `ICCP`, `ANIM`/`ANMF`, `C2PA`, `JUMB` | Drops `EXIF`, `XMP `, `C2PA`, `JUMB` (and `ICCP` unless `preserveIcc: true`), clears `VP8X` metadata bits, preserves odd-byte RIFF padding, drops unnecessary `VP8X` into simple WebP when possible, and updates RIFF byte length. |

## Capabilities

- **EXIF & GPS Forensics:** Extracts camera make/model, lens details, body/lens serial numbers, shutter/aperture/ISO/focal length, timestamps, and converts DMS GPS coordinates (`GPSLatitude`, `GPSLongitude`, `GPSAltitude`) to signed decimal degrees.
- **XMP, IPTC & ICC Decoding:** Zero-dependency XMP XML tag/attribute extractor (`dc:creator`, `dc:rights`, `xmp:CreatorTool`, `photoshop:Credit`, `iptcExt:DigitalSourceType`), JPEG `APP13` IPTC-IIM datasets (`By-line`, city, country, keywords), and ICC v2/v4 `desc`/`mluc` profile names.
- **AI Generation Prompt & Workflow Extraction:**
  - **ComfyUI:** Parses `prompt` (node graphs, checkpoint/LoRA/VAE filenames, `KSampler` seed/steps/cfg/scheduler, text prompts) and `workflow` node/link counts from `tEXt`, `zTXt`, `iTXt`, or EXIF `UserComment`.
  - **Stable Diffusion / AUTOMATIC1111:** Splits positive prompt, `Negative prompt:`, and sampler parameter pairs (`Steps`, `Sampler`, `CFG scale`, `Seed`, `Model`).
  - **NovelAI & Midjourney:** Parses NovelAI `Software`/`Description`/`Comment` JSON parameters and Midjourney `Description` prompts + `Job ID`.
- **Privacy Risk Grading (`gradePrivacyRisk`):** Grades images `HIGH` (GPS coordinates, creator/serial PII, AI prompt/workflow leaks, or C2PA Content Credentials), `MEDIUM` (camera/software/timestamps/comments/generic text chunks), or `CLEAN`.
- **Formula-Safe Exports:**
  - `auditToMarkdown(results)` - Markdown summary table + risk reasons + single-line attribution.
  - `auditToJson(results)` - Structured JSON report with batch totals.
  - `auditToCsv(results)` - RFC 4180 CSV with formula-injection defense (prefixes cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`).

## Factual Note on C2PA & Pixel Watermarks

- **C2PA Marker Detection:** `inspectImageMetadata` scans JPEG `APP11`, PNG `caBX`, WebP `C2PA`/`JUMB`, and XMP XML for JUMBF boxes and readable C2PA claim hints. It reports container/marker presence, not cryptographic X.509/COSE signature trust validation.
- **Container Stripping vs. Invisible Pixel Watermarks:** `stripImageMetadata` removes file-level metadata chunks and segments (`EXIF`, `GPS`, `IPTC`, `XMP`, `COM`, PNG text/`eXIf`/`tIME`/`caBX`, WebP metadata chunks). It does **not** alter pixel data and therefore does **not** remove invisible pixel-level watermarks (such as SynthID). Removing C2PA Content Credentials does not exempt publishers from applicable AI disclosure or copyright requirements.

## Installation & ESM Usage (Node 18+ or Browser)

```bash
npm install image-metadata-inspector-core
```

```js
import fs from 'node:fs';
import {
  inspectImageMetadata,
  stripImageMetadata,
  auditToMarkdown,
  auditToCsv,
} from 'image-metadata-inspector-core';

const rawBytes = fs.readFileSync('sample.png');

// 1. Inspect metadata, GPS, ComfyUI/SD prompts, and C2PA hints
const audit = inspectImageMetadata(rawBytes, 'sample.png');
console.log(audit.riskGrade, audit.riskReasons);
if (audit.aiMetadata.comfyUi) {
  console.log('ComfyUI models:', audit.aiMetadata.comfyUi.models);
}

// 2. Losslessly strip metadata while optionally preserving ICC color profile
const cleaned = stripImageMetadata(rawBytes, { preserveIcc: true });
fs.writeFileSync('sample.clean.png', cleaned.bytes);

// 3. Export Markdown or formula-safe CSV privacy reports
console.log(auditToMarkdown([audit]));
const csvReport = auditToCsv([audit]);
```

## CLI Usage

```bash
# Inspect one or more files (default output: Markdown)
npx image-metadata-inspector inspect photo.jpg render.png

# Inspect and output structured JSON or formula-safe CSV
npx image-metadata-inspector inspect photo.jpg render.png --json
npx image-metadata-inspector inspect photo.jpg render.png --csv > privacy-audit.csv

# Strip identifying metadata losslessly (keeps ICC color profile when present)
npx image-metadata-inspector strip photo.jpg photo.clean.jpg

# Strip all metadata including embedded ICC color profiles
npx image-metadata-inspector strip photo.jpg photo.strict.jpg --drop-icc
```

## Running Tests

```bash
node --test
```

## Related Links

- **Browser-Local Workbench (No Uploads):** [https://apps66.com/image-metadata-inspector](https://apps66.com/image-metadata-inspector)
- **Technical Reference Guide:** [https://apps66.com/blog/hidden-image-metadata-exif-gps-comfyui-c2pa-2026](https://apps66.com/blog/hidden-image-metadata-exif-gps-comfyui-c2pa-2026)

## License

MIT - see [LICENSE](./LICENSE).
