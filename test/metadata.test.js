import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import {
    ATTRIBUTION_URL,
    auditToCsv,
    auditToJson,
    auditToMarkdown,
    crc32,
    detectImageFormat,
    gradePrivacyRisk,
    inspectImageMetadata,
    stripImageMetadata,
    stripJpegMetadata,
    stripPngMetadata,
    stripWebpMetadata,
} from '../src/index.js';

const encoder = new TextEncoder();

function concat(parts) {
    const total = parts.reduce((acc, p) => acc + p.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

function u16be(n) {
    return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

function u32be(n) {
    return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function u16le(n) {
    return new Uint8Array([n & 0xff, (n >>> 8) & 0xff]);
}

function u32le(n) {
    return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

function u24le(n) {
    return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff]);
}

/**
 * Build a valid little-endian TIFF EXIF block for test fixtures.
 */
function buildTiffExif({
    make = 'Fujifilm',
    model = 'X-T5',
    software = 'Capture One 23',
    dateTime = '2026:12:05 14:22:10',
    orientation = 1,
    artist = null,
    copyright = null,
    bodySerial = null,
    dateTimeOriginal = null,
    exposure = null, // [num, den]
    fNumber = null,  // [num, den]
    iso = null,
    focal = null,    // [num, den]
    userComment = null,
    gps = null,      // { latRef, latDms: [[n,d],[n,d],[n,d]], lonRef, lonDms: [[n,d],[n,d],[n,d]], altRef, alt: [n,d] }
} = {}) {
    const out = [];
    let cursor = 8; // after II*\0 + IFD0 offset

    const ifd0Entries = [];
    const exifEntries = [];
    const gpsEntries = [];
    const extraBlocks = [];

    function pushBytes(bytes) {
        const off = cursor;
        extraBlocks.push(bytes);
        cursor += bytes.length;
        return off;
    }

    function addAscii(entries, tag, str) {
        if (!str) return;
        const b = encoder.encode(`${str}\0`);
        if (b.length <= 4) {
            const inline = new Uint8Array(4);
            inline.set(b, 0);
            entries.push({ tag, type: 2, count: b.length, inline });
        } else {
            const off = pushBytes(b);
            entries.push({ tag, type: 2, count: b.length, offset: off });
        }
    }

    function addShort(entries, tag, val) {
        if (val == null) return;
        const inline = new Uint8Array(4);
        inline.set(u16le(val), 0);
        entries.push({ tag, type: 3, count: 1, inline });
    }

    function addLong(entries, tag, val) {
        const inline = u32le(val);
        entries.push({ tag, type: 4, count: 1, inline });
    }

    function addRationals(entries, tag, pairs) {
        const buf = concat(pairs.map(([n, d]) => concat([u32le(n), u32le(d)])));
        const off = pushBytes(buf);
        entries.push({ tag, type: 5, count: pairs.length, offset: off });
    }

    // Reserve IFD0 table first? Easier to compute IFD0 size up front!
    if (make) ifd0Entries.push({ kind: 'ascii', tag: 0x010f, val: make });
    if (model) ifd0Entries.push({ kind: 'ascii', tag: 0x0110, val: model });
    if (orientation != null) ifd0Entries.push({ kind: 'short', tag: 0x0112, val: orientation });
    if (software) ifd0Entries.push({ kind: 'ascii', tag: 0x0131, val: software });
    if (dateTime) ifd0Entries.push({ kind: 'ascii', tag: 0x0132, val: dateTime });
    if (artist) ifd0Entries.push({ kind: 'ascii', tag: 0x013b, val: artist });
    if (copyright) ifd0Entries.push({ kind: 'ascii', tag: 0x8298, val: copyright });

    const hasExifSub = Boolean(dateTimeOriginal || exposure || fNumber || iso || focal || bodySerial || userComment);
    const hasGpsSub = Boolean(gps);
    if (hasExifSub) ifd0Entries.push({ kind: 'ptr', tag: 0x8769 });
    if (hasGpsSub) ifd0Entries.push({ kind: 'ptr', tag: 0x8825 });

    const ifd0Offset = 8;
    const ifd0Size = 2 + ifd0Entries.length * 12 + 4;
    cursor = ifd0Offset + ifd0Size;

    const resolvedIfd0 = [];
    for (const item of ifd0Entries) {
        if (item.kind === 'ascii') addAscii(resolvedIfd0, item.tag, item.val);
        else if (item.kind === 'short') addShort(resolvedIfd0, item.tag, item.val);
        else if (item.kind === 'ptr') resolvedIfd0.push({ tag: item.tag, type: 4, count: 1, placeholder: true });
    }

    let exifIfdOffset = 0;
    if (hasExifSub) {
        const exifPlan = [];
        if (exposure) exifPlan.push({ kind: 'rat', tag: 0x829a, val: [exposure] });
        if (fNumber) exifPlan.push({ kind: 'rat', tag: 0x829d, val: [fNumber] });
        if (iso != null) exifPlan.push({ kind: 'short', tag: 0x8827, val: iso });
        if (dateTimeOriginal) exifPlan.push({ kind: 'ascii', tag: 0x9003, val: dateTimeOriginal });
        if (focal) exifPlan.push({ kind: 'rat', tag: 0x920a, val: [focal] });
        if (userComment) exifPlan.push({ kind: 'uc', tag: 0x9286, val: userComment });
        if (bodySerial) exifPlan.push({ kind: 'ascii', tag: 0xa431, val: bodySerial });

        exifIfdOffset = cursor;
        cursor += 2 + exifPlan.length * 12 + 4;
        for (const item of exifPlan) {
            if (item.kind === 'ascii') addAscii(exifEntries, item.tag, item.val);
            else if (item.kind === 'short') addShort(exifEntries, item.tag, item.val);
            else if (item.kind === 'rat') addRationals(exifEntries, item.tag, item.val);
            else if (item.kind === 'uc') {
                const payload = concat([encoder.encode('ASCII\0\0\0'), encoder.encode(item.val)]);
                const off = pushBytes(payload);
                exifEntries.push({ tag: item.tag, type: 7, count: payload.length, offset: off });
            }
        }
    }

    let gpsIfdOffset = 0;
    if (hasGpsSub) {
        const gpsPlan = [
            { kind: 'ascii', tag: 0x0001, val: gps.latRef },
            { kind: 'rat', tag: 0x0002, val: gps.latDms },
            { kind: 'ascii', tag: 0x0003, val: gps.lonRef },
            { kind: 'rat', tag: 0x0004, val: gps.lonDms },
        ];
        if (gps.altRef != null) gpsPlan.push({ kind: 'byte', tag: 0x0005, val: gps.altRef });
        if (gps.alt) gpsPlan.push({ kind: 'rat', tag: 0x0006, val: [gps.alt] });

        gpsIfdOffset = cursor;
        cursor += 2 + gpsPlan.length * 12 + 4;
        for (const item of gpsPlan) {
            if (item.kind === 'ascii') addAscii(gpsEntries, item.tag, item.val);
            else if (item.kind === 'rat') addRationals(gpsEntries, item.tag, item.val);
            else if (item.kind === 'byte') {
                const inline = new Uint8Array(4);
                inline[0] = item.val & 0xff;
                gpsEntries.push({ tag: item.tag, type: 1, count: 1, inline });
            }
        }
    }

    for (const entry of resolvedIfd0) {
        if (entry.placeholder && entry.tag === 0x8769) {
            entry.inline = u32le(exifIfdOffset);
        } else if (entry.placeholder && entry.tag === 0x8825) {
            entry.inline = u32le(gpsIfdOffset);
        }
    }

    function encodeIfd(entries) {
        const parts = [u16le(entries.length)];
        for (const e of entries) {
            parts.push(u16le(e.tag));
            parts.push(u16le(e.type));
            parts.push(u32le(e.count));
            parts.push(e.inline ? e.inline : u32le(e.offset));
        }
        parts.push(u32le(0)); // next IFD = 0
        return concat(parts);
    }

    const totalLen = cursor;
    const tiff = new Uint8Array(totalLen);
    tiff.set(encoder.encode('II'), 0);
    tiff.set(u16le(0x002a), 2);
    tiff.set(u32le(ifd0Offset), 4);
    tiff.set(encodeIfd(resolvedIfd0), ifd0Offset);
    if (hasExifSub) tiff.set(encodeIfd(exifEntries), exifIfdOffset);
    if (hasGpsSub) tiff.set(encodeIfd(gpsEntries), gpsIfdOffset);

    let extraOff = ifd0Offset + ifd0Size +
        (hasExifSub ? (2 + exifEntries.length * 12 + 4) : 0) +
        (hasGpsSub ? (2 + gpsEntries.length * 12 + 4) : 0);
    // Actually we allocated extraBlocks sequentially right after each IFD header!
    // Let's write using exact offsets tracked per block: simpler to build an array placed at exact offsets!
    const finalBuf = new Uint8Array(cursor);
    finalBuf.set(tiff.subarray(0, ifd0Offset + ifd0Size), 0);
    if (hasExifSub) finalBuf.set(encodeIfd(exifEntries), exifIfdOffset);
    if (hasGpsSub) finalBuf.set(encodeIfd(gpsEntries), gpsIfdOffset);

    // Re-walk resolved entries to place data blocks at their exact recorded offsets
    const allEntries = [...resolvedIfd0, ...exifEntries, ...gpsEntries];
    let blockIdx = 0;
    for (const e of allEntries) {
        if (e.offset != null) {
            finalBuf.set(extraBlocks[blockIdx++], e.offset);
        }
    }
    return finalBuf;
}

/**
 * Build a valid ICC profile header with v2 'desc' tag.
 */
function buildIccProfile(name = 'Display P3') {
    const descAscii = encoder.encode(`${name}\0`);
    const descTagSize = 12 + descAscii.length;
    const descOffset = 128 + 4 + 12;
    const totalSize = descOffset + descTagSize;
    const icc = new Uint8Array(totalSize);
    icc.set(u32be(totalSize), 0);
    icc.set(encoder.encode('RGB '), 16);
    icc.set(encoder.encode('XYZ '), 20);
    icc.set(encoder.encode('acsp'), 36);
    icc.set(u32be(1), 128); // 1 tag
    icc.set(encoder.encode('desc'), 132);
    icc.set(u32be(descOffset), 136);
    icc.set(u32be(descTagSize), 140);
    icc.set(encoder.encode('desc'), descOffset);
    icc.set(u32be(descAscii.length), descOffset + 8);
    icc.set(descAscii, descOffset + 12);
    return icc;
}

function buildJpegSegment(markerByte, payload) {
    return concat([
        new Uint8Array([0xff, markerByte]),
        u16be(payload.length + 2),
        payload,
    ]);
}

function buildIptcApp13({ byline, city, country, keywords = [] }) {
    const datasets = [];
    const pushDataset = (ds, value) => {
        const b = encoder.encode(value);
        datasets.push(new Uint8Array([0x1c, 0x02, ds]));
        datasets.push(u16be(b.length));
        datasets.push(b);
    };
    if (byline) pushDataset(80, byline);
    if (city) pushDataset(90, city);
    if (country) pushDataset(101, country);
    for (const kw of keywords) pushDataset(25, kw);
    const iim = concat(datasets);
    const pad = iim.length % 2 ? new Uint8Array([0]) : new Uint8Array(0);
    return concat([
        encoder.encode('Photoshop 3.0\0'),
        encoder.encode('8BIM'),
        u16be(0x0404),
        new Uint8Array([0, 0]), // empty Pascal string padded to even length
        u32be(iim.length),
        iim,
        pad,
    ]);
}

function buildPngChunk(type, data) {
    const chunk = new Uint8Array(12 + data.length);
    chunk.set(u32be(data.length), 0);
    chunk.set(encoder.encode(type), 4);
    chunk.set(data, 8);
    const crc = crc32(chunk, 4, 8 + data.length);
    chunk.set(u32be(crc), 8 + data.length);
    return chunk;
}

function buildWebpChunk(fourcc, payload) {
    const pad = payload.length % 2 ? new Uint8Array([0]) : new Uint8Array(0);
    return concat([encoder.encode(fourcc), u32le(payload.length), payload, pad]);
}

test('JPEG: parses EXIF, GPS, XMP, ICC, APP11 C2PA, IPTC, COM and strips losslessly', () => {
    const tiff = buildTiffExif({
        make: 'Fujifilm',
        model: 'X-T5',
        software: 'Capture One 23',
        dateTime: '2026:12:05 14:22:10',
        artist: 'Jane Doe',
        copyright: 'Copyright 2026 Jane Doe',
        bodySerial: 'SN987654',
        dateTimeOriginal: '2026:12:05 14:22:10',
        exposure: [1, 250],
        fNumber: [28, 10],
        iso: 400,
        focal: [35, 1],
        gps: {
            latRef: 'N',
            latDms: [[47, 1], [22, 1], [3684, 100]],
            lonRef: 'E',
            lonDms: [[8, 1], [32, 1], [3012, 100]],
            altRef: 0,
            alt: [4085, 10],
        },
    });

    const xmpXml = `<x:xmpmeta xmlns:x="adobe:ns:meta/">
      <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
        <rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="Adobe Lightroom 7.1">
          <dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator>
          <dc:rights><rdf:Alt><rdf:li>All Rights Reserved</rdf:li></rdf:Alt></dc:rights>
        </rdf:Description>
      </rdf:RDF>
    </x:xmpmeta>`;

    const icc = buildIccProfile('Display P3');
    const app0 = buildJpegSegment(0xe0, concat([encoder.encode('JFIF\0'), new Uint8Array([1, 1, 0, 0, 1, 0, 1, 0, 0])]));
    const app1Exif = buildJpegSegment(0xe1, concat([encoder.encode('Exif\0\0'), tiff]));
    const app1Xmp = buildJpegSegment(0xe1, concat([encoder.encode('http://ns.adobe.com/xap/1.0/\0'), encoder.encode(xmpXml)]));
    const app2Icc = buildJpegSegment(0xe2, concat([encoder.encode('ICC_PROFILE\0'), new Uint8Array([1, 1]), icc]));
    const app11C2pa = buildJpegSegment(0xeb, encoder.encode('JP\x00\x00jumbc2pa.claim Adobe Firefly'));
    const app13Iptc = buildJpegSegment(0xed, buildIptcApp13({
        byline: 'Jane Doe',
        city: 'Zurich',
        country: 'Switzerland',
        keywords: ['street', 'architecture'],
    }));
    const com = buildJpegSegment(0xfe, encoder.encode('Shot on location in Zurich'));

    // SOF0 1920x1080 + DQT + DHT + SOS + entropy scan with stuffed FF 00 and RST0 FF D0 + EOI
    const dqt = buildJpegSegment(0xdb, new Uint8Array(65));
    const sof0 = buildJpegSegment(0xc0, concat([new Uint8Array([8]), u16be(1080), u16be(1920), new Uint8Array([3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0])]));
    const dht = buildJpegSegment(0xc4, new Uint8Array(32));
    const sos = buildJpegSegment(0xda, new Uint8Array([3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]));
    const scanData = new Uint8Array([0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd0, 0x78, 0x9a]);
    const eoi = new Uint8Array([0xff, 0xd9]);

    const jpegBytes = concat([
        new Uint8Array([0xff, 0xd8]),
        app0,
        app1Exif,
        app1Xmp,
        app2Icc,
        app11C2pa,
        app13Iptc,
        com,
        dqt,
        sof0,
        dht,
        sos,
        scanData,
        eoi,
    ]);

    assert.equal(detectImageFormat(jpegBytes), 'jpeg');
    const audit = inspectImageMetadata(jpegBytes, 'zurich-street.jpg');

    assert.equal(audit.format, 'jpeg');
    assert.equal(audit.width, 1920);
    assert.equal(audit.height, 1080);
    assert.equal(audit.riskGrade, 'HIGH');
    assert.equal(audit.exif.make, 'Fujifilm');
    assert.equal(audit.exif.model, 'X-T5');
    assert.equal(audit.exif.software, 'Capture One 23');
    assert.equal(audit.exif.orientation, 1);
    assert.equal(audit.exif.exposureTime, '1/250 s');
    assert.equal(audit.exif.fNumber, 2.8);
    assert.equal(audit.exif.iso, 400);
    assert.equal(audit.exif.focalLength, 35);
    assert.equal(audit.exif.bodySerialNumber, 'SN987654');
    assert.equal(audit.gps.latitude, 47.3769);
    assert.equal(audit.gps.longitude, 8.5417);
    assert.equal(audit.gps.latitudeRef, 'N');
    assert.equal(audit.gps.longitudeRef, 'E');
    assert.equal(audit.gps.altitude, 408.5);
    assert.equal(audit.xmp.creator, 'Jane Doe');
    assert.equal(audit.xmp.creatorTool, 'Adobe Lightroom 7.1');
    assert.equal(audit.icc.name, 'Display P3');
    assert.equal(audit.iptc.byline, 'Jane Doe');
    assert.equal(audit.iptc.city, 'Zurich');
    assert.equal(audit.iptc.country, 'Switzerland');
    assert.deepEqual(audit.iptc.keywords, ['street', 'architecture']);
    assert.deepEqual(audit.com, ['Shot on location in Zurich']);
    assert.equal(audit.c2pa.detected, true);

    // Default lossless strip removes ALL APP1..APP15 + COM
    const stripped = stripJpegMetadata(jpegBytes);
    assert.equal(stripped[0], 0xff);
    assert.equal(stripped[1], 0xd8);
    assert.equal(stripped[stripped.length - 2], 0xff);
    assert.equal(stripped[stripped.length - 1], 0xd9);
    assert.ok(stripped.length < jpegBytes.length);

    const cleanAudit = inspectImageMetadata(stripped, 'zurich-street.clean.jpg');
    assert.equal(cleanAudit.riskGrade, 'CLEAN');
    assert.equal(cleanAudit.width, 1920);
    assert.equal(cleanAudit.height, 1080);
    assert.equal(cleanAudit.exif, null);
    assert.equal(cleanAudit.gps, null);
    assert.equal(cleanAudit.xmp, null);
    assert.equal(cleanAudit.iptc, null);
    assert.equal(cleanAudit.icc, null);
    assert.deepEqual(cleanAudit.com, []);
    assert.equal(cleanAudit.c2pa.detected, false);
    assert.equal(cleanAudit.metadataChunks.length, 0);

    // Optional ICC preservation keeps Display P3 while still stripping all PII/EXIF/XMP/C2PA/IPTC/COM
    const strippedKeepIcc = stripJpegMetadata(jpegBytes, { preserveIcc: true });
    const iccAudit = inspectImageMetadata(strippedKeepIcc, 'zurich-street.icc.jpg');
    assert.equal(iccAudit.riskGrade, 'CLEAN');
    assert.equal(iccAudit.icc.name, 'Display P3');
    assert.equal(iccAudit.exif, null);
    assert.equal(iccAudit.gps, null);
    assert.equal(iccAudit.c2pa.detected, false);
});

test('PNG: parses ComfyUI prompt/workflow, zTXt SD parameters, iCCP, eXIf negative GPS, caBX and strips cleanly with valid CRC32', () => {
    const ihdrData = concat([u32be(1024), u32be(1024), new Uint8Array([8, 6, 0, 0, 0])]);
    const srgbData = new Uint8Array([0]);
    const iccRaw = buildIccProfile('sRGB IEC61966-2.1');
    const iccpData = concat([encoder.encode('sRGB IEC61966-2.1\0'), new Uint8Array([0]), zlib.deflateSync(iccRaw)]);
    const physData = concat([u32be(2835), u32be(2835), new Uint8Array([1])]);
    const timeData = concat([u16be(2026), new Uint8Array([12, 5, 17, 30, 0])]);

    const comfyPrompt = JSON.stringify({
        '3': {
            class_type: 'KSampler',
            inputs: { seed: 9912345, steps: 28, cfg: 6.5, sampler_name: 'dpmpp_2m', scheduler: 'karras' },
        },
        '4': {
            class_type: 'CheckpointLoaderSimple',
            inputs: { ckpt_name: 'flux1-dev-fp8.safetensors' },
        },
        '6': {
            class_type: 'CLIPTextEncode',
            inputs: { text: 'nordic glass cabin in snowy pine forest, golden hour' },
        },
    });
    const comfyWorkflow = JSON.stringify({
        nodes: [{ id: 3, type: 'KSampler' }, { id: 4, type: 'CheckpointLoaderSimple' }, { id: 6, type: 'CLIPTextEncode' }],
        links: [[1, 4, 0, 3, 0]],
    });
    const sdParams = 'editorial portrait, 85mm lens\nNegative prompt: blurry, lowres\nSteps: 30, Sampler: Euler a, CFG scale: 7, Seed: 4242, Size: 1024x1024, Model: juggernautXL';

    const pngExif = buildTiffExif({
        make: 'Sony',
        model: 'ILCE-7M4',
        gps: {
            latRef: 'S',
            latDms: [[34, 1], [36, 1], [1332, 100]], // -34.6037
            lonRef: 'W',
            lonDms: [[58, 1], [22, 1], [5376, 100]], // -58.3816
            altRef: 1,
            alt: [125, 10], // -12.5m below sea level
        },
    });

    const xmpText = '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>AI Studio Artist</dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>';
    const itxtXmpData = concat([
        encoder.encode('XML:com.adobe.xmp\0'),
        new Uint8Array([1, 0]), // compressed iTXt with zlib!
        encoder.encode('\0\0'),
        zlib.deflateSync(encoder.encode(xmpText)),
    ]);

    const fakeIdat = zlib.deflateSync(new Uint8Array(64));

    const pngBytes = concat([
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        buildPngChunk('IHDR', ihdrData),
        buildPngChunk('sRGB', srgbData),
        buildPngChunk('iCCP', iccpData),
        buildPngChunk('pHYs', physData),
        buildPngChunk('tIME', timeData),
        buildPngChunk('tEXt', encoder.encode(`prompt\0${comfyPrompt}`)),
        buildPngChunk('tEXt', encoder.encode(`workflow\0${comfyWorkflow}`)),
        buildPngChunk('zTXt', concat([encoder.encode('parameters\0'), new Uint8Array([0]), zlib.deflateSync(encoder.encode(sdParams))])),
        buildPngChunk('iTXt', itxtXmpData),
        buildPngChunk('eXIf', pngExif),
        buildPngChunk('caBX', encoder.encode('jumbc2pa.manifest trainedAlgorithmicMedia')),
        buildPngChunk('IDAT', fakeIdat),
        buildPngChunk('IEND', new Uint8Array(0)),
    ]);

    assert.equal(detectImageFormat(pngBytes), 'png');
    const audit = inspectImageMetadata(pngBytes, 'comfy-output.png');

    assert.equal(audit.format, 'png');
    assert.equal(audit.width, 1024);
    assert.equal(audit.height, 1024);
    assert.equal(audit.riskGrade, 'HIGH');
    assert.equal(audit.icc.name, 'sRGB IEC61966-2.1');
    assert.equal(audit.png.dpi.x, 72);
    assert.equal(audit.png.time, '2026-12-05T17:30:00Z');
    assert.equal(audit.aiMetadata.detected, true);
    assert.ok(audit.aiMetadata.generators.includes('ComfyUI'));
    assert.ok(audit.aiMetadata.generators.includes('Stable Diffusion / A1111'));
    assert.equal(audit.aiMetadata.comfyUi.promptNodeCount, 3);
    assert.equal(audit.aiMetadata.comfyUi.workflowNodeCount, 3);
    assert.deepEqual(audit.aiMetadata.comfyUi.models, ['flux1-dev-fp8.safetensors']);
    assert.equal(audit.aiMetadata.comfyUi.samplers[0].seed, 9912345);
    assert.equal(audit.aiMetadata.stableDiffusion.positivePrompt, 'editorial portrait, 85mm lens');
    assert.equal(audit.aiMetadata.stableDiffusion.negativePrompt, 'blurry, lowres');
    assert.equal(audit.aiMetadata.stableDiffusion.params.Steps, '30');
    assert.equal(audit.xmp.creator, 'AI Studio Artist');
    assert.equal(audit.gps.latitude, -34.6037);
    assert.equal(audit.gps.longitude, -58.3816);
    assert.equal(audit.gps.altitude, -12.5);
    assert.equal(audit.c2pa.detected, true);

    // Strip PNG metadata strictly (IHDR, PLTE, tRNS, IDAT, IEND)
    const stripped = stripPngMetadata(pngBytes);
    assert.equal(detectImageFormat(stripped), 'png');

    // Verify every output PNG chunk type & CRC32 checksum!
    const keptTypes = [];
    let pos = 8;
    while (pos + 12 <= stripped.length) {
        const len = (stripped[pos] << 24 | stripped[pos + 1] << 16 | stripped[pos + 2] << 8 | stripped[pos + 3]) >>> 0;
        const type = String.fromCharCode(...stripped.subarray(pos + 4, pos + 8));
        keptTypes.push(type);
        const expectedCrc = crc32(stripped, pos + 4, pos + 8 + len);
        const actualCrc = (stripped[pos + 8 + len] << 24 | stripped[pos + 9 + len] << 16 | stripped[pos + 10 + len] << 8 | stripped[pos + 11 + len]) >>> 0;
        assert.equal(actualCrc, expectedCrc, `CRC32 mismatch on chunk ${type}`);
        pos += 12 + len;
    }
    assert.deepEqual(keptTypes, ['IHDR', 'IDAT', 'IEND']);

    const cleanAudit = inspectImageMetadata(stripped, 'comfy-output.clean.png');
    assert.equal(cleanAudit.riskGrade, 'CLEAN');
    assert.equal(cleanAudit.width, 1024);
    assert.equal(cleanAudit.height, 1024);
    assert.equal(cleanAudit.exif, null);
    assert.equal(cleanAudit.gps, null);
    assert.equal(cleanAudit.xmp, null);
    assert.equal(cleanAudit.icc, null);
    assert.equal(cleanAudit.c2pa.detected, false);
    assert.equal(cleanAudit.aiMetadata.detected, false);
    assert.equal(cleanAudit.png.textChunks.length, 0);

    // Optional color chunks preservation (iCCP + sRGB) still grades CLEAN
    const strippedColor = stripPngMetadata(pngBytes, { preserveColorChunks: true });
    const colorAudit = inspectImageMetadata(strippedColor, 'comfy-output.icc.png');
    assert.equal(colorAudit.riskGrade, 'CLEAN');
    assert.equal(colorAudit.icc.name, 'sRGB IEC61966-2.1');
    assert.equal(colorAudit.aiMetadata.detected, false);
    assert.equal(colorAudit.c2pa.detected, false);

    // Verify PLTE + tRNS preservation on indexed PNG
    const indexedPng = concat([
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        buildPngChunk('IHDR', concat([u32be(16), u32be(16), new Uint8Array([8, 3, 0, 0, 0])])),
        buildPngChunk('PLTE', new Uint8Array([0, 0, 0, 255, 255, 255])),
        buildPngChunk('tRNS', new Uint8Array([0, 255])),
        buildPngChunk('tEXt', encoder.encode('Author\0Secret')),
        buildPngChunk('IDAT', fakeIdat),
        buildPngChunk('IEND', new Uint8Array(0)),
    ]);
    const indexedClean = stripPngMetadata(indexedPng);
    const idxTypes = [];
    let p2 = 8;
    while (p2 + 12 <= indexedClean.length) {
        const len = (indexedClean[p2] << 24 | indexedClean[p2 + 1] << 16 | indexedClean[p2 + 2] << 8 | indexedClean[p2 + 3]) >>> 0;
        idxTypes.push(String.fromCharCode(...indexedClean.subarray(p2 + 4, p2 + 8)));
        p2 += 12 + len;
    }
    assert.deepEqual(idxTypes, ['IHDR', 'PLTE', 'tRNS', 'IDAT', 'IEND']);
});

test('WebP: parses VP8X, ICCP, EXIF, XMP (with odd RIFF padding) and strips losslessly updating VP8X flags & RIFF size', () => {
    const vp8xPayload = new Uint8Array(10);
    vp8xPayload[0] = 0x40 | 0x20 | 0x10 | 0x08; // ICC + Alpha + EXIF + XMP
    vp8xPayload.set(u24le(800 - 1), 4);
    vp8xPayload.set(u24le(600 - 1), 7);

    const icc = buildIccProfile('Display P3');
    const alphPayload = new Uint8Array([0x00, 0x11, 0x22]); // odd length!
    const vp8Payload = new Uint8Array(12);
    vp8Payload[3] = 0x9d;
    vp8Payload[4] = 0x01;
    vp8Payload[5] = 0x2a;
    vp8Payload.set(u16le(800), 6);
    vp8Payload.set(u16le(600), 8);

    const exifTiff = buildTiffExif({
        make: 'Apple',
        model: 'iPhone 16 Pro',
        software: '18.1',
        gps: {
            latRef: 'N',
            latDms: [[37, 1], [46, 1], [2964, 100]], // 37.7749
            lonRef: 'W',
            lonDms: [[122, 1], [25, 1], [984, 100]], // -122.4194
        },
    });
    const xmpOdd = encoder.encode('<x:xmpmeta><rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>WebP Author</dc:creator></rdf:Description><!-- c2pa.claim --></x:xmpmeta>');
    assert.equal(xmpOdd.length % 2, 1, 'Fixture XMP should be odd-length to verify RIFF padding');

    const body = concat([
        buildWebpChunk('VP8X', vp8xPayload),
        buildWebpChunk('ICCP', icc),
        buildWebpChunk('ALPH', alphPayload),
        buildWebpChunk('VP8 ', vp8Payload),
        buildWebpChunk('EXIF', exifTiff),
        buildWebpChunk('XMP ', xmpOdd),
    ]);
    const webpBytes = concat([encoder.encode('RIFF'), u32le(body.length + 4), encoder.encode('WEBP'), body]);

    assert.equal(detectImageFormat(webpBytes), 'webp');
    const audit = inspectImageMetadata(webpBytes, 'product-hero.webp');
    assert.equal(audit.width, 800);
    assert.equal(audit.height, 600);
    assert.equal(audit.riskGrade, 'HIGH');
    assert.equal(audit.webp.features.hasIcc, true);
    assert.equal(audit.webp.features.hasAlpha, true);
    assert.equal(audit.webp.features.hasExif, true);
    assert.equal(audit.webp.features.hasXmp, true);
    assert.equal(audit.icc.name, 'Display P3');
    assert.equal(audit.gps.latitude, 37.7749);
    assert.equal(audit.gps.longitude, -122.4194);
    assert.equal(audit.xmp.creator, 'WebP Author');
    assert.equal(audit.c2pa.detected, true);

    const stripped = stripWebpMetadata(webpBytes);
    assert.equal(detectImageFormat(stripped), 'webp');
    const riffSize = stripped[4] | (stripped[5] << 8) | (stripped[6] << 16) | (stripped[7] << 24);
    assert.equal(riffSize >>> 0, stripped.length - 8);

    const cleanAudit = inspectImageMetadata(stripped, 'product-hero.clean.webp');
    assert.equal(cleanAudit.riskGrade, 'CLEAN');
    assert.equal(cleanAudit.width, 800);
    assert.equal(cleanAudit.height, 600);
    assert.equal(cleanAudit.webp.features.hasAlpha, true);
    assert.equal(cleanAudit.webp.features.hasExif, false);
    assert.equal(cleanAudit.webp.features.hasXmp, false);
    assert.equal(cleanAudit.webp.features.hasIcc, false);
    assert.equal(cleanAudit.exif, null);
    assert.equal(cleanAudit.gps, null);
    assert.equal(cleanAudit.xmp, null);
    assert.equal(cleanAudit.c2pa.detected, false);

    // Non-alpha WebP with EXIF+XMP drops VP8X cleanly into RFC 9649 Simple WebP
    const simpleVp8x = new Uint8Array(10);
    simpleVp8x[0] = 0x10 | 0x08;
    simpleVp8x.set(u24le(800 - 1), 4);
    simpleVp8x.set(u24le(600 - 1), 7);
    const simpleBody = concat([
        buildWebpChunk('VP8X', simpleVp8x),
        buildWebpChunk('VP8 ', vp8Payload),
        buildWebpChunk('EXIF', exifTiff),
    ]);
    const simpleMetaWebp = concat([encoder.encode('RIFF'), u32le(simpleBody.length + 4), encoder.encode('WEBP'), simpleBody]);
    const simpleStripped = stripImageMetadata(simpleMetaWebp);
    assert.equal(simpleStripped.format, 'webp');
    const simpleAudit = inspectImageMetadata(simpleStripped.bytes, 'simple.webp');
    assert.equal(simpleAudit.riskGrade, 'CLEAN');
    assert.deepEqual(simpleAudit.webp.chunks, ['VP8 ']);
    assert.equal(simpleAudit.width, 800);
    assert.equal(simpleAudit.height, 600);
});

test('Grading & Citations: MEDIUM grade, Markdown/JSON attribution, and formula-safe CSV injection defense', () => {
    const mediumTiff = buildTiffExif({
        make: 'Canon',
        model: 'EOS R5',
        software: 'Firmware 1.9.0',
        dateTime: '2026:11:01 09:00:00',
    });
    const mediumWebpBody = concat([
        buildWebpChunk('VP8 ', (() => {
            const b = new Uint8Array(12);
            b[3] = 0x9d; b[4] = 0x01; b[5] = 0x2a;
            b.set(u16le(320), 6); b.set(u16le(240), 8);
            return b;
        })()),
        buildWebpChunk('EXIF', mediumTiff),
    ]);
    const mediumWebp = concat([encoder.encode('RIFF'), u32le(mediumWebpBody.length + 4), encoder.encode('WEBP'), mediumWebpBody]);
    const mediumAudit = inspectImageMetadata(mediumWebp, '=cmd|"/C calc"!A0.webp');
    assert.equal(mediumAudit.riskGrade, 'MEDIUM');
    assert.equal(gradePrivacyRisk(mediumAudit).riskGrade, 'MEDIUM');

    const dangerousAudit = {
        ...mediumAudit,
        filename: '=HYPERLINK("http://evil.example","leak")',
        gps: { latitude: 37.7749, longitude: -122.4194, altitude: -5.2 },
        summary: { ...mediumAudit.summary, hasGps: true },
        exif: { ...mediumAudit.exif, software: '+1+1', make: ' -test' },
        xmp: { creator: '@SUM(A1:A2)' },
    };

    const md = auditToMarkdown([mediumAudit, dangerousAudit]);
    assert.ok(md.includes(ATTRIBUTION_URL));
    assert.ok(md.includes('| File | Format |'));

    const json = JSON.parse(auditToJson([mediumAudit, dangerousAudit]));
    assert.equal(json.source, ATTRIBUTION_URL);
    assert.equal(json.summary.totalFiles, 2);
    assert.equal(json.summary.mediumRisk, 2);

    const csv = auditToCsv([dangerousAudit]);
    const lines = csv.trim().split('\r\n');
    assert.equal(lines.length, 2);
    assert.ok(lines[1].includes(`"'=HYPERLINK(`));
    assert.ok(lines[1].includes("'+1+1"));
    assert.ok(lines[1].includes("'@SUM(A1:A2)"));
    assert.ok(lines[1].includes(',37.7749,-122.4194,-5.2,'));
    assert.ok(lines[1].endsWith(ATTRIBUTION_URL));
});

test('Edge cases: NovelAI, Midjourney, large dynamic & stored zlib zTXt, big-endian MM EXIF, multi-chunk ICC, progressive JPEG, CLEAN input', () => {
    // 1. Large dynamic-Huffman ComfyUI zTXt (>15KB) + NovelAI & stored-block zlib (level 0)
    const largePromptObj = {};
    for (let i = 1; i <= 60; i += 1) {
        largePromptObj[String(i)] = {
            class_type: i === 1 ? 'CheckpointLoaderSimple' : (i === 2 ? 'KSampler' : 'CLIPTextEncode'),
            inputs: i === 1
                ? { ckpt_name: 'sd_xl_base_1.0.safetensors' }
                : (i === 2 ? { seed: 777, steps: 25, cfg: 7, sampler_name: 'euler' } : { text: `token_${i}_alpine_sunset_reflection` }),
        };
    }
    const largeZtxt = concat([
        encoder.encode('prompt\0'),
        new Uint8Array([0]),
        zlib.deflateSync(encoder.encode(JSON.stringify(largePromptObj)), { level: 9 }),
    ]);
    const storedZtxt = concat([
        encoder.encode('Comment\0'),
        new Uint8Array([0]),
        zlib.deflateSync(encoder.encode(JSON.stringify({ uc: 'bad hands', steps: 28, scale: 5.5, seed: 12345 })), { level: 0 }),
    ]);
    const ihdr = concat([u32be(64), u32be(64), new Uint8Array([8, 2, 0, 0, 0])]);
    const idat = zlib.deflateSync(new Uint8Array(32));
    const novelPng = concat([
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        buildPngChunk('IHDR', ihdr),
        buildPngChunk('tEXt', encoder.encode('Software\0NovelAI')),
        buildPngChunk('tEXt', encoder.encode('Description\x001girl, alpine lake, golden hour')),
        buildPngChunk('zTXt', storedZtxt),
        buildPngChunk('zTXt', largeZtxt),
        buildPngChunk('IDAT', idat),
        buildPngChunk('IEND', new Uint8Array(0)),
    ]);
    const novelAudit = inspectImageMetadata(novelPng, 'novel-comfy.png');
    assert.equal(novelAudit.riskGrade, 'HIGH');
    assert.ok(novelAudit.aiMetadata.generators.includes('NovelAI'));
    assert.ok(novelAudit.aiMetadata.generators.includes('ComfyUI'));
    assert.equal(novelAudit.aiMetadata.comfyUi.promptNodeCount, 60);
    assert.equal(novelAudit.aiMetadata.novelAi.comment.seed, 12345);
    assert.equal(inspectImageMetadata(stripPngMetadata(novelPng), 'clean.png').riskGrade, 'CLEAN');

    // 2. Uncompressed iTXt Midjourney + CLEAN baseline PNG
    const mjPng = concat([
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        buildPngChunk('IHDR', ihdr),
        buildPngChunk('iTXt', concat([
            encoder.encode('Description\0'),
            new Uint8Array([0, 0]),
            encoder.encode('\0\0'),
            encoder.encode('minimalist geometric owl logo --ar 1:1 --v 6.1 Job ID: 12345678-1234-1234-1234-1234567890ab'),
        ])),
        buildPngChunk('IDAT', idat),
        buildPngChunk('IEND', new Uint8Array(0)),
    ]);
    const mjAudit = inspectImageMetadata(mjPng, 'mj.png');
    assert.equal(mjAudit.riskGrade, 'HIGH');
    assert.ok(mjAudit.aiMetadata.generators.includes('Midjourney'));
    assert.equal(mjAudit.aiMetadata.midjourney.jobId, '12345678-1234-1234-1234-1234567890ab');

    // 3. Big-endian (MM) TIFF EXIF in JPEG + multi-chunk APP2 ICC + progressive multi-SOS + post-EOI trailing junk
    const mmExif = new Uint8Array([
        0x4d, 0x4d, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08, // MM* + IFD0 offset 8
        0x00, 0x02, // 2 tags
        0x01, 0x0f, 0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x26, // Make "Nikon\0" at 0x26 (38)
        0x01, 0x12, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, // Orientation = 6 (big-endian inline)
        0x00, 0x00, 0x00, 0x00, // next IFD = 0
        0x4e, 0x69, 0x6b, 0x6f, 0x6e, 0x00, // "Nikon\0" at offset 38
    ]);
    const fullIcc = buildIccProfile('Adobe RGB (1998)');
    const half = Math.floor(fullIcc.length / 2);
    const app2Chunk1 = buildJpegSegment(0xe2, concat([encoder.encode('ICC_PROFILE\0'), new Uint8Array([1, 2]), fullIcc.subarray(0, half)]));
    const app2Chunk2 = buildJpegSegment(0xe2, concat([encoder.encode('ICC_PROFILE\0'), new Uint8Array([2, 2]), fullIcc.subarray(half)]));
    const progJpeg = concat([
        new Uint8Array([0xff, 0xd8]),
        buildJpegSegment(0xe1, concat([encoder.encode('Exif\0\0'), mmExif])),
        app2Chunk2, // out-of-order chunk 2 before chunk 1 to test sorting!
        app2Chunk1,
        buildJpegSegment(0xc2, concat([new Uint8Array([8]), u16be(512), u16be(768), new Uint8Array([3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0])])),
        buildJpegSegment(0xda, new Uint8Array([1, 1, 0, 0, 0, 1])),
        new Uint8Array([0x11, 0x22, 0xff, 0x00, 0x33]),
        buildJpegSegment(0xda, new Uint8Array([1, 1, 0, 1, 63, 0])),
        new Uint8Array([0x44, 0x55]),
        new Uint8Array([0xff, 0xd9]),
        encoder.encode('TRAILING_POLYGLOT_JUNK'),
    ]);
    const progAudit = inspectImageMetadata(progJpeg, 'progressive.jpg');
    assert.equal(progAudit.width, 768);
    assert.equal(progAudit.height, 512);
    assert.equal(progAudit.riskGrade, 'MEDIUM');
    assert.equal(progAudit.exif.make, 'Nikon');
    assert.equal(progAudit.exif.orientation, 6);
    assert.equal(progAudit.icc.name, 'Adobe RGB (1998)');

    const progCleanIcc = stripJpegMetadata(progJpeg, { preserveIcc: true });
    assert.equal(progCleanIcc[progCleanIcc.length - 2], 0xff);
    assert.equal(progCleanIcc[progCleanIcc.length - 1], 0xd9);
    const progCleanAudit = inspectImageMetadata(progCleanIcc, 'progressive.clean.jpg');
    assert.equal(progCleanAudit.riskGrade, 'CLEAN');
    assert.equal(progCleanAudit.width, 768);
    assert.equal(progCleanAudit.height, 512);
    assert.equal(progCleanAudit.icc.name, 'Adobe RGB (1998)');
    assert.equal(progCleanAudit.exif.orientation, 6);
    assert.equal(progCleanAudit.exif.make, null);
});

test('CLI: inspect (--json, --md, --csv) and strip (default ICC preserve + --drop-icc) end-to-end smoke test', () => {
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const cliPath = path.resolve(testDir, '../bin/cli.mjs');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'imi-cli-smoke-'));

    try {
        const tiff = buildTiffExif({
            make: 'Leica',
            model: 'Q3',
            software: 'Leica Fotos',
            artist: 'Test Photographer',
            gps: {
                latRef: 'N',
                latDms: [[47, 1], [22, 1], [3684, 100]],
                lonRef: 'E',
                lonDms: [[8, 1], [32, 1], [3012, 100]],
            },
        });
        const icc = buildIccProfile('Display P3');
        const jpegIn = concat([
            new Uint8Array([0xff, 0xd8]),
            buildJpegSegment(0xe1, concat([encoder.encode('Exif\0\0'), tiff])),
            buildJpegSegment(0xe2, concat([encoder.encode('ICC_PROFILE\0'), new Uint8Array([1, 1]), icc])),
            buildJpegSegment(0xc0, concat([new Uint8Array([8]), u16be(320), u16be(480), new Uint8Array([3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0])])),
            buildJpegSegment(0xda, new Uint8Array([3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0])),
            new Uint8Array([0x12, 0x34, 0xff, 0xd9]),
        ]);

        const pngExif = buildTiffExif({ make: 'Canon', model: 'R6' });
        const pngIn = concat([
            new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
            buildPngChunk('IHDR', concat([u32be(128), u32be(128), new Uint8Array([8, 6, 0, 0, 0])])),
            buildPngChunk('iCCP', concat([encoder.encode('Display P3\0'), new Uint8Array([0]), zlib.deflateSync(icc)])),
            buildPngChunk('tEXt', encoder.encode('parameters\0cyberpunk alley\nNegative prompt: blurry\nSteps: 20, Sampler: Euler, Seed: 101')),
            buildPngChunk('eXIf', pngExif),
            buildPngChunk('caBX', encoder.encode('jumbc2pa.claim')),
            buildPngChunk('IDAT', zlib.deflateSync(new Uint8Array(16))),
            buildPngChunk('IEND', new Uint8Array(0)),
        ]);

        const jpgPath = path.join(tmpDir, 'sample.jpg');
        const pngPath = path.join(tmpDir, 'sample.png');
        const jpgCleanIccPath = path.join(tmpDir, 'sample.clean-icc.jpg');
        const jpgStrictPath = path.join(tmpDir, 'sample.strict.jpg');
        const pngStrictPath = path.join(tmpDir, 'sample.strict.png');

        fs.writeFileSync(jpgPath, jpegIn);
        fs.writeFileSync(pngPath, pngIn);

        const jsonOut = execFileSync(process.execPath, [cliPath, 'inspect', jpgPath, pngPath, '--json'], { encoding: 'utf8' });
        const parsedJson = JSON.parse(jsonOut);
        assert.equal(parsedJson.source, ATTRIBUTION_URL);
        assert.equal(parsedJson.summary.totalFiles, 2);
        assert.equal(parsedJson.summary.highRisk, 2);
        assert.equal(parsedJson.files[0].gps.latitude, 47.3769);
        assert.equal(parsedJson.files[1].aiMetadata.detected, true);
        assert.equal(parsedJson.files[1].c2pa.detected, true);

        const mdOut = execFileSync(process.execPath, [cliPath, 'inspect', jpgPath, '--md'], { encoding: 'utf8' });
        assert.ok(mdOut.includes('# Image Metadata & Privacy Audit'));
        assert.ok(mdOut.includes('sample.jpg'));
        assert.ok(mdOut.includes(ATTRIBUTION_URL));

        const csvOut = execFileSync(process.execPath, [cliPath, 'inspect', pngPath, '--csv'], { encoding: 'utf8' });
        assert.ok(csvOut.startsWith('filename,format,'));
        assert.ok(csvOut.includes('Stable Diffusion / A1111'));
        assert.ok(csvOut.includes(ATTRIBUTION_URL));

        const stripPreserveOut = execFileSync(process.execPath, [cliPath, 'strip', jpgPath, jpgCleanIccPath], { encoding: 'utf8' });
        assert.ok(stripPreserveOut.includes('ICC preserved when present'));
        const jpgKeepIccAudit = inspectImageMetadata(fs.readFileSync(jpgCleanIccPath), 'sample.clean-icc.jpg');
        assert.equal(jpgKeepIccAudit.riskGrade, 'CLEAN');
        assert.equal(jpgKeepIccAudit.exif, null);
        assert.equal(jpgKeepIccAudit.gps, null);
        assert.equal(jpgKeepIccAudit.icc.name, 'Display P3');

        const stripDropOut = execFileSync(process.execPath, [cliPath, 'strip', jpgPath, jpgStrictPath, '--drop-icc'], { encoding: 'utf8' });
        assert.ok(stripDropOut.includes('ICC dropped'));
        const jpgStrictAudit = inspectImageMetadata(fs.readFileSync(jpgStrictPath), 'sample.strict.jpg');
        assert.equal(jpgStrictAudit.riskGrade, 'CLEAN');
        assert.equal(jpgStrictAudit.icc, null);
        assert.equal(jpgStrictAudit.exif, null);

        execFileSync(process.execPath, [cliPath, 'strip', pngPath, pngStrictPath, '--drop-icc'], { encoding: 'utf8' });
        const pngStrictAudit = inspectImageMetadata(fs.readFileSync(pngStrictPath), 'sample.strict.png');
        assert.equal(pngStrictAudit.riskGrade, 'CLEAN');
        assert.equal(pngStrictAudit.icc, null);
        assert.equal(pngStrictAudit.aiMetadata.detected, false);
        assert.equal(pngStrictAudit.c2pa.detected, false);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('Hardening: JPEG Orientation 2..8 preservation and APP14 Adobe CMYK preservation', () => {
    const sof0 = buildJpegSegment(0xc0, concat([new Uint8Array([8]), u16be(240), u16be(320), new Uint8Array([4, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0, 4, 0x11, 0])]));
    const sos = buildJpegSegment(0xda, new Uint8Array([4, 1, 0, 2, 0x11, 3, 0x11, 4, 0x11, 0, 63, 0]));
    const adobeApp14 = buildJpegSegment(0xee, concat([encoder.encode('Adobe\0'), new Uint8Array([0, 100, 0, 0, 0, 2])]));
    const customApp14 = buildJpegSegment(0xee, encoder.encode('CustomVendor14'));

    for (const ori of [2, 3, 4, 5, 6, 7, 8]) {
        const tiff = buildTiffExif({
            make: 'Canon',
            model: 'EOS R5',
            orientation: ori,
            gps: {
                latRef: 'N',
                latDms: [[47, 1], [0, 1], [0, 1]],
                lonRef: 'E',
                lonDms: [[8, 1], [0, 1], [0, 1]],
            },
        });
        const jpg = concat([
            new Uint8Array([0xff, 0xd8]),
            buildJpegSegment(0xe1, concat([encoder.encode('Exif\0\0'), tiff])),
            adobeApp14,
            customApp14,
            sof0,
            sos,
            new Uint8Array([0x12, 0x34, 0xff, 0xd9]),
        ]);

        const result = stripImageMetadata(jpg);
        assert.equal(result.orientationPreserved, ori);

        const cleanAudit = inspectImageMetadata(result.bytes, `ori-${ori}.jpg`);
        assert.equal(cleanAudit.riskGrade, 'CLEAN');
        assert.equal(cleanAudit.exif.orientation, ori);
        assert.equal(cleanAudit.exif.make, null);
        assert.equal(cleanAudit.gps, null);
        assert.ok(cleanAudit.metadataChunks.includes('APP14 (Adobe)'));
        assert.ok(!cleanAudit.metadataChunks.includes('APP14'));
    }

    // Orientation 1 (default) is not emitted as an APP1 segment
    const ori1Jpg = concat([
        new Uint8Array([0xff, 0xd8]),
        buildJpegSegment(0xe1, concat([encoder.encode('Exif\0\0'), buildTiffExif({ make: 'Canon', orientation: 1 })])),
        adobeApp14,
        sof0,
        sos,
        new Uint8Array([0x12, 0x34, 0xff, 0xd9]),
    ]);
    const ori1Res = stripImageMetadata(ori1Jpg);
    assert.equal(ori1Res.orientationPreserved, null);
    const ori1Audit = inspectImageMetadata(ori1Res.bytes, 'ori-1.jpg');
    assert.equal(ori1Audit.riskGrade, 'CLEAN');
    assert.equal(ori1Audit.exif, null);
    assert.ok(ori1Audit.metadataChunks.includes('APP14 (Adobe)'));
});

test('Hardening: PNG APNG acTL and HDR cICP preservation with strict metadata blocklist', () => {
    const ihdr = concat([u32be(64), u32be(64), new Uint8Array([8, 6, 0, 0, 0])]);
    const cicp = new Uint8Array([9, 16, 0, 1]); // BT.2100 PQ
    const actl = concat([u32be(2), u32be(0)]); // 2 frames, infinite loop
    const fctl = new Uint8Array(26);
    const fdat = concat([u32be(1), zlib.deflateSync(new Uint8Array(16))]);
    const iccp = concat([encoder.encode('Display P3\0'), new Uint8Array([0]), zlib.deflateSync(buildIccProfile('Display P3'))]);
    const phys = concat([u32be(2835), u32be(2835), new Uint8Array([1])]);
    const fakeIdat = zlib.deflateSync(new Uint8Array(16));

    const pngBytes = concat([
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        buildPngChunk('IHDR', ihdr),
        buildPngChunk('cICP', cicp),
        buildPngChunk('acTL', actl),
        buildPngChunk('iCCP', iccp),
        buildPngChunk('pHYs', phys),
        buildPngChunk('tEXt', encoder.encode('Author\0Hidden')),
        buildPngChunk('tIME', concat([u16be(2026), new Uint8Array([12, 6, 10, 0, 0])])),
        buildPngChunk('eXIf', buildTiffExif({ make: 'Sony' })),
        buildPngChunk('caBX', encoder.encode('jumbc2pa.claim')),
        buildPngChunk('fcTL', fctl),
        buildPngChunk('IDAT', fakeIdat),
        buildPngChunk('fdAT', fdat),
        buildPngChunk('IEND', new Uint8Array(0)),
    ]);

    const strippedDefault = stripPngMetadata(pngBytes);
    const defaultTypes = [];
    let pos = 8;
    while (pos + 12 <= strippedDefault.length) {
        const len = (strippedDefault[pos] << 24 | strippedDefault[pos + 1] << 16 | strippedDefault[pos + 2] << 8 | strippedDefault[pos + 3]) >>> 0;
        const type = String.fromCharCode(...strippedDefault.subarray(pos + 4, pos + 8));
        defaultTypes.push(type);
        const expectedCrc = crc32(strippedDefault, pos + 4, pos + 8 + len);
        const actualCrc = (strippedDefault[pos + 8 + len] << 24 | strippedDefault[pos + 9 + len] << 16 | strippedDefault[pos + 10 + len] << 8 | strippedDefault[pos + 11 + len]) >>> 0;
        assert.equal(actualCrc, expectedCrc, `CRC32 mismatch on ${type}`);
        pos += 12 + len;
    }
    assert.deepEqual(defaultTypes, ['IHDR', 'cICP', 'acTL', 'fcTL', 'IDAT', 'fdAT', 'IEND']);
    assert.equal(inspectImageMetadata(strippedDefault, 'apng-hdr.clean.png').riskGrade, 'CLEAN');

    const strippedKeepIcc = stripPngMetadata(pngBytes, { preserveIcc: true });
    const iccAudit = inspectImageMetadata(strippedKeepIcc, 'apng-hdr.icc.png');
    assert.equal(iccAudit.riskGrade, 'CLEAN');
    assert.equal(iccAudit.icc.name, 'Display P3');
    assert.equal(iccAudit.png.dpi.x, 72);
});

test('Hardening: Spanish "imagen" and Photoshop non-false-positive, plus Markdown cell escaping', () => {
    const xmpBenign = `<x:xmpmeta xmlns:x="adobe:ns:meta/">
      <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
        <rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="Adobe Photoshop 25.0 (Macintosh)">
          <dc:description><rdf:Alt><rdf:li>imagen de producto sin ia</rdf:li></rdf:Alt></dc:description>
        </rdf:Description>
      </rdf:RDF>
    </x:xmpmeta>`;
    const benignJpeg = concat([
        new Uint8Array([0xff, 0xd8]),
        buildJpegSegment(0xe1, concat([encoder.encode('http://ns.adobe.com/xap/1.0/\0'), encoder.encode(xmpBenign)])),
        buildJpegSegment(0xeb, encoder.encode('JP\x00\x00jumbc2pa.actions digitalCapture Edited in Photoshop CC, descripcion de imagen')),
        buildJpegSegment(0xc0, concat([new Uint8Array([8]), u16be(100), u16be(100), new Uint8Array([3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0])])),
        buildJpegSegment(0xda, new Uint8Array([3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0])),
        new Uint8Array([0x12, 0x34, 0xff, 0xd9]),
    ]);
    const benignAudit = inspectImageMetadata(benignJpeg, 'foto-ps.jpg');
    assert.equal(benignAudit.aiMetadata.detected, false);
    assert.deepEqual(benignAudit.aiMetadata.generators, []);
    assert.ok(!benignAudit.c2pa.hints.includes('Adobe Firefly / Content Credentials'));
    assert.ok(!benignAudit.c2pa.hints.includes('Google / Imagen'));

    // Real Google Imagen marker in XMP is still detected
    const xmpImagen = `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="Google Imagen 3"/></rdf:RDF></x:xmpmeta>`;
    const imagenJpeg = concat([
        new Uint8Array([0xff, 0xd8]),
        buildJpegSegment(0xe1, concat([encoder.encode('http://ns.adobe.com/xap/1.0/\0'), encoder.encode(xmpImagen)])),
        buildJpegSegment(0xc0, concat([new Uint8Array([8]), u16be(100), u16be(100), new Uint8Array([3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0])])),
        buildJpegSegment(0xda, new Uint8Array([3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0])),
        new Uint8Array([0x12, 0x34, 0xff, 0xd9]),
    ]);
    const imagenAudit = inspectImageMetadata(imagenJpeg, 'imagen3.jpg');
    assert.equal(imagenAudit.aiMetadata.detected, true);
    assert.ok(imagenAudit.aiMetadata.generators.includes('Google Imagen'));

    // Markdown cell escaping prevents table/link injection and newline breaks
    const mdInjectedAudit = {
        ...benignAudit,
        filename: 'bad|name_[x]!`code`\nline2.jpg',
        exif: { make: 'Cam|A', model: 'M[1]', software: 'Soft!ware`v1`\\test' },
        riskReasons: ['Reason | with [link](http://evil) and `tick`!\nnewline'],
    };
    const md = auditToMarkdown([mdInjectedAudit]);
    const tableRow = md.split('\n').find((line) => line.startsWith('| bad'));
    assert.ok(tableRow, 'Expected escaped table row');
    assert.ok(tableRow.includes('bad\\|name_\\[x\\]\\!\\`code\\` line2.jpg'));
    assert.ok(tableRow.includes('Cam\\|A / M\\[1\\] / Soft\\!ware\\`v1\\`\\\\test'));
    const bulletLine = md.split('\n').find((line) => line.startsWith('- **bad'));
    assert.ok(bulletLine, 'Expected escaped risk reason bullet');
    assert.ok(bulletLine.includes('Reason \\| with \\[link\\](http://evil) and \\`tick\\`\\! newline'));
});
