/**
 * Apps66 Browser & Node Zero-Dependency Binary Image Metadata Inspector & Lossless Stripper
 * Supports JPEG (FFD8), PNG (89 50 4E 47), and WebP (RIFF....WEBP).
 * Pure ESM with zero external dependencies and zero network/filesystem calls.
 */

export const ATTRIBUTION_URL = 'https://apps66.com/image-metadata-inspector';
export const ATTRIBUTION_LINE = `Inspected locally via Apps66 Image Metadata Inspector (${ATTRIBUTION_URL})`;

const JPEG_SOI = 0xd8;
const JPEG_EOI = 0xd9;
const JPEG_SOS = 0xda;
const JPEG_COM = 0xfe;

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_CORE_CHUNKS = new Set(['IHDR', 'PLTE', 'tRNS', 'IDAT', 'IEND']);

const VP8X_FLAG_ICC = 0x40;
const VP8X_FLAG_ALPHA = 0x20;
const VP8X_FLAG_EXIF = 0x10;
const VP8X_FLAG_XMP = 0x08;
const VP8X_FLAG_ANIM = 0x04;

const MAX_INFLATE_BYTES = 16 * 1024 * 1024;
const MAX_FILE_INFLATE_BYTES = 32 * 1024 * 1024;
const MAX_XMP_CHARS = 1024 * 1024;

const PNG_METADATA_BLOCKLIST = new Set(['tEXt', 'zTXt', 'iTXt', 'eXIf', 'tIME', 'caBX']);
const PNG_COLOR_OR_DENSITY_CHUNKS = new Set(['iCCP', 'sRGB', 'gAMA', 'cHRM', 'pHYs']);

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const utf8StrictDecoder = new TextDecoder('utf-8', { fatal: true });
const latin1Decoder = new TextDecoder('latin1');
const utf16BeDecoder = new TextDecoder('utf-16be', { fatal: false });
const utf16LeDecoder = new TextDecoder('utf-16le', { fatal: false });
const textEncoder = new TextEncoder();

const CRC32_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let i = 0; i < 256; i += 1) {
        let c = i;
        for (let k = 0; k < 8; k += 1) {
            c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        }
        table[i] = c >>> 0;
    }
    return table;
})();

function asUint8Array(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) {
        return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    throw new TypeError('Expected Uint8Array, ArrayBuffer, or TypedArray view.');
}

function concatUint8Arrays(parts) {
    let total = 0;
    for (let i = 0; i < parts.length; i += 1) {
        total += parts[i].length;
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (let i = 0; i < parts.length; i += 1) {
        out.set(parts[i], offset);
        offset += parts[i].length;
    }
    return out;
}

export function crc32(bytes, start = 0, end = bytes.length) {
    let c = 0xffffffff;
    for (let i = start; i < end; i += 1) {
        c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
}

function readAscii(bytes, start, length) {
    const end = Math.min(bytes.length, start + length);
    let out = '';
    for (let i = start; i < end; i += 1) {
        out += String.fromCharCode(bytes[i]);
    }
    return out;
}

function readUint16BE(bytes, offset) {
    return (bytes[offset] << 8) | bytes[offset + 1];
}

function readUint32BE(bytes, offset) {
    return (
        ((bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3]) >>> 0
    );
}

function readUint32LE(bytes, offset) {
    return (
        (bytes[offset] |
        (bytes[offset + 1] << 8) |
        (bytes[offset + 2] << 16) |
        (bytes[offset + 3] << 24)) >>> 0
    );
}

function readUint24LE(bytes, offset) {
    return bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16);
}

function writeUint32BE(target, offset, value) {
    target[offset] = (value >>> 24) & 0xff;
    target[offset + 1] = (value >>> 16) & 0xff;
    target[offset + 2] = (value >>> 8) & 0xff;
    target[offset + 3] = value & 0xff;
}

function writeUint32LE(target, offset, value) {
    target[offset] = value & 0xff;
    target[offset + 1] = (value >>> 8) & 0xff;
    target[offset + 2] = (value >>> 16) & 0xff;
    target[offset + 3] = (value >>> 24) & 0xff;
}

function startsWithAscii(bytes, prefix, offset = 0) {
    if (offset + prefix.length > bytes.length) return false;
    for (let i = 0; i < prefix.length; i += 1) {
        if (bytes[offset + i] !== prefix.charCodeAt(i)) return false;
    }
    return true;
}

function decodeTextFlexible(bytes) {
    if (!bytes || bytes.length === 0) return '';
    try {
        return utf8StrictDecoder.decode(bytes);
    } catch {
        return latin1Decoder.decode(bytes);
    }
}

function trimNulls(str) {
    return String(str || '').replace(/\0+$/g, '').trim();
}

function decodeXmlEntities(str) {
    return String(str || '')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"')
        .replace(/&apos;/g, "'")
        .replace(/&amp;/g, '&')
        .replace(/&#(\d+);/g, (_, num) => String.fromCodePoint(Number(num)))
        .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)));
}

/**
 * Pure JS synchronous RFC 1950 / RFC 1951 zlib inflater for PNG zTXt, compressed iTXt, and iCCP.
 * Uses a doubling Uint8Array buffer bounded by maxBytes to prevent GC churn and zip-bomb RAM spikes.
 */
function inflateZlib(input, maxBytes = MAX_INFLATE_BYTES) {
    if (!input || input.length < 6 || maxBytes <= 0) return null;
    const cmf = input[0];
    const flg = input[1];
    if ((cmf & 0x0f) !== 8) return null;
    if (((cmf << 8) | flg) % 31 !== 0) return null;
    let bytePos = (flg & 0x20) ? 6 : 2;
    if (bytePos >= input.length) return null;

    let bitBuf = 0;
    let bitCount = 0;

    function readBits(n) {
        while (bitCount < n) {
            if (bytePos >= input.length) {
                throw new Error('Unexpected end of zlib stream');
            }
            bitBuf |= input[bytePos++] << bitCount;
            bitCount += 8;
        }
        const value = bitBuf & ((1 << n) - 1);
        bitBuf >>>= n;
        bitCount -= n;
        return value;
    }

    function alignToByte() {
        const drop = bitCount & 7;
        bitBuf >>>= drop;
        bitCount -= drop;
        bytePos -= bitCount >>> 3;
        bitBuf = 0;
        bitCount = 0;
    }

    function buildTable(lengths) {
        const counts = new Int32Array(16);
        for (let i = 0; i < lengths.length; i += 1) {
            const len = lengths[i];
            if (len > 15) throw new Error('Invalid Huffman bit length');
            counts[len] += 1;
        }
        const offsets = new Int32Array(16);
        let left = 1;
        for (let len = 1; len <= 15; len += 1) {
            left <<= 1;
            left -= counts[len];
            if (left < 0) throw new Error('Oversubscribed Huffman table');
            if (len < 15) {
                offsets[len + 1] = offsets[len] + counts[len];
            }
        }
        const symbols = new Uint16Array(lengths.length);
        for (let sym = 0; sym < lengths.length; sym += 1) {
            const len = lengths[sym];
            if (len !== 0) {
                symbols[offsets[len]++] = sym;
            }
        }
        return { counts, symbols };
    }

    function decodeSymbol(table) {
        let code = 0;
        let first = 0;
        let index = 0;
        for (let len = 1; len <= 15; len += 1) {
            code |= readBits(1);
            const count = table.counts[len];
            if (code - count < first) {
                return table.symbols[index + (code - first)];
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        throw new Error('Invalid Huffman symbol');
    }

    const fixedLitLengths = new Uint8Array(288);
    fixedLitLengths.fill(8, 0, 144);
    fixedLitLengths.fill(9, 144, 256);
    fixedLitLengths.fill(7, 256, 280);
    fixedLitLengths.fill(8, 280, 288);
    const fixedLitTable = buildTable(fixedLitLengths);
    const fixedDistTable = buildTable(new Uint8Array(32).fill(5));

    const LEN_BASE = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
    ];
    const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    const initialCap = Math.min(maxBytes, Math.max(256, input.length * 2));
    let out = new Uint8Array(initialCap);
    let outLen = 0;

    function ensureCapacity(extra) {
        if (outLen + extra > maxBytes) {
            throw new Error('Inflate output limit exceeded');
        }
        if (outLen + extra > out.length) {
            let nextCap = out.length * 2;
            while (nextCap < outLen + extra) nextCap *= 2;
            nextCap = Math.min(nextCap, maxBytes);
            const grown = new Uint8Array(nextCap);
            grown.set(out.subarray(0, outLen), 0);
            out = grown;
        }
    }

    let isFinal = 0;
    while (!isFinal) {
        isFinal = readBits(1);
        const btype = readBits(2);
        if (btype === 3) throw new Error('Reserved deflate block type');

        if (btype === 0) {
            alignToByte();
            if (bytePos + 4 > input.length) throw new Error('Truncated stored block');
            const len = input[bytePos] | (input[bytePos + 1] << 8);
            const nlen = input[bytePos + 2] | (input[bytePos + 3] << 8);
            bytePos += 4;
            if ((len ^ nlen) !== 0xffff) throw new Error('Invalid stored block length');
            if (bytePos + len > input.length) throw new Error('Truncated stored payload');
            ensureCapacity(len);
            out.set(input.subarray(bytePos, bytePos + len), outLen);
            outLen += len;
            bytePos += len;
            continue;
        }

        let litTable = fixedLitTable;
        let distTable = fixedDistTable;
        if (btype === 2) {
            const hlit = readBits(5) + 257;
            const hdist = readBits(5) + 1;
            const hclen = readBits(4) + 4;
            const clLengths = new Uint8Array(19);
            for (let i = 0; i < hclen; i += 1) {
                clLengths[CL_ORDER[i]] = readBits(3);
            }
            const clTable = buildTable(clLengths);
            const combined = new Uint8Array(hlit + hdist);
            let idx = 0;
            while (idx < combined.length) {
                const sym = decodeSymbol(clTable);
                if (sym < 16) {
                    combined[idx++] = sym;
                } else if (sym === 16) {
                    if (idx === 0) throw new Error('Invalid repeat length');
                    const rep = 3 + readBits(2);
                    const prev = combined[idx - 1];
                    for (let r = 0; r < rep && idx < combined.length; r += 1) combined[idx++] = prev;
                } else {
                    const rep = sym === 17 ? (3 + readBits(3)) : (11 + readBits(7));
                    for (let r = 0; r < rep && idx < combined.length; r += 1) combined[idx++] = 0;
                }
            }
            litTable = buildTable(combined.subarray(0, hlit));
            distTable = buildTable(combined.subarray(hlit));
        }

        while (true) {
            const sym = decodeSymbol(litTable);
            if (sym < 256) {
                ensureCapacity(1);
                out[outLen++] = sym;
            } else if (sym === 256) {
                break;
            } else {
                const lenIdx = sym - 257;
                if (lenIdx >= LEN_BASE.length) throw new Error('Invalid length symbol');
                const length = LEN_BASE[lenIdx] + readBits(LEN_EXTRA[lenIdx]);
                const distSym = decodeSymbol(distTable);
                if (distSym >= DIST_BASE.length) throw new Error('Invalid distance symbol');
                const dist = DIST_BASE[distSym] + readBits(DIST_EXTRA[distSym]);
                if (dist > outLen) throw new Error('Invalid back-reference distance');
                ensureCapacity(length);
                for (let k = 0; k < length; k += 1) {
                    out[outLen] = out[outLen - dist];
                    outLen += 1;
                }
            }
        }
    }

    return out.subarray(0, outLen);
}

/**
 * Shared TIFF / EXIF IFD0, ExifIFD, and GPS IFD parser.
 * Accepts raw TIFF bytes ("II*" / "MM*") or "Exif\0\0"-prefixed payloads.
 */
function parseExifBuffer(bytes) {
    if (!bytes || bytes.length < 8) return null;
    let tiffStart = 0;
    if (
        bytes.length >= 14 &&
        bytes[0] === 0x45 && bytes[1] === 0x78 && bytes[2] === 0x69 &&
        bytes[3] === 0x66 && bytes[4] === 0x00 && bytes[5] === 0x00
    ) {
        tiffStart = 6;
    }

    const order0 = bytes[tiffStart];
    const order1 = bytes[tiffStart + 1];
    let littleEndian;
    if (order0 === 0x49 && order1 === 0x49) {
        littleEndian = true;
    } else if (order0 === 0x4d && order1 === 0x4d) {
        littleEndian = false;
    } else {
        return null;
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (tiffStart + 8 > bytes.length) return null;
    if (view.getUint16(tiffStart + 2, littleEndian) !== 0x002a) return null;

    const TYPE_SIZES = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };

    function readRawTagBytes(entryOffset, type, count) {
        const unit = TYPE_SIZES[type];
        if (!unit || count === 0 || count > 65536) return null;
        const totalBytes = unit * count;
        let dataOffset;
        if (totalBytes <= 4) {
            dataOffset = entryOffset + 8;
        } else {
            const rel = view.getUint32(entryOffset + 8, littleEndian);
            dataOffset = tiffStart + rel;
        }
        if (dataOffset < tiffStart || dataOffset + totalBytes > bytes.length) return null;
        return { dataOffset, totalBytes };
    }

    function readTagValue(entryOffset, type, count) {
        const loc = readRawTagBytes(entryOffset, type, count);
        if (!loc) return null;
        const { dataOffset, totalBytes } = loc;

        if (type === 2) {
            return trimNulls(decodeTextFlexible(bytes.subarray(dataOffset, dataOffset + totalBytes)));
        }
        if (type === 1 || type === 7) {
            return bytes.subarray(dataOffset, dataOffset + totalBytes);
        }
        if (type === 3) {
            const arr = [];
            for (let i = 0; i < count; i += 1) {
                arr.push(view.getUint16(dataOffset + i * 2, littleEndian));
            }
            return count === 1 ? arr[0] : arr;
        }
        if (type === 4) {
            const arr = [];
            for (let i = 0; i < count; i += 1) {
                arr.push(view.getUint32(dataOffset + i * 4, littleEndian));
            }
            return count === 1 ? arr[0] : arr;
        }
        if (type === 9) {
            const arr = [];
            for (let i = 0; i < count; i += 1) {
                arr.push(view.getInt32(dataOffset + i * 4, littleEndian));
            }
            return count === 1 ? arr[0] : arr;
        }
        if (type === 5 || type === 10) {
            const signed = type === 10;
            const arr = [];
            for (let i = 0; i < count; i += 1) {
                const pos = dataOffset + i * 8;
                const num = signed ? view.getInt32(pos, littleEndian) : view.getUint32(pos, littleEndian);
                const den = signed ? view.getInt32(pos + 4, littleEndian) : view.getUint32(pos + 4, littleEndian);
                arr.push(den === 0 ? null : num / den);
            }
            return count === 1 ? arr[0] : arr;
        }
        return null;
    }

    const visitedIfds = new Set();

    function readIfd(relOffset) {
        const ifdOffset = tiffStart + relOffset;
        if (relOffset <= 0 || ifdOffset + 2 > bytes.length || visitedIfds.has(ifdOffset)) {
            return new Map();
        }
        visitedIfds.add(ifdOffset);
        const count = view.getUint16(ifdOffset, littleEndian);
        const entries = new Map();
        for (let i = 0; i < count; i += 1) {
            const entryOffset = ifdOffset + 2 + i * 12;
            if (entryOffset + 12 > bytes.length) break;
            const tag = view.getUint16(entryOffset, littleEndian);
            const type = view.getUint16(entryOffset + 2, littleEndian);
            const numValues = view.getUint32(entryOffset + 4, littleEndian);
            entries.set(tag, readTagValue(entryOffset, type, numValues));
        }
        return entries;
    }

    const ifd0Offset = view.getUint32(tiffStart + 4, littleEndian);
    const ifd0 = readIfd(ifd0Offset);
    const exifIfdPtr = typeof ifd0.get(0x8769) === 'number' ? ifd0.get(0x8769) : 0;
    const gpsIfdPtr = typeof ifd0.get(0x8825) === 'number' ? ifd0.get(0x8825) : 0;
    const exifIfd = exifIfdPtr ? readIfd(exifIfdPtr) : new Map();
    const gpsIfd = gpsIfdPtr ? readIfd(gpsIfdPtr) : new Map();

    function decodeUserComment(raw) {
        if (!(raw instanceof Uint8Array) || raw.length === 0) {
            return typeof raw === 'string' ? trimNulls(raw) : null;
        }
        if (raw.length >= 8) {
            const prefix = readAscii(raw, 0, 8);
            const body = raw.subarray(8);
            if (prefix.startsWith('ASCII')) return trimNulls(decodeTextFlexible(body));
            if (prefix.startsWith('UNICODE')) {
                const decoded = littleEndian ? utf16LeDecoder.decode(body) : utf16BeDecoder.decode(body);
                return trimNulls(decoded);
            }
            if (prefix.startsWith('JIS') || prefix === '\0\0\0\0\0\0\0\0') {
                return trimNulls(decodeTextFlexible(body));
            }
        }
        return trimNulls(decodeTextFlexible(raw));
    }

    function dmsToDecimal(dms, ref) {
        if (!Array.isArray(dms) || dms.length < 3) return null;
        const [d, m, s] = dms;
        if (![d, m, s].every((n) => typeof n === 'number' && Number.isFinite(n))) return null;
        const abs = d + m / 60 + s / 3600;
        const sign = (ref === 'S' || ref === 'W') ? -1 : 1;
        return Number((abs * sign).toFixed(6));
    }

    let gps = null;
    const latArr = gpsIfd.get(0x0002);
    const lonArr = gpsIfd.get(0x0004);
    const latRefRaw = typeof gpsIfd.get(0x0001) === 'string' ? gpsIfd.get(0x0001).toUpperCase() : null;
    const lonRefRaw = typeof gpsIfd.get(0x0003) === 'string' ? gpsIfd.get(0x0003).toUpperCase() : null;
    const latitude = dmsToDecimal(latArr, latRefRaw || 'N');
    const longitude = dmsToDecimal(lonArr, lonRefRaw || 'E');
    const altRaw = gpsIfd.get(0x0006);
    const altRefRaw = gpsIfd.get(0x0005);
    const altRef = altRefRaw instanceof Uint8Array ? altRefRaw[0] : (typeof altRefRaw === 'number' ? altRefRaw : 0);
    const altitude = typeof altRaw === 'number' && Number.isFinite(altRaw)
        ? Number(((altRef === 1 ? -1 : 1) * altRaw).toFixed(2))
        : null;

    if (latitude !== null && longitude !== null) {
        const latRef = latRefRaw || (latitude < 0 ? 'S' : 'N');
        const lonRef = lonRefRaw || (longitude < 0 ? 'W' : 'E');
        gps = {
            latitude,
            longitude,
            latitudeRef: latRef,
            longitudeRef: lonRef,
            altitude,
            altitudeRef: altRef,
            timeStamp: Array.isArray(gpsIfd.get(0x0007))
                ? gpsIfd.get(0x0007).map((n) => String(Math.floor(n || 0)).padStart(2, '0')).join(':')
                : null,
            dateStamp: typeof gpsIfd.get(0x001d) === 'string' ? gpsIfd.get(0x001d) : null,
            dms: `${latArr[0]}d ${latArr[1]}m ${Number(latArr[2]).toFixed(2)}s ${latRef}, ${lonArr[0]}d ${lonArr[1]}m ${Number(lonArr[2]).toFixed(2)}s ${lonRef}`,
        };
    }

    const expNum = exifIfd.get(0x829a);
    let exposureTime = null;
    if (typeof expNum === 'number' && Number.isFinite(expNum) && expNum > 0) {
        exposureTime = expNum < 1 ? `1/${Math.round(1 / expNum)} s` : `${Number(expNum.toFixed(3))} s`;
    }

    const fNum = exifIfd.get(0x829d);
    const focal = exifIfd.get(0x920a);
    const isoVal = exifIfd.get(0x8827);
    const iso = Array.isArray(isoVal) ? isoVal[0] : isoVal;

    return {
        make: ifd0.get(0x010f) || null,
        model: ifd0.get(0x0110) || null,
        orientation: typeof ifd0.get(0x0112) === 'number' ? ifd0.get(0x0112) : null,
        software: ifd0.get(0x0131) || null,
        dateTime: ifd0.get(0x0132) || null,
        artist: ifd0.get(0x013b) || null,
        copyright: ifd0.get(0x8298) || null,
        imageDescription: ifd0.get(0x010e) || null,
        dateTimeOriginal: exifIfd.get(0x9003) || null,
        dateTimeDigitized: exifIfd.get(0x9004) || null,
        exposureTime,
        exposureSeconds: typeof expNum === 'number' && Number.isFinite(expNum) ? Number(expNum.toFixed(6)) : null,
        fNumber: typeof fNum === 'number' && Number.isFinite(fNum) ? Number(fNum.toFixed(2)) : null,
        iso: typeof iso === 'number' && Number.isFinite(iso) ? iso : null,
        focalLength: typeof focal === 'number' && Number.isFinite(focal) ? Number(focal.toFixed(2)) : null,
        focalLength35mm: typeof exifIfd.get(0xa405) === 'number' ? exifIfd.get(0xa405) : null,
        lensMake: exifIfd.get(0xa433) || null,
        lensModel: exifIfd.get(0xa434) || null,
        bodySerialNumber: exifIfd.get(0xa431) || null,
        lensSerialNumber: exifIfd.get(0xa435) || null,
        userComment: decodeUserComment(exifIfd.get(0x9286)),
        gps,
    };
}

/**
 * Shared XMP XML metadata parser (zero external XML dependencies).
 */
function parseXmpText(xmlText) {
    if (!xmlText || typeof xmlText !== 'string') return null;
    if (xmlText.length > MAX_XMP_CHARS) {
        xmlText = xmlText.slice(0, MAX_XMP_CHARS);
    }

    function extractTagValues(tagName) {
        const escaped = tagName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const values = [];
        const containerRe = new RegExp(`<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}>`, 'gi');
        let match;
        while ((match = containerRe.exec(xmlText)) !== null) {
            const inner = match[1];
            const liMatches = [...inner.matchAll(/<rdf:li(?:\s[^>]*)?>([\s\S]*?)<\/rdf:li>/gi)];
            if (liMatches.length > 0) {
                for (const li of liMatches) {
                    const cleaned = decodeXmlEntities(li[1].replace(/<[^>]+>/g, '').trim());
                    if (cleaned) values.push(cleaned);
                }
            } else {
                const cleaned = decodeXmlEntities(inner.replace(/<[^>]+>/g, '').trim());
                if (cleaned) values.push(cleaned);
            }
        }
        const attrRe = new RegExp(`\\b${escaped}\\s*=\\s*"([^"]*)"`, 'gi');
        while ((match = attrRe.exec(xmlText)) !== null) {
            const cleaned = decodeXmlEntities(match[1].trim());
            if (cleaned) values.push(cleaned);
        }
        return [...new Set(values)];
    }

    const creators = extractTagValues('dc:creator');
    const rights = extractTagValues('dc:rights');
    const creatorTools = extractTagValues('xmp:CreatorTool');
    const credits = extractTagValues('photoshop:Credit');
    const createDates = extractTagValues('xmp:CreateDate');
    const modifyDates = extractTagValues('xmp:ModifyDate');
    const digitalSourceTypes = extractTagValues('iptcExt:DigitalSourceType');
    const descriptions = extractTagValues('dc:description');
    const makes = extractTagValues('tiff:Make');
    const models = extractTagValues('tiff:Model');

    const c2paMarkers = [];
    const c2paPatterns = [
        ['c2pa.claim', /\bc2pa\.claim\b/i],
        ['c2pa.manifest', /\bc2pa\.manifest\b/i],
        ['c2pa', /\bc2pa\b/i],
        ['jumbf', /\bjumbf\b/i],
        ['ContentCredentials', /ContentCredentials|contentauthenticity/i],
    ];
    for (const [label, pattern] of c2paPatterns) {
        if (pattern.test(xmlText)) c2paMarkers.push(label);
    }

    const aiDisclosureMarkers = [];
    const hasTrainedAlgorithmicMedia = digitalSourceTypes.some((v) => /trainedAlgorithmicMedia/i.test(v))
        || /\btrainedAlgorithmicMedia\b/i.test(xmlText);
    if (hasTrainedAlgorithmicMedia) {
        aiDisclosureMarkers.push('trainedAlgorithmicMedia');
    }

    const aiMarkers = [];
    const aiPatterns = [
        ['ComfyUI', /\bComfyUI\b/i],
        ['Stable Diffusion', /\bStable Diffusion\b|\bAUTOMATIC1111\b/i],
        ['Adobe Firefly', /\bAdobe Firefly\b|\bFirefly\b/i],
        ['Midjourney', /\bMidjourney\b/i],
        ['DALL-E / OpenAI', /\bDALL-E\b|\bOpenAI\b|\bChatGPT\b/i],
        ['Google Imagen', /\bGoogle\s+Imagen\b|\bImagen\s*[234]\b|\bGoogle\s+AI\b/],
    ];
    for (const [label, pattern] of aiPatterns) {
        if (pattern.test(xmlText)) aiMarkers.push(label);
    }

    return {
        creator: creators.length ? creators.join(', ') : null,
        creators,
        creatorTool: creatorTools[0] || null,
        rights: rights[0] || null,
        credit: credits[0] || null,
        createDate: createDates[0] || null,
        modifyDate: modifyDates[0] || null,
        digitalSourceType: digitalSourceTypes[0] || null,
        aiDisclosure: aiDisclosureMarkers[0] || null,
        description: descriptions[0] || null,
        make: makes[0] || null,
        model: models[0] || null,
        c2paMarkers,
        aiDisclosureMarkers,
        aiMarkers,
        rawXmlLength: xmlText.length,
    };
}

/**
 * Shared ICC Profile description & metadata parser.
 */
function parseIccProfile(iccBytes, fallbackName = null) {
    if (!iccBytes || iccBytes.length < 132) {
        return fallbackName ? { name: fallbackName, colorSpace: null, byteLength: iccBytes ? iccBytes.length : 0 } : null;
    }
    const sig = readAscii(iccBytes, 36, 4);
    if (sig !== 'acsp') {
        return fallbackName ? { name: fallbackName, colorSpace: null, byteLength: iccBytes.length } : null;
    }
    const colorSpace = readAscii(iccBytes, 16, 4).trim();
    const tagCount = readUint32BE(iccBytes, 128);
    let descName = null;
    let copyright = null;

    const safeTagCount = Math.min(tagCount, 256);
    for (let i = 0; i < safeTagCount; i += 1) {
        const entry = 132 + i * 12;
        if (entry + 12 > iccBytes.length) break;
        const tagSig = readAscii(iccBytes, entry, 4);
        const offset = readUint32BE(iccBytes, entry + 4);
        const size = readUint32BE(iccBytes, entry + 8);
        if (offset + size > iccBytes.length || size < 12) continue;

        if (tagSig === 'desc' && !descName) {
            const typeSig = readAscii(iccBytes, offset, 4);
            if (typeSig === 'desc' && size >= 12) {
                const asciiLen = readUint32BE(iccBytes, offset + 8);
                const end = Math.min(iccBytes.length, offset + 12 + asciiLen);
                descName = trimNulls(latin1Decoder.decode(iccBytes.subarray(offset + 12, end)));
            } else if (typeSig === 'mluc' && size >= 28) {
                const strLen = readUint32BE(iccBytes, offset + 20);
                const strOffset = readUint32BE(iccBytes, offset + 24);
                const absStart = offset + strOffset;
                if (absStart + strLen <= iccBytes.length) {
                    descName = trimNulls(utf16BeDecoder.decode(iccBytes.subarray(absStart, absStart + strLen)));
                }
            }
        } else if (tagSig === 'cprt' && !copyright) {
            const typeSig = readAscii(iccBytes, offset, 4);
            if (typeSig === 'text') {
                copyright = trimNulls(latin1Decoder.decode(iccBytes.subarray(offset + 8, offset + size)));
            }
        }
    }

    return {
        name: descName || fallbackName || `ICC ${colorSpace || 'Profile'}`,
        colorSpace: colorSpace || null,
        copyright: copyright || null,
        byteLength: iccBytes.length,
    };
}

/**
 * Shared JPEG APP13 Photoshop 3.0 8BIM IPTC-IIM parser.
 */
function parseIptcApp13(bytes) {
    if (!bytes || !startsWithAscii(bytes, 'Photoshop 3.0\0')) return null;
    let pos = 14;
    const result = {
        byline: null,
        bylineTitle: null,
        copyright: null,
        credit: null,
        source: null,
        city: null,
        provinceState: null,
        country: null,
        headline: null,
        caption: null,
        objectName: null,
        dateCreated: null,
        keywords: [],
    };
    let foundAny = false;

    while (pos + 10 <= bytes.length) {
        if (!startsWithAscii(bytes, '8BIM', pos)) break;
        const resourceId = readUint16BE(bytes, pos + 4);
        const nameLen = bytes[pos + 6];
        const paddedNameLen = 1 + nameLen + ((1 + nameLen) % 2);
        const sizeOffset = pos + 6 + paddedNameLen;
        if (sizeOffset + 4 > bytes.length) break;
        const dataSize = readUint32BE(bytes, sizeOffset);
        const dataStart = sizeOffset + 4;
        const dataEnd = Math.min(bytes.length, dataStart + dataSize);

        if (resourceId === 0x0404) {
            let p = dataStart;
            while (p + 5 <= dataEnd) {
                if (bytes[p] !== 0x1c) {
                    p += 1;
                    continue;
                }
                const record = bytes[p + 1];
                const dataset = bytes[p + 2];
                const rawLen = readUint16BE(bytes, p + 3);
                p += 5;
                if (rawLen & 0x8000) {
                    const extBytes = rawLen & 0x7fff;
                    p += extBytes;
                    continue;
                }
                const valEnd = Math.min(dataEnd, p + rawLen);
                const val = trimNulls(decodeTextFlexible(bytes.subarray(p, valEnd)));
                p = valEnd;

                if (record !== 2 || !val) continue;
                foundAny = true;
                if (dataset === 5) result.objectName = val;
                else if (dataset === 25) result.keywords.push(val);
                else if (dataset === 55) result.dateCreated = val;
                else if (dataset === 80) result.byline = val;
                else if (dataset === 85) result.bylineTitle = val;
                else if (dataset === 90) result.city = val;
                else if (dataset === 95) result.provinceState = val;
                else if (dataset === 101) result.country = val;
                else if (dataset === 105) result.headline = val;
                else if (dataset === 110) result.credit = val;
                else if (dataset === 115) result.source = val;
                else if (dataset === 116) result.copyright = val;
                else if (dataset === 120) result.caption = val;
            }
        }

        pos = dataStart + dataSize + (dataSize % 2);
    }

    return foundAny ? result : null;
}

/**
 * Shared C2PA / JUMBF binary hint scanner (reports marker/container presence, not signature trust).
 */
function scanJumbfHints(bytes) {
    if (!bytes || bytes.length === 0) return [];
    const text = latin1Decoder.decode(bytes);
    const hints = [];
    const candidates = [
        ['JUMBF box (jumb/jumd)', /jumb|jumd/],
        ['C2PA manifest store (c2pa)', /c2pa/i],
        ['c2pa.claim', /c2pa\.claim/],
        ['c2pa.actions', /c2pa\.actions/],
        ['trainedAlgorithmicMedia', /trainedAlgorithmicMedia/],
        ['digitalCapture', /digitalCapture/],
        ['Adobe Firefly / Content Credentials', /Adobe Firefly|\bFirefly\b|Content Authenticity/i],
        ['OpenAI / DALL-E / ChatGPT', /\bOpenAI\b|\bDALL-E\b|\bChatGPT\b/i],
        ['Google / Imagen', /Google LLC|\bGoogle\s+Imagen\b|\bImagen\s*[234]\b/],
        ['Truepic / Leica / Sony / Nikon', /Truepic|Leica|Sony|Nikon/i],
    ];
    for (const [label, pattern] of candidates) {
        if (pattern.test(text)) hints.push(label);
    }
    return hints;
}

function parseStableDiffusionParameters(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const text = raw.trim();
    if (!text) return null;

    const lines = text.split(/\r?\n/);
    const lastLine = lines[lines.length - 1] || '';
    const hasStepsLine = /\bSteps:\s*\d+/i.test(lastLine) || /\bSampler:\s*/i.test(lastLine);

    let positiveLines = lines;
    const params = {};
    if (hasStepsLine) {
        positiveLines = lines.slice(0, -1);
        const pairs = lastLine.split(/,\s*(?=[A-Za-z0-9 _-]+:\s*)/);
        for (const pair of pairs) {
            const sep = pair.indexOf(':');
            if (sep > 0) {
                const k = pair.slice(0, sep).trim();
                const v = pair.slice(sep + 1).trim();
                params[k] = v;
            }
        }
    }

    const body = positiveLines.join('\n');
    const negMarker = '\nNegative prompt:';
    const negInline = body.startsWith('Negative prompt:') ? 0 : body.indexOf(negMarker);
    let positivePrompt = body.trim();
    let negativePrompt = '';
    if (negInline >= 0) {
        positivePrompt = body.slice(0, negInline).trim();
        const offset = negInline === 0 ? 'Negative prompt:'.length : negInline + negMarker.length;
        negativePrompt = body.slice(offset).trim();
    }

    return {
        positivePrompt,
        negativePrompt,
        params,
        raw: text,
    };
}

function parseComfyUiPromptJson(raw) {
    try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
        const nodeEntries = Object.entries(parsed);
        if (nodeEntries.length === 0) return null;
        const looksLikeComfyPrompt = nodeEntries.some(([, node]) => node && typeof node === 'object' && typeof node.class_type === 'string');
        if (!looksLikeComfyPrompt) return null;

        const models = new Set();
        const samplers = [];
        const textPrompts = [];

        for (const [nodeId, node] of nodeEntries) {
            if (!node || typeof node !== 'object') continue;
            const inputs = node.inputs && typeof node.inputs === 'object' ? node.inputs : {};
            for (const key of ['ckpt_name', 'unet_name', 'model_name', 'lora_name', 'vae_name']) {
                if (typeof inputs[key] === 'string' && inputs[key].trim()) {
                    models.add(inputs[key].trim());
                }
            }
            if (/Sampler/i.test(node.class_type || '')) {
                samplers.push({
                    nodeId,
                    classType: node.class_type,
                    samplerName: inputs.sampler_name || null,
                    scheduler: inputs.scheduler || null,
                    steps: inputs.steps ?? null,
                    cfg: inputs.cfg ?? null,
                    seed: inputs.seed ?? inputs.noise_seed ?? null,
                });
            }
            if (typeof inputs.text === 'string' && inputs.text.trim()) {
                textPrompts.push(inputs.text.trim());
            }
            if (typeof inputs.positive === 'string' && inputs.positive.trim()) {
                textPrompts.push(inputs.positive.trim());
            }
        }

        return {
            nodeCount: nodeEntries.length,
            models: [...models],
            samplers,
            textPrompts,
            graph: parsed,
        };
    } catch {
        return null;
    }
}

function parseComfyUiWorkflowJson(raw) {
    try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object') return null;
        if (!Array.isArray(parsed.nodes)) return null;
        const nodeTypes = [...new Set(parsed.nodes.map((n) => n && n.type).filter(Boolean))];
        return {
            nodeCount: parsed.nodes.length,
            linkCount: Array.isArray(parsed.links) ? parsed.links.length : 0,
            nodeTypes,
            graph: parsed,
        };
    } catch {
        return null;
    }
}

/**
 * Unified AI Generation Metadata Extractor across PNG text chunks, EXIF UserComment, and XMP.
 */
function extractAiMetadata(entries, xmp) {
    const generators = new Set();
    let stableDiffusion = null;
    let comfyPrompt = null;
    let comfyWorkflow = null;
    let novelAi = null;
    let midjourney = null;
    const matchedEntries = [];

    const byKey = new Map();
    for (const entry of entries) {
        if (!entry || !entry.key || typeof entry.text !== 'string') continue;
        byKey.set(entry.key.toLowerCase(), entry);
    }

    for (const entry of entries) {
        if (!entry || typeof entry.text !== 'string') continue;
        const keyLower = (entry.key || '').toLowerCase();
        const text = entry.text.trim();
        if (!text) continue;

        if (keyLower === 'parameters' || (keyLower === 'usercomment' && /\bSteps:\s*\d+/i.test(text))) {
            const sd = parseStableDiffusionParameters(text);
            if (sd) {
                stableDiffusion = sd;
                generators.add('Stable Diffusion / A1111');
                matchedEntries.push({ key: entry.key, source: entry.source, preview: text.slice(0, 240) });
            }
        } else if (keyLower === 'prompt' || (keyLower === 'usercomment' && text.startsWith('{'))) {
            const cp = parseComfyUiPromptJson(text);
            if (cp) {
                comfyPrompt = cp;
                generators.add('ComfyUI');
                matchedEntries.push({ key: entry.key, source: entry.source, preview: text.slice(0, 240) });
            }
        } else if (keyLower === 'workflow') {
            const cw = parseComfyUiWorkflowJson(text);
            if (cw) {
                comfyWorkflow = cw;
                generators.add('ComfyUI');
                matchedEntries.push({ key: entry.key, source: entry.source, preview: text.slice(0, 240) });
            }
        }
    }

    const softwareEntry = byKey.get('software');
    if (softwareEntry && /NovelAI/i.test(softwareEntry.text)) {
        generators.add('NovelAI');
        const commentEntry = byKey.get('comment');
        let parsedComment = null;
        if (commentEntry) {
            try {
                parsedComment = JSON.parse(commentEntry.text);
            } catch {
                parsedComment = null;
            }
        }
        novelAi = {
            software: softwareEntry.text.trim(),
            description: byKey.get('description')?.text?.trim() || null,
            title: byKey.get('title')?.text?.trim() || null,
            source: byKey.get('source')?.text?.trim() || null,
            generationTime: byKey.get('generation time')?.text?.trim() || null,
            comment: parsedComment || commentEntry?.text?.trim() || null,
        };
        matchedEntries.push({ key: 'Software', source: softwareEntry.source, preview: softwareEntry.text.slice(0, 160) });
    }

    const descEntry = byKey.get('description');
    const authorEntry = byKey.get('author');
    const descText = descEntry?.text || xmp?.description || '';
    if (/Job ID:\s*[0-9a-f-]{16,}/i.test(descText) || (/--(ar|v|niji|stylize|chaos|seed)\s+\S+/i.test(descText) && (authorEntry || byKey.get('creation time')))) {
        generators.add('Midjourney');
        const jobMatch = descText.match(/Job ID:\s*([0-9a-f-]+)/i);
        midjourney = {
            description: descText.trim(),
            author: authorEntry?.text?.trim() || xmp?.creator || null,
            creationTime: byKey.get('creation time')?.text?.trim() || xmp?.createDate || null,
            jobId: jobMatch ? jobMatch[1] : null,
        };
        matchedEntries.push({ key: 'Description', source: descEntry?.source || 'XMP', preview: descText.slice(0, 240) });
    }

    if (xmp && Array.isArray(xmp.aiMarkers)) {
        for (const marker of xmp.aiMarkers) {
            generators.add(marker);
        }
    }

    const comfyUi = (comfyPrompt || comfyWorkflow)
        ? {
            hasPromptGraph: Boolean(comfyPrompt),
            hasWorkflowGraph: Boolean(comfyWorkflow),
            promptNodeCount: comfyPrompt ? comfyPrompt.nodeCount : 0,
            workflowNodeCount: comfyWorkflow ? comfyWorkflow.nodeCount : 0,
            workflowLinkCount: comfyWorkflow ? comfyWorkflow.linkCount : 0,
            models: comfyPrompt ? comfyPrompt.models : [],
            samplers: comfyPrompt ? comfyPrompt.samplers : [],
            textPrompts: comfyPrompt ? comfyPrompt.textPrompts : [],
            promptGraph: comfyPrompt ? comfyPrompt.graph : null,
            workflowGraph: comfyWorkflow ? comfyWorkflow.graph : null,
        }
        : null;

    return {
        detected: generators.size > 0,
        generators: [...generators],
        stableDiffusion,
        comfyUi,
        novelAi,
        midjourney,
        entries: matchedEntries,
    };
}

/**
 * Detect image container format from magic bytes.
 */
export function detectImageFormat(input) {
    const bytes = asUint8Array(input);
    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === JPEG_SOI) {
        return 'jpeg';
    }
    if (bytes.length >= 8 && PNG_SIGNATURE.every((b, idx) => bytes[idx] === b)) {
        return 'png';
    }
    if (
        bytes.length >= 12 &&
        startsWithAscii(bytes, 'RIFF', 0) &&
        startsWithAscii(bytes, 'WEBP', 8)
    ) {
        return 'webp';
    }
    return 'unknown';
}

function isJpegSofMarker(marker) {
    return (
        marker >= 0xc0 &&
        marker <= 0xcf &&
        marker !== 0xc4 &&
        marker !== 0xc8 &&
        marker !== 0xcc
    );
}

function findEntropyScanEnd(bytes, startPos) {
    let pos = startPos;
    while (pos < bytes.length - 1) {
        if (bytes[pos] !== 0xff) {
            pos += 1;
            continue;
        }
        let nextPos = pos + 1;
        while (nextPos < bytes.length && bytes[nextPos] === 0xff) {
            nextPos += 1;
        }
        if (nextPos >= bytes.length) {
            return bytes.length;
        }
        const marker = bytes[nextPos];
        if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7)) {
            pos = nextPos + 1;
            continue;
        }
        return pos;
    }
    return bytes.length;
}

function parseJpeg(bytes) {
    let width = null;
    let height = null;
    let exif = null;
    let xmp = null;
    let iptc = null;
    const com = [];
    const iccChunks = [];
    const c2paSources = new Set();
    const c2paHints = new Set();
    const metadataChunks = [];
    const strippableChunks = [];
    let remainingInflateBytes = MAX_FILE_INFLATE_BYTES;
    let inflateLimitExceeded = false;
    const warnings = [];

    function boundedInflate(payload) {
        if (remainingInflateBytes <= 0) {
            inflateLimitExceeded = true;
            return null;
        }
        const cap = Math.min(MAX_INFLATE_BYTES, remainingInflateBytes);
        try {
            const inflated = inflateZlib(payload, cap);
            if (inflated) {
                remainingInflateBytes = Math.max(0, remainingInflateBytes - inflated.length);
            }
            return inflated;
        } catch (err) {
            if (err && /limit exceeded/i.test(err.message)) {
                inflateLimitExceeded = true;
                remainingInflateBytes = 0;
            }
            return null;
        }
    }

    let pos = 2;
    while (pos < bytes.length - 1) {
        if (bytes[pos] !== 0xff) {
            pos += 1;
            continue;
        }
        while (pos < bytes.length && bytes[pos] === 0xff) {
            pos += 1;
        }
        if (pos >= bytes.length) break;
        const marker = bytes[pos++];

        if (marker === JPEG_EOI) break;
        if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01 || marker === JPEG_SOI) {
            continue;
        }
        if (pos + 2 > bytes.length) break;
        const segLen = readUint16BE(bytes, pos);
        if (segLen < 2 || pos + segLen > bytes.length) break;
        const payload = bytes.subarray(pos + 2, pos + segLen);

        if (isJpegSofMarker(marker) && payload.length >= 5 && width === null) {
            height = readUint16BE(payload, 1);
            width = readUint16BE(payload, 3);
        } else if (marker === 0xe1) {
            if (startsWithAscii(payload, 'Exif\0\0')) {
                metadataChunks.push('APP1 (EXIF)');
                strippableChunks.push('APP1 (EXIF)');
                const parsedExif = parseExifBuffer(payload);
                if (parsedExif) exif = parsedExif;
            } else if (startsWithAscii(payload, 'http://ns.adobe.com/xap/1.0/\0')) {
                metadataChunks.push('APP1 (XMP)');
                strippableChunks.push('APP1 (XMP)');
                const xml = utf8Decoder.decode(payload.subarray(29));
                xmp = parseXmpText(xml);
                if (xmp && xmp.c2paMarkers.length > 0) {
                    c2paSources.add('APP1 (XMP)');
                    xmp.c2paMarkers.forEach((m) => c2paHints.add(m));
                }
            } else {
                metadataChunks.push('APP1');
                strippableChunks.push('APP1');
            }
        } else if (marker === 0xe2) {
            if (startsWithAscii(payload, 'ICC_PROFILE\0') && payload.length >= 14) {
                metadataChunks.push('APP2 (ICC)');
                strippableChunks.push('APP2 (ICC)');
                const seq = payload[12];
                const total = payload[13];
                iccChunks.push({ seq, total, data: payload.subarray(14) });
            } else {
                metadataChunks.push('APP2');
                strippableChunks.push('APP2');
            }
        } else if (marker === 0xeb) {
            metadataChunks.push('APP11 (JUMBF)');
            strippableChunks.push('APP11 (JUMBF)');
            const hints = scanJumbfHints(payload);
            if (startsWithAscii(payload, 'JP') || hints.length > 0) {
                c2paSources.add('APP11 (JUMBF)');
                hints.forEach((h) => c2paHints.add(h));
            }
        } else if (marker === 0xed) {
            if (startsWithAscii(payload, 'Photoshop 3.0\0')) {
                metadataChunks.push('APP13 (IPTC)');
                strippableChunks.push('APP13 (IPTC)');
                const parsedIptc = parseIptcApp13(payload);
                if (parsedIptc) iptc = parsedIptc;
            } else {
                metadataChunks.push('APP13');
                strippableChunks.push('APP13');
            }
        } else if (marker === 0xee && startsWithAscii(payload, 'Adobe')) {
            metadataChunks.push('APP14 (Adobe)');
        } else if (marker >= 0xe3 && marker <= 0xef) {
            const label = `APP${marker - 0xe0}`;
            metadataChunks.push(label);
            strippableChunks.push(label);
        } else if (marker === JPEG_COM) {
            metadataChunks.push('COM');
            strippableChunks.push('COM');
            const text = trimNulls(decodeTextFlexible(payload));
            if (text) com.push(text);
        }

        pos += segLen;
        if (marker === JPEG_SOS) {
            pos = findEntropyScanEnd(bytes, pos);
        }
    }

    let icc = null;
    if (iccChunks.length > 0) {
        iccChunks.sort((a, b) => a.seq - b.seq);
        const assembled = concatUint8Arrays(iccChunks.map((c) => c.data));
        icc = parseIccProfile(assembled);
    }

    const aiEntries = [];
    if (exif?.userComment) aiEntries.push({ key: 'UserComment', source: 'APP1 (EXIF)', text: exif.userComment });
    if (exif?.imageDescription) aiEntries.push({ key: 'ImageDescription', source: 'APP1 (EXIF)', text: exif.imageDescription });
    if (com.length > 0) aiEntries.push({ key: 'COM', source: 'COM', text: com.join('\n') });
    const aiMetadata = extractAiMetadata(aiEntries, xmp);

    return {
        width,
        height,
        metadataChunks: [...new Set(metadataChunks)],
        strippableChunks: [...new Set(strippableChunks)],
        exif,
        xmp,
        iptc,
        icc,
        com,
        png: null,
        webp: null,
        c2pa: {
            detected: c2paSources.size > 0,
            sources: [...c2paSources],
            hints: [...c2paHints],
        },
        aiMetadata,
    };
}

function parsePng(bytes) {
    let width = null;
    let height = null;
    let bitDepth = null;
    let colorType = null;
    let dpi = null;
    let time = null;
    let exif = null;
    let xmp = null;
    let icc = null;
    const textChunks = [];
    const c2paSources = new Set();
    const c2paHints = new Set();
    const metadataChunks = [];
    const strippableChunks = [];
    let remainingInflateBytes = MAX_FILE_INFLATE_BYTES;
    let inflateLimitExceeded = false;
    const warnings = [];

    function boundedInflate(payload) {
        if (remainingInflateBytes <= 0) {
            inflateLimitExceeded = true;
            return null;
        }
        const cap = Math.min(MAX_INFLATE_BYTES, remainingInflateBytes);
        try {
            const inflated = inflateZlib(payload, cap);
            if (inflated) {
                remainingInflateBytes = Math.max(0, remainingInflateBytes - inflated.length);
            }
            return inflated;
        } catch (err) {
            if (err && /limit exceeded/i.test(err.message)) {
                inflateLimitExceeded = true;
                remainingInflateBytes = 0;
            }
            return null;
        }
    }

    let pos = 8;
    while (pos + 12 <= bytes.length) {
        const len = readUint32BE(bytes, pos);
        const type = readAscii(bytes, pos + 4, 4);
        const dataStart = pos + 8;
        const dataEnd = dataStart + len;
        if (dataEnd + 4 > bytes.length) break;
        const data = bytes.subarray(dataStart, dataEnd);

        if (type === 'IHDR' && len >= 13) {
            width = readUint32BE(data, 0);
            height = readUint32BE(data, 4);
            bitDepth = data[8];
            colorType = data[9];
        } else if (type === 'tEXt') {
            const nullIdx = data.indexOf(0);
            const key = nullIdx >= 0 ? latin1Decoder.decode(data.subarray(0, nullIdx)) : '';
            const text = nullIdx >= 0 ? decodeTextFlexible(data.subarray(nullIdx + 1)) : '';
            metadataChunks.push(`tEXt (${key || 'empty'})`);
            strippableChunks.push(`tEXt (${key || 'empty'})`);
            textChunks.push({ chunkType: 'tEXt', key, text, compressed: false });
        } else if (type === 'zTXt') {
            const nullIdx = data.indexOf(0);
            const key = nullIdx >= 0 ? latin1Decoder.decode(data.subarray(0, nullIdx)) : '';
            let text = '';
            if (nullIdx >= 0 && nullIdx + 2 <= data.length && data[nullIdx + 1] === 0) {
                const inflated = boundedInflate(data.subarray(nullIdx + 2));
                if (inflated) text = decodeTextFlexible(inflated);
            }
            metadataChunks.push(`zTXt (${key || 'empty'})`);
            strippableChunks.push(`zTXt (${key || 'empty'})`);
            textChunks.push({ chunkType: 'zTXt', key, text, compressed: true });
        } else if (type === 'iTXt') {
            const kEnd = data.indexOf(0);
            if (kEnd >= 0 && kEnd + 3 <= data.length) {
                const key = utf8Decoder.decode(data.subarray(0, kEnd));
                const compFlag = data[kEnd + 1];
                const langEnd = data.indexOf(0, kEnd + 3);
                const transEnd = langEnd >= 0 ? data.indexOf(0, langEnd + 1) : -1;
                const payloadStart = transEnd >= 0 ? transEnd + 1 : kEnd + 3;
                const rawPayload = data.subarray(payloadStart);
                let text = '';
                if (compFlag === 1) {
                    const inflated = boundedInflate(rawPayload);
                    if (inflated) text = utf8Decoder.decode(inflated);
                } else {
                    text = utf8Decoder.decode(rawPayload);
                }
                metadataChunks.push(`iTXt (${key || 'empty'})`);
                strippableChunks.push(`iTXt (${key || 'empty'})`);
                textChunks.push({ chunkType: 'iTXt', key, text, compressed: compFlag === 1 });
                if (key === 'XML:com.adobe.xmp' && text) {
                    xmp = parseXmpText(text);
                    if (xmp && xmp.c2paMarkers.length > 0) {
                        c2paSources.add('iTXt (XMP)');
                        xmp.c2paMarkers.forEach((m) => c2paHints.add(m));
                    }
                }
            }
        } else if (type === 'eXIf') {
            metadataChunks.push('eXIf');
            strippableChunks.push('eXIf');
            const parsedExif = parseExifBuffer(data);
            if (parsedExif) exif = parsedExif;
        } else if (type === 'pHYs' && len >= 9) {
            const ppux = readUint32BE(data, 0);
            const ppuy = readUint32BE(data, 4);
            const unit = data[8];
            dpi = {
                x: unit === 1 ? Math.round(ppux * 0.0254) : ppux,
                y: unit === 1 ? Math.round(ppuy * 0.0254) : ppuy,
                unit: unit === 1 ? 'dpi' : 'aspect',
            };
        } else if (type === 'iCCP') {
            const nullIdx = data.indexOf(0);
            const profileName = nullIdx >= 0 ? latin1Decoder.decode(data.subarray(0, nullIdx)) : null;
            let iccBytes = null;
            if (nullIdx >= 0 && nullIdx + 2 <= data.length && data[nullIdx + 1] === 0) {
                iccBytes = boundedInflate(data.subarray(nullIdx + 2));
            }
            icc = parseIccProfile(iccBytes, profileName);
            metadataChunks.push('iCCP');
            strippableChunks.push('iCCP');
        } else if (type === 'tIME' && len >= 7) {
            const yr = readUint16BE(data, 0);
            const mo = String(data[2]).padStart(2, '0');
            const dy = String(data[3]).padStart(2, '0');
            const hr = String(data[4]).padStart(2, '0');
            const mn = String(data[5]).padStart(2, '0');
            const sc = String(data[6]).padStart(2, '0');
            time = `${yr}-${mo}-${dy}T${hr}:${mn}:${sc}Z`;
            metadataChunks.push('tIME');
            strippableChunks.push('tIME');
        } else if (type === 'caBX') {
            metadataChunks.push('caBX (C2PA)');
            strippableChunks.push('caBX (C2PA)');
            c2paSources.add('caBX (PNG C2PA)');
            scanJumbfHints(data).forEach((h) => c2paHints.add(h));
        }

        pos = dataEnd + 4;
        if (type === 'IEND') break;
    }

    const aiEntries = textChunks.map((t) => ({ key: t.key, source: t.chunkType, text: t.text }));
    if (exif?.userComment) aiEntries.push({ key: 'UserComment', source: 'eXIf', text: exif.userComment });
    const aiMetadata = extractAiMetadata(aiEntries, xmp);

    if (inflateLimitExceeded) {
        warnings.push('PNG decompressed text/ICC inflate budget (32 MB) exceeded; further compressed text chunks skipped.');
    }

    return {
        width,
        height,
        metadataChunks: [...new Set(metadataChunks)],
        strippableChunks: [...new Set(strippableChunks)],
        exif,
        xmp,
        iptc: null,
        icc,
        com: [],
        png: {
            bitDepth,
            colorType,
            dpi,
            time,
            textChunks,
            inflateLimitExceeded,
        },
        webp: null,
        c2pa: {
            detected: c2paSources.size > 0,
            sources: [...c2paSources],
            hints: [...c2paHints],
        },
        aiMetadata,
        warnings,
    };
}

function parseWebp(bytes) {
    let width = null;
    let height = null;
    let exif = null;
    let xmp = null;
    let icc = null;
    let features = {
        hasIcc: false,
        hasAlpha: false,
        hasExif: false,
        hasXmp: false,
        hasAnimation: false,
    };
    let loopCount = null;
    let frameCount = 0;
    const chunks = [];
    const metadataChunks = [];
    const strippableChunks = [];
    let remainingInflateBytes = MAX_FILE_INFLATE_BYTES;
    let inflateLimitExceeded = false;
    const warnings = [];

    function boundedInflate(payload) {
        if (remainingInflateBytes <= 0) {
            inflateLimitExceeded = true;
            return null;
        }
        const cap = Math.min(MAX_INFLATE_BYTES, remainingInflateBytes);
        try {
            const inflated = inflateZlib(payload, cap);
            if (inflated) {
                remainingInflateBytes = Math.max(0, remainingInflateBytes - inflated.length);
            }
            return inflated;
        } catch (err) {
            if (err && /limit exceeded/i.test(err.message)) {
                inflateLimitExceeded = true;
                remainingInflateBytes = 0;
            }
            return null;
        }
    }
    const c2paSources = new Set();
    const c2paHints = new Set();

    let pos = 12;
    while (pos + 8 <= bytes.length) {
        const fourcc = readAscii(bytes, pos, 4);
        const size = readUint32LE(bytes, pos + 4);
        const dataStart = pos + 8;
        const dataEnd = Math.min(bytes.length, dataStart + size);
        const data = bytes.subarray(dataStart, dataEnd);
        chunks.push(fourcc);

        if (fourcc === 'VP8X' && data.length >= 10) {
            const flags = data[0];
            features = {
                hasIcc: Boolean(flags & VP8X_FLAG_ICC),
                hasAlpha: Boolean(flags & VP8X_FLAG_ALPHA),
                hasExif: Boolean(flags & VP8X_FLAG_EXIF),
                hasXmp: Boolean(flags & VP8X_FLAG_XMP),
                hasAnimation: Boolean(flags & VP8X_FLAG_ANIM),
            };
            width = readUint24LE(data, 4) + 1;
            height = readUint24LE(data, 7) + 1;
        } else if (fourcc === 'VP8 ' && data.length >= 10 && width === null) {
            if (data[3] === 0x9d && data[4] === 0x01 && data[5] === 0x2a) {
                width = (data[6] | (data[7] << 8)) & 0x3fff;
                height = (data[8] | (data[9] << 8)) & 0x3fff;
            }
        } else if (fourcc === 'VP8L' && data.length >= 5 && width === null) {
            if (data[0] === 0x2f) {
                const bits = readUint32LE(data, 1);
                width = (bits & 0x3fff) + 1;
                height = ((bits >>> 14) & 0x3fff) + 1;
                features.hasAlpha = Boolean((bits >>> 28) & 1);
            }
        } else if (fourcc === 'EXIF') {
            metadataChunks.push('EXIF');
            strippableChunks.push('EXIF');
            const parsedExif = parseExifBuffer(data);
            if (parsedExif) exif = parsedExif;
        } else if (fourcc === 'XMP ') {
            metadataChunks.push('XMP ');
            strippableChunks.push('XMP ');
            const xml = utf8Decoder.decode(data);
            xmp = parseXmpText(xml);
            if (xmp && xmp.c2paMarkers.length > 0) {
                c2paSources.add('WebP XMP ');
                xmp.c2paMarkers.forEach((m) => c2paHints.add(m));
            }
        } else if (fourcc === 'ICCP') {
            metadataChunks.push('ICCP');
            strippableChunks.push('ICCP');
            icc = parseIccProfile(data);
        } else if (fourcc === 'ANIM' && data.length >= 6) {
            features.hasAnimation = true;
            loopCount = data[4] | (data[5] << 8);
        } else if (fourcc === 'ANMF') {
            frameCount += 1;
        } else if (fourcc === 'C2PA' || fourcc === 'JUMB') {
            metadataChunks.push(fourcc);
            strippableChunks.push(fourcc);
            c2paSources.add(`WebP ${fourcc}`);
            scanJumbfHints(data).forEach((h) => c2paHints.add(h));
        }

        pos = dataStart + size + (size % 2);
    }

    const aiEntries = [];
    if (exif?.userComment) aiEntries.push({ key: 'UserComment', source: 'WebP EXIF', text: exif.userComment });
    if (exif?.imageDescription) aiEntries.push({ key: 'ImageDescription', source: 'WebP EXIF', text: exif.imageDescription });
    const aiMetadata = extractAiMetadata(aiEntries, xmp);

    return {
        width,
        height,
        metadataChunks: [...new Set(metadataChunks)],
        strippableChunks: [...new Set(strippableChunks)],
        exif,
        xmp,
        iptc: null,
        icc,
        com: [],
        png: null,
        webp: {
            features,
            loopCount,
            frameCount,
            chunks,
        },
        c2pa: {
            detected: c2paSources.size > 0,
            sources: [...c2paSources],
            hints: [...c2paHints],
        },
        aiMetadata,
    };
}

/**
 * Grade privacy exposure as HIGH, MEDIUM, or CLEAN based on extracted metadata findings.
 */
export function gradePrivacyRisk(audit) {
    const reasons = [];
    let isHigh = false;
    let isMedium = false;

    const gps = audit.gps || audit.exif?.gps || null;
    if (gps && gps.latitude !== null && gps.longitude !== null) {
        isHigh = true;
        reasons.push(`GPS coordinates (${gps.latitude}, ${gps.longitude})`);
    }
    if (audit.c2pa?.detected) {
        isHigh = true;
        reasons.push(`C2PA Content Credentials (${audit.c2pa.sources.join(', ')})`);
    }
    if (audit.aiMetadata?.detected) {
        isHigh = true;
        reasons.push(`AI prompt/workflow leak (${audit.aiMetadata.generators.join(', ')})`);
    }

    const creatorParts = [];
    if (audit.exif?.artist) creatorParts.push(`Artist: ${audit.exif.artist}`);
    if (audit.exif?.copyright) creatorParts.push(`Copyright: ${audit.exif.copyright}`);
    if (audit.exif?.bodySerialNumber) creatorParts.push('BodySerialNumber');
    if (audit.exif?.lensSerialNumber) creatorParts.push('LensSerialNumber');
    if (audit.xmp?.creator) creatorParts.push(`dc:creator: ${audit.xmp.creator}`);
    if (audit.xmp?.rights) creatorParts.push(`dc:rights: ${audit.xmp.rights}`);
    if (audit.iptc?.byline) creatorParts.push(`IPTC By-line: ${audit.iptc.byline}`);
    if (audit.iptc?.copyright) creatorParts.push(`IPTC Copyright: ${audit.iptc.copyright}`);
    if (creatorParts.length > 0) {
        isHigh = true;
        reasons.push(`Creator/serial PII (${creatorParts.join('; ')})`);
    }

    const mediumParts = [];
    if (audit.exif?.make || audit.exif?.model) {
        mediumParts.push(`Camera: ${[audit.exif.make, audit.exif.model].filter(Boolean).join(' ')}`);
    }
    if (audit.exif?.software || audit.xmp?.creatorTool) {
        mediumParts.push(`Software: ${audit.exif?.software || audit.xmp?.creatorTool}`);
    }
    if (audit.exif?.dateTimeOriginal || audit.exif?.dateTime || audit.xmp?.createDate || audit.png?.time) {
        mediumParts.push('Capture/edit timestamps');
    }
    if (audit.iptc && (audit.iptc.city || audit.iptc.country)) {
        mediumParts.push(`IPTC location (${[audit.iptc.city, audit.iptc.country].filter(Boolean).join(', ')})`);
    }
    if (Array.isArray(audit.com) && audit.com.length > 0) {
        mediumParts.push(`JPEG COM comment (${audit.com.length})`);
    }
    if (audit.png?.textChunks?.length > 0 && !audit.aiMetadata?.detected) {
        mediumParts.push(`PNG text chunks (${audit.png.textChunks.length})`);
    }
    const hasNonOrientationExif = Boolean(
        audit.exif && Object.entries(audit.exif).some(([k, v]) => k !== 'orientation' && v !== null && v !== undefined)
    );
    if (audit.xmp?.aiDisclosure) {
        mediumParts.push(`IPTC DigitalSourceType (${audit.xmp.aiDisclosure})`);
    }
    if (hasNonOrientationExif && !isHigh && mediumParts.length === 0) {
        mediumParts.push('EXIF metadata tags');
    }
    if (audit.xmp && !isHigh && mediumParts.length === 0) {
        mediumParts.push('XMP XML metadata');
    }
    if (audit.webp?.features?.hasExif || audit.webp?.features?.hasXmp) {
        if (!isHigh && mediumParts.length === 0) mediumParts.push('WebP EXIF/XMP flags');
    }

    if (mediumParts.length > 0) {
        isMedium = true;
        reasons.push(...mediumParts);
    }

    const riskGrade = isHigh ? 'HIGH' : (isMedium ? 'MEDIUM' : 'CLEAN');
    return { riskGrade, riskReasons: reasons };
}

/**
 * Inspect image metadata across JPEG, PNG, and WebP completely in-memory.
 */
export function inspectImageMetadata(input, options = {}) {
    const bytes = asUint8Array(input);
    const filename = typeof options === 'string' ? options : (options.filename || 'image');
    const format = detectImageFormat(bytes);

    if (format === 'unknown') {
        throw new Error('Unsupported or invalid image header. Expected JPEG (FFD8), PNG (89 50 4E 47), or WebP (RIFF....WEBP).');
    }

    const mimeMap = { jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
    const parsed = format === 'jpeg'
        ? parseJpeg(bytes)
        : (format === 'png' ? parsePng(bytes) : parseWebp(bytes));

    const gps = parsed.exif?.gps || null;
    const aiDisclosure = parsed.xmp?.aiDisclosure || null;
    const baseAudit = {
        filename,
        format,
        mimeType: mimeMap[format],
        byteLength: bytes.length,
        width: parsed.width,
        height: parsed.height,
        stripSupported: true,
        metadataChunks: parsed.metadataChunks,
        strippableChunks: parsed.strippableChunks,
        exif: parsed.exif,
        gps,
        xmp: parsed.xmp,
        iptc: parsed.iptc,
        icc: parsed.icc,
        com: parsed.com,
        png: parsed.png,
        webp: parsed.webp,
        c2pa: parsed.c2pa,
        aiMetadata: parsed.aiMetadata,
        aiDisclosure,
        warnings: parsed.warnings || [],
    };

    const { riskGrade, riskReasons } = gradePrivacyRisk(baseAudit);
    const hasCreatorPii = Boolean(
        parsed.exif?.artist ||
        parsed.exif?.copyright ||
        parsed.exif?.bodySerialNumber ||
        parsed.exif?.lensSerialNumber ||
        parsed.xmp?.creator ||
        parsed.xmp?.rights ||
        parsed.iptc?.byline ||
        parsed.iptc?.copyright
    );

    return {
        ...baseAudit,
        riskGrade,
        riskReasons,
        summary: {
            hasGps: Boolean(gps && gps.latitude !== null && gps.longitude !== null),
            hasExif: Boolean(parsed.exif),
            hasXmp: Boolean(parsed.xmp),
            hasIptc: Boolean(parsed.iptc),
            hasIcc: Boolean(parsed.icc),
            hasCom: parsed.com.length > 0,
            hasC2pa: parsed.c2pa.detected,
            hasAiMetadata: parsed.aiMetadata.detected,
            hasAiDisclosure: Boolean(aiDisclosure),
            hasCreatorPii,
        },
    };
}

function extractJpegNonDefaultOrientation(bytes) {
    let pos = 2;
    while (pos < bytes.length - 1) {
        if (bytes[pos] !== 0xff) {
            pos += 1;
            continue;
        }
        while (pos < bytes.length && bytes[pos] === 0xff) {
            pos += 1;
        }
        if (pos >= bytes.length) break;
        const marker = bytes[pos++];
        if (marker === JPEG_EOI || marker === JPEG_SOS) break;
        if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01 || marker === JPEG_SOI) {
            continue;
        }
        if (pos + 2 > bytes.length) break;
        const segLen = readUint16BE(bytes, pos);
        if (segLen < 2 || pos + segLen > bytes.length) break;
        if (marker === 0xe1) {
            const payload = bytes.subarray(pos + 2, pos + segLen);
            if (startsWithAscii(payload, 'Exif\0\0')) {
                const parsed = parseExifBuffer(payload);
                const ori = parsed?.orientation;
                if (Number.isInteger(ori) && ori >= 2 && ori <= 8) {
                    return ori;
                }
            }
        }
        pos += segLen;
    }
    return null;
}

/**
 * Build a minimal 34-byte (segLen=34, 36B with FFE1 marker) APP1 EXIF segment containing ONLY IFD0 Orientation (2..8).
 */
function buildMinimalOrientationApp1(orientation) {
    const seg = new Uint8Array(36);
    seg[0] = 0xff;
    seg[1] = 0xe1;
    seg[2] = 0x00;
    seg[3] = 34;
    seg[4] = 0x45; seg[5] = 0x78; seg[6] = 0x69; seg[7] = 0x66; seg[8] = 0x00; seg[9] = 0x00;
    seg[10] = 0x49; seg[11] = 0x49;
    seg[12] = 0x2a; seg[13] = 0x00;
    seg[14] = 0x08; seg[15] = 0x00; seg[16] = 0x00; seg[17] = 0x00;
    seg[18] = 0x01; seg[19] = 0x00;
    seg[20] = 0x12; seg[21] = 0x01;
    seg[22] = 0x03; seg[23] = 0x00;
    seg[24] = 0x01; seg[25] = 0x00; seg[26] = 0x00; seg[27] = 0x00;
    seg[28] = orientation & 0xff; seg[29] = 0x00; seg[30] = 0x00; seg[31] = 0x00;
    return seg;
}

/**
 * Lossless binary JPEG metadata stripper.
 * Removes APP1..APP15 + COM while preserving SOI, APP0, APP14 "Adobe", SOF, DHT, DQT, DRI, SOS, entropy scan data, and EOI.
 * Preserves EXIF Orientation (2..8) as a minimal Orientation-only APP1 segment so portrait photos stay upright.
 * Optional { preserveIcc: true } retains APP2 ICC_PROFILE segments.
 */
export function stripJpegMetadata(input, options = {}) {
    const bytes = asUint8Array(input);
    const preserveIcc = Boolean(options.preserveIcc);
    if (detectImageFormat(bytes) !== 'jpeg') {
        throw new Error('Invalid JPEG header (expected FFD8).');
    }

    const orientationToKeep = extractJpegNonDefaultOrientation(bytes);
    const parts = [new Uint8Array([0xff, JPEG_SOI])];
    let pos = 2;
    let sawEoi = false;
    let orientationInserted = false;

    while (pos < bytes.length - 1) {
        if (bytes[pos] !== 0xff) {
            pos += 1;
            continue;
        }
        while (pos < bytes.length && bytes[pos] === 0xff) {
            pos += 1;
        }
        if (pos >= bytes.length) break;
        const marker = bytes[pos++];

        if (marker === JPEG_EOI) {
            parts.push(new Uint8Array([0xff, JPEG_EOI]));
            sawEoi = true;
            break;
        }
        if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01 || marker === JPEG_SOI) {
            if (marker !== 0x00) parts.push(new Uint8Array([0xff, marker]));
            continue;
        }
        if (pos + 2 > bytes.length) break;
        const segLen = readUint16BE(bytes, pos);
        if (segLen < 2 || pos + segLen > bytes.length) {
            throw new Error(`Invalid JPEG segment length at offset ${pos}`);
        }
        const segmentBytes = bytes.subarray(pos - 2, pos + segLen);
        const payload = bytes.subarray(pos + 2, pos + segLen);

        if (orientationToKeep && !orientationInserted && marker !== 0xe0) {
            parts.push(buildMinimalOrientationApp1(orientationToKeep));
            orientationInserted = true;
        }

        const isApp1To15 = marker >= 0xe1 && marker <= 0xef;
        const isCom = marker === JPEG_COM;
        const isKeepIcc = preserveIcc && marker === 0xe2 && startsWithAscii(payload, 'ICC_PROFILE\0');
        const isKeepAdobeApp14 = marker === 0xee && startsWithAscii(payload, 'Adobe');

        if ((!isApp1To15 && !isCom) || isKeepIcc || isKeepAdobeApp14) {
            parts.push(segmentBytes);
        }

        pos += segLen;
        if (marker === JPEG_SOS) {
            const scanEnd = findEntropyScanEnd(bytes, pos);
            if (scanEnd > pos) {
                parts.push(bytes.subarray(pos, scanEnd));
            }
            pos = scanEnd;
        }
    }

    if (orientationToKeep && !orientationInserted) {
        parts.splice(1, 0, buildMinimalOrientationApp1(orientationToKeep));
    }
    if (!sawEoi) {
        parts.push(new Uint8Array([0xff, JPEG_EOI]));
    }
    return concatUint8Arrays(parts);
}

/**
 * Lossless binary PNG metadata chunk stripper using a strict metadata blocklist and fresh IEEE CRC32 recalculation.
 * Always drops tEXt, zTXt, iTXt, eXIf, tIME, and caBX.
 * Preserves ALL pixel, APNG (acTL, fcTL, fdAT), HDR (cICP, mDCV, cLLI), bKGD/tRNS/PLTE, and (when preserveIcc is true) iCCP/sRGB/gAMA/cHRM/pHYs chunks.
 */
export function stripPngMetadata(input, options = {}) {
    const bytes = asUint8Array(input);
    const preserveIcc = Boolean(options.preserveIcc || options.preserveColorChunks);
    const preserveColorChunks = Boolean(options.preserveColorChunks);
    const preserveSrgb = Boolean(preserveIcc || preserveColorChunks || options.preserveSrgb);
    const preserveGama = Boolean(preserveIcc || preserveColorChunks || options.preserveGama);

    if (detectImageFormat(bytes) !== 'png') {
        throw new Error('Invalid PNG header (expected 89 50 4E 47 0D 0A 1A 0A).');
    }

    const parts = [PNG_SIGNATURE];
    let pos = 8;
    let sawIend = false;

    while (pos + 12 <= bytes.length) {
        const len = readUint32BE(bytes, pos);
        const type = readAscii(bytes, pos + 4, 4);
        const dataStart = pos + 8;
        const dataEnd = dataStart + len;
        if (dataEnd + 4 > bytes.length) {
            throw new Error(`Truncated PNG chunk "${type}" at offset ${pos}`);
        }

        let shouldDrop = PNG_METADATA_BLOCKLIST.has(type);
        if (!shouldDrop && PNG_COLOR_OR_DENSITY_CHUNKS.has(type)) {
            if (type === 'sRGB') shouldDrop = !preserveSrgb;
            else if (type === 'gAMA') shouldDrop = !preserveGama;
            else shouldDrop = !preserveIcc;
        }

        if (!shouldDrop) {
            const chunkOut = new Uint8Array(12 + len);
            writeUint32BE(chunkOut, 0, len);
            chunkOut.set(bytes.subarray(pos + 4, dataEnd), 4);
            const crc = crc32(chunkOut, 4, 8 + len);
            writeUint32BE(chunkOut, 8 + len, crc);
            parts.push(chunkOut);
        }

        pos = dataEnd + 4;
        if (type === 'IEND') {
            sawIend = true;
            break;
        }
    }

    if (!sawIend) {
        const iend = new Uint8Array(12);
        iend.set(textEncoder.encode('IEND'), 4);
        writeUint32BE(iend, 8, crc32(iend, 4, 8));
        parts.push(iend);
    }

    return concatUint8Arrays(parts);
}

/**
 * Lossless binary WebP metadata stripper.
 * Removes EXIF, XMP , C2PA, JUMB (and ICCP unless preserveIcc is true),
 * clears VP8X EXIF/XMP/(ICC) flags, respects RIFF odd-byte padding, and updates RIFF size.
 */
export function stripWebpMetadata(input, options = {}) {
    const bytes = asUint8Array(input);
    const preserveIcc = Boolean(options.preserveIcc);
    if (detectImageFormat(bytes) !== 'webp') {
        throw new Error('Invalid WebP header (expected RIFF....WEBP).');
    }

    const dropSet = new Set(['EXIF', 'XMP ', 'C2PA', 'JUMB']);
    if (!preserveIcc) dropSet.add('ICCP');

    const rawChunks = [];
    let hasSimpleBitstream = false;
    let hasKeptIcc = false;

    let pos = 12;
    while (pos + 8 <= bytes.length) {
        const fourcc = readAscii(bytes, pos, 4);
        const size = readUint32LE(bytes, pos + 4);
        const dataStart = pos + 8;
        const dataEnd = dataStart + size;
        if (dataEnd > bytes.length) {
            throw new Error(`Truncated WebP chunk "${fourcc}" at offset ${pos}`);
        }
        if (fourcc === 'VP8 ' || fourcc === 'VP8L') {
            hasSimpleBitstream = true;
        }
        if (fourcc === 'ICCP' && preserveIcc) {
            hasKeptIcc = true;
        }
        rawChunks.push({ fourcc, size, headerStart: pos, dataStart, dataEnd });
        pos = dataStart + size + (size % 2);
    }

    const header = new Uint8Array(12);
    header.set(textEncoder.encode('RIFF'), 0);
    header.set(textEncoder.encode('WEBP'), 8);
    const parts = [header];

    for (const chunk of rawChunks) {
        if (dropSet.has(chunk.fourcc)) continue;
        const payload = new Uint8Array(bytes.subarray(chunk.dataStart, chunk.dataEnd));
        if (chunk.fourcc === 'VP8X' && payload.length >= 10) {
            payload[0] &= ~(VP8X_FLAG_EXIF | VP8X_FLAG_XMP);
            if (!preserveIcc || !hasKeptIcc) {
                payload[0] &= ~VP8X_FLAG_ICC;
            }
            const remainingFlags = payload[0] & (VP8X_FLAG_ICC | VP8X_FLAG_ALPHA | VP8X_FLAG_ANIM);
            if (remainingFlags === 0 && hasSimpleBitstream) {
                continue;
            }
        }
        const paddedSize = chunk.size + (chunk.size % 2);
        const chunkOut = new Uint8Array(8 + paddedSize);
        chunkOut.set(bytes.subarray(chunk.headerStart, chunk.headerStart + 4), 0);
        writeUint32LE(chunkOut, 4, chunk.size);
        chunkOut.set(payload, 8);
        parts.push(chunkOut);
    }

    const out = concatUint8Arrays(parts);
    writeUint32LE(out, 4, out.length - 8);
    return out;
}

/**
 * Detect format and strip identifying metadata losslessly in one call.
 */
export function stripImageMetadata(input, options = {}) {
    const bytes = asUint8Array(input);
    const format = detectImageFormat(bytes);
    let stripped;
    let mimeType;
    let orientationPreserved = null;
    if (format === 'jpeg') {
        orientationPreserved = extractJpegNonDefaultOrientation(bytes);
        stripped = stripJpegMetadata(bytes, options);
        mimeType = 'image/jpeg';
    } else if (format === 'png') {
        stripped = stripPngMetadata(bytes, options);
        mimeType = 'image/png';
    } else if (format === 'webp') {
        stripped = stripWebpMetadata(bytes, options);
        mimeType = 'image/webp';
    } else {
        throw new Error('Unsupported or invalid image header. Expected JPEG, PNG, or WebP.');
    }

    return {
        bytes: stripped,
        format,
        mimeType,
        beforeBytes: bytes.length,
        afterBytes: stripped.length,
        savedBytes: Math.max(0, bytes.length - stripped.length),
        orientationPreserved,
    };
}

function escapeMarkdownCell(value) {
    return String(value ?? '')
        .replace(/[\r\n]+/g, ' ')
        .replace(/([\\|`[\]!])/g, '\\$1');
}

function normalizeAuditList(results) {
    return Array.isArray(results) ? results : [results];
}

/**
 * Export single or batch inspection results as embeddable Markdown with single-line attribution.
 */
export function auditToMarkdown(results) {
    const list = normalizeAuditList(results).filter(Boolean);
    const lines = [
        '# Image Metadata & Privacy Audit',
        '',
        '| File | Format | Dimensions | Size | Risk Grade | GPS | Camera / Software | AI Prompt / C2PA |',
        '| :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- |',
    ];

    for (const item of list) {
        const dims = item.width && item.height ? `${item.width}x${item.height}` : '-';
        const gpsText = item.gps ? `${item.gps.latitude}, ${item.gps.longitude}` : 'None';
        const camSw = [item.exif?.make, item.exif?.model, item.exif?.software || item.xmp?.creatorTool]
            .filter(Boolean)
            .join(' / ') || 'None';
        const aiC2pa = [
            item.aiMetadata?.detected ? `AI: ${item.aiMetadata.generators.join(', ')}` : null,
            item.c2pa?.detected ? `C2PA: ${item.c2pa.sources.join(', ')}` : null,
        ].filter(Boolean).join('; ') || 'None';
        const safeName = escapeMarkdownCell(item.filename || 'image');
        const safeCamSw = escapeMarkdownCell(camSw);
        const safeAiC2pa = escapeMarkdownCell(aiC2pa);
        lines.push(`| ${safeName} | ${escapeMarkdownCell(String(item.format || '').toUpperCase())} | ${dims} | ${item.byteLength} B | **${escapeMarkdownCell(item.riskGrade)}** | ${escapeMarkdownCell(gpsText)} | ${safeCamSw} | ${safeAiC2pa} |`);
    }

    for (const item of list) {
        if (!item.riskReasons || item.riskReasons.length === 0) continue;
        lines.push('');
        lines.push(`- **${escapeMarkdownCell(item.filename)}** (${escapeMarkdownCell(item.riskGrade)}): ${escapeMarkdownCell(item.riskReasons.join('; '))}`);
    }

    lines.push('');
    lines.push(ATTRIBUTION_LINE);
    return lines.join('\n');
}

/**
 * Export single or batch inspection results as structured JSON with single-line attribution.
 */
export function auditToJson(results, options = {}) {
    const list = normalizeAuditList(results).filter(Boolean);
    const pretty = options.pretty !== false;
    const summary = {
        totalFiles: list.length,
        highRisk: list.filter((r) => r.riskGrade === 'HIGH').length,
        mediumRisk: list.filter((r) => r.riskGrade === 'MEDIUM').length,
        clean: list.filter((r) => r.riskGrade === 'CLEAN').length,
        withGps: list.filter((r) => r.summary?.hasGps).length,
        withAiMetadata: list.filter((r) => r.summary?.hasAiMetadata).length,
        withC2pa: list.filter((r) => r.summary?.hasC2pa).length,
    };

    const payload = {
        tool: 'Apps66 Image Metadata Inspector',
        source: ATTRIBUTION_URL,
        inspectedAt: new Date().toISOString(),
        summary,
        files: list,
    };

    return JSON.stringify(payload, null, pretty ? 2 : 0);
}

function sanitizeCsvCell(value) {
    if (value === null || value === undefined) return '';
    if (typeof value === 'number') {
        return Number.isFinite(value) ? String(value) : '';
    }
    if (typeof value === 'boolean') {
        return value ? 'true' : 'false';
    }
    let str = String(value);
    if (/^[=+\-@\t\r]/.test(str) || /^[\s\u00a0]+[=+\-@]/.test(str)) {
        str = `'${str}`;
    }
    if (/[",\r\n]/.test(str)) {
        return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
}

/**
 * Export single or batch inspection results as formula-injection-safe RFC 4180 CSV.
 */
export function auditToCsv(results) {
    const list = normalizeAuditList(results).filter(Boolean);
    const headers = [
        'filename',
        'format',
        'width',
        'height',
        'byte_length',
        'risk_grade',
        'has_gps',
        'latitude',
        'longitude',
        'altitude_m',
        'camera_make',
        'camera_model',
        'software',
        'creator',
        'ai_generators',
        'c2pa_detected',
        'metadata_chunks',
        'risk_reasons',
        'attribution',
    ];
    const rows = [headers.join(',')];

    for (const item of list) {
        const creator = item.xmp?.creator || item.exif?.artist || item.iptc?.byline || '';
        const row = [
            item.filename || 'image',
            item.format || '',
            item.width ?? '',
            item.height ?? '',
            item.byteLength ?? 0,
            item.riskGrade || '',
            Boolean(item.summary?.hasGps),
            item.gps?.latitude ?? '',
            item.gps?.longitude ?? '',
            item.gps?.altitude ?? '',
            item.exif?.make || '',
            item.exif?.model || '',
            item.exif?.software || item.xmp?.creatorTool || '',
            creator,
            (item.aiMetadata?.generators || []).join('; '),
            Boolean(item.c2pa?.detected),
            (item.metadataChunks || []).join('; '),
            (item.riskReasons || []).join('; '),
            ATTRIBUTION_URL,
        ];
        rows.push(row.map(sanitizeCsvCell).join(','));
    }

    return `${rows.join('\r\n')}\r\n`;
}
