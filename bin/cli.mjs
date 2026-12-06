#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import {
    auditToCsv,
    auditToJson,
    auditToMarkdown,
    inspectImageMetadata,
    stripImageMetadata,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_PATH = path.resolve(__dirname, '../package.json');

function getVersion() {
    try {
        const pkg = JSON.parse(fs.readFileSync(PKG_PATH, 'utf8'));
        return pkg.version || '1.0.0';
    } catch {
        return '1.0.0';
    }
}

function printHelp() {
    const help = [
        'image-metadata-inspector - Zero-dependency binary EXIF, GPS, AI prompt & C2PA inspector and lossless stripper',
        '',
        'Usage:',
        '  image-metadata-inspector inspect <file...> [--json | --md | --csv]',
        '  image-metadata-inspector strip <input> <output> [--drop-icc]',
        '  image-metadata-inspector --help | --version',
        '',
        'Commands:',
        '  inspect   Inspect one or more JPEG, PNG, or WebP files locally and print a privacy audit.',
        '            Default output format is Markdown (--md).',
        '  strip     Losslessly remove EXIF, GPS, XMP, IPTC, COM, PNG text/eXIf/caBX, and WebP metadata',
        '            without re-encoding pixels. Retains ICC color profiles unless --drop-icc is set.',
        '',
        'Options:',
        '  --json       Output structured JSON audit report',
        '  --md         Output Markdown summary table and risk reasons (default for inspect)',
        '  --csv        Output formula-safe RFC 4180 CSV audit report',
        '  --drop-icc   Also remove embedded ICC color profiles during strip (APP2 / iCCP / ICCP)',
        '  -h, --help   Show this help message',
        '  -v, --version Show package version',
        '',
        'Browser UI: https://apps66.com/image-metadata-inspector',
    ].join('\n');
    console.log(help);
}

function runInspect(args) {
    let format = null;
    const files = [];

    for (const arg of args) {
        if (arg === '--json') {
            if (format && format !== 'json') {
                throw new Error('Specify only one output format flag (--json, --md, or --csv).');
            }
            format = 'json';
        } else if (arg === '--md' || arg === '--markdown') {
            if (format && format !== 'md') {
                throw new Error('Specify only one output format flag (--json, --md, or --csv).');
            }
            format = 'md';
        } else if (arg === '--csv') {
            if (format && format !== 'csv') {
                throw new Error('Specify only one output format flag (--json, --md, or --csv).');
            }
            format = 'csv';
        } else if (arg.startsWith('-')) {
            throw new Error(`Unknown inspect option: ${arg}`);
        } else {
            files.push(arg);
        }
    }

    if (files.length === 0) {
        throw new Error('Missing file argument. Usage: image-metadata-inspector inspect <file...> [--json|--md|--csv]');
    }

    const audits = [];
    for (const filePath of files) {
        const bytes = fs.readFileSync(filePath);
        audits.push(inspectImageMetadata(bytes, path.basename(filePath)));
    }

    const chosenFormat = format || 'md';
    if (chosenFormat === 'json') {
        process.stdout.write(`${auditToJson(audits)}\n`);
    } else if (chosenFormat === 'csv') {
        process.stdout.write(auditToCsv(audits));
    } else {
        process.stdout.write(`${auditToMarkdown(audits)}\n`);
    }
}

function runStrip(args) {
    let dropIcc = false;
    const positional = [];

    for (const arg of args) {
        if (arg === '--drop-icc') {
            dropIcc = true;
        } else if (arg === '--preserve-icc' || arg === '--keep-icc') {
            dropIcc = false;
        } else if (arg.startsWith('-')) {
            throw new Error(`Unknown strip option: ${arg}`);
        } else {
            positional.push(arg);
        }
    }

    if (positional.length !== 2) {
        throw new Error('Expected <input> and <output>. Usage: image-metadata-inspector strip <input> <output> [--drop-icc]');
    }

    const [inputPath, outputPath] = positional;
    const inputBytes = fs.readFileSync(inputPath);
    const result = stripImageMetadata(inputBytes, { preserveIcc: !dropIcc });

    const outDir = path.dirname(outputPath);
    if (outDir && outDir !== '.') {
        fs.mkdirSync(outDir, { recursive: true });
    }
    fs.writeFileSync(outputPath, result.bytes);

    const iccStatus = dropIcc ? 'ICC dropped' : 'ICC preserved when present';
    console.log(
        `Stripped ${inputPath} -> ${outputPath} (${result.format.toUpperCase()}): ` +
        `${result.beforeBytes} B -> ${result.afterBytes} B (saved ${result.savedBytes} B, ${iccStatus})`
    );
}

function main() {
    const argv = process.argv.slice(2);
    if (argv.length === 0) {
        printHelp();
        process.exitCode = 1;
        return;
    }

    const cmd = argv[0];
    if (cmd === '-h' || cmd === '--help' || cmd === 'help') {
        printHelp();
        return;
    }
    if (cmd === '-v' || cmd === '--version') {
        console.log(getVersion());
        return;
    }

    try {
        if (cmd === 'inspect') {
            runInspect(argv.slice(1));
        } else if (cmd === 'strip') {
            runStrip(argv.slice(1));
        } else {
            throw new Error(`Unknown command "${cmd}". Expected "inspect" or "strip".`);
        }
    } catch (err) {
        console.error(`Error: ${err && err.message ? err.message : String(err)}`);
        process.exitCode = 1;
    }
}

main();
