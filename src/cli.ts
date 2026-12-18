#!/usr/bin/env bun
import { readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, isAbsolute, relative, resolve, sep } from 'node:path';
import {
  DEMO_HTML,
  RULES,
  auditHtml,
  formatAudit,
  normalizeAlgorithm,
  resultMeetsThreshold,
  sriHash,
  type OutputFormat,
  type Severity,
} from './engine/index.ts';
import { runMcp } from './mcp.ts';

function usage(): string {
  return `SRIHash CLI — HTML Subresource Integrity, CDN Supply-Chain & Script-Tag Security Gate

Usage:
  srihash check <index.html|-> [--format text|json|markdown|sarif|github] [--fail-on critical|high|medium|low|none]
                [--allow-host <host>]... [--payment-page] [--workspace <root>] [-o report]
  srihash demo [--format text|json|markdown|sarif|github] [--fail-on critical|high|medium|low|none]
  srihash hash <bundle.js|-> [--alg sha384|sha512|sha256] [--json]
  srihash list-rules
  srihash mcp

Examples:
  srihash check index.html --format github --fail-on high
  srihash check checkout.html --format sarif --allow-host cdn.jsdelivr.net --fail-on high
  srihash hash bundle.js --alg sha384
  srihash mcp
`;
}

type FlagValue = string | true | string[];

interface Args {
  positional: string[];
  flags: Record<string, FlagValue>;
}

function parseArgs(argv: string[]): Args {
  const positional: string[] = [];
  const flags: Record<string, FlagValue> = {};
  const addFlag = (key: string, value: string | true) => {
    const existing = flags[key];
    if (existing === undefined) {
      flags[key] = value;
    } else if (Array.isArray(existing)) {
      if (typeof value === 'string') existing.push(value);
    } else if (typeof existing === 'string' && typeof value === 'string') {
      flags[key] = [existing, value];
    } else if (typeof value === 'string') {
      flags[key] = [value];
    }
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg === '-o') {
      const next = argv[++i];
      if (next === undefined) throw new Error('-o requires a path');
      addFlag('output', next);
      continue;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 2) {
        addFlag(arg.slice(2, eq), arg.slice(eq + 1));
        continue;
      }
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        addFlag(key, next);
        i++;
      } else {
        addFlag(key, true);
      }
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function stringFlag(args: Args, key: string): string | undefined {
  const value = args.flags[key];
  return typeof value === 'string' ? value : undefined;
}

function listFlag(args: Args, key: string): string[] {
  const value = args.flags[key];
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value;
  return [];
}

function booleanFlag(args: Args, key: string): boolean {
  return args.flags[key] === true || args.flags[key] === 'true';
}

function workspaceFile(root: string, source: string): string {
  const workspace = realpathSync.native(root);
  const file = realpathSync.native(resolve(workspace, source));
  const path = relative(workspace, file);
  if (isAbsolute(path) || path === '..' || path.startsWith(`..${sep}`) || !statSync(file).isFile()) {
    throw new Error('Expected a regular HTML file inside the workspace');
  }
  return file;
}

function readText(source: string): string {
  return readFileSync(source === '-' ? 0 : source, 'utf8');
}

const FORMATS: Record<string, OutputFormat> = {
  text: 'text',
  json: 'json',
  markdown: 'markdown',
  md: 'markdown',
  sarif: 'sarif',
  github: 'github',
  annotations: 'github',
};

const FAIL_ON: Record<string, Severity | 'none'> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  none: 'none',
};

function outputText(text: string, args: Args): void {
  const output = stringFlag(args, 'output');
  if (output) {
    writeFileSync(output, text);
    return;
  }
  process.stdout.write(text);
}

function runCheck(args: Args, demo: boolean): void {
  const formatRaw = (stringFlag(args, 'format') ?? 'text').toLowerCase();
  const format = FORMATS[formatRaw];
  if (!format) throw new Error(`Unknown format: ${formatRaw}`);
  const failOnRaw = (stringFlag(args, 'fail-on') ?? 'high').toLowerCase();
  const failOn = FAIL_ON[failOnRaw];
  if (failOn === undefined) throw new Error(`Unknown fail-on threshold: ${failOnRaw}`);

  let html = DEMO_HTML;
  let filename = 'index.html';
  if (!demo) {
    const source = args.positional[0] ?? stringFlag(args, 'file');
    if (!source) throw new Error('An HTML file is required (or use "srihash demo")');
    const workspace = stringFlag(args, 'workspace');
    const file = workspace === undefined ? source : workspaceFile(workspace, source);
    html = readText(file);
    filename = file === '-' ? 'index.html' : basename(source);
  }
  const allowHosts = [...listFlag(args, 'allow-host'), ...listFlag(args, 'allow-hosts')]
    .flatMap((item) => item.split(','))
    .map((item) => item.trim())
    .filter(Boolean);
  const result = auditHtml(html, {
    allowedHosts: allowHosts,
    ...(booleanFlag(args, 'payment-page') ? { paymentPage: true } : {}),
  });
  const text = formatAudit(result, format, { filename, toolUri: 'https://srihash.dev', version: '1.0.0' });
  outputText(text, args);
  if (resultMeetsThreshold(result, failOn)) {
    process.exitCode = 1;
    process.stderr.write(
      `SRIHash gate failed: findings at or above "${failOn}" severity (grade ${result.grade.letter}, score ${result.grade.score}).\n`,
    );
  }
}

function runHash(args: Args): void {
  const source = args.positional[0] ?? stringFlag(args, 'file');
  if (!source) throw new Error('A script or stylesheet file (or -) is required');
  const content = readText(source);
  const algorithm = normalizeAlgorithm(stringFlag(args, 'alg') ?? stringFlag(args, 'algorithm') ?? 'sha384');
  const hash = sriHash(content, algorithm);
  if (booleanFlag(args, 'json') || stringFlag(args, 'format') === 'json') {
    process.stdout.write(
      `${JSON.stringify({ algorithm, hash, token: `'${hash}'`, integrity: hash }, null, 2)}\n`,
    );
  } else {
    process.stdout.write(`${hash}\n`);
  }
}

function main(): void {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    process.stdout.write(usage());
    return;
  }
  if (argv[0] === '--version' || argv[0] === '-v') {
    process.stdout.write('1.0.0\n');
    return;
  }
  const command = argv[0];
  const args = parseArgs(argv.slice(1));

  if (command === 'check') {
    runCheck(args, false);
    return;
  }
  if (command === 'demo') {
    runCheck(args, true);
    return;
  }
  if (command === 'hash') {
    runHash(args);
    return;
  }
  if (command === 'list-rules') {
    for (const rule of RULES) {
      process.stdout.write(`${rule.id}\t${rule.severity}\t/rules/${rule.slug}\t${rule.title}\n`);
    }
    return;
  }
  if (command === 'mcp') {
    runMcp();
    return;
  }
  process.stderr.write(`Unknown command: ${command}\n\n${usage()}`);
  process.exitCode = 1;
}

try {
  main();
} catch (error) {
  process.stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
