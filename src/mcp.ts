import {
  DEMO_HTML,
  InputError,
  asObject,
  auditHtml,
  normalizeAlgorithm,
  sriHash,
  type AuditOptions,
} from './engine/index.ts';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
}

type Json = Record<string, unknown>;

function send(message: Json): void {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

const TOOLS = [
  {
    name: 'audit_html_sri',
    description:
      'Audit an HTML template or page for Subresource Integrity (SRI) gaps, unpinned CDN scripts, weak/malformed integrity hashes, unsafe CSP/iframes/forms, and PCI DSS 4.0 Req 6.4.3 script inventory allowlist violations (14 deterministic rules SR001-SR014). Returns grade, findings, external script inventory, exact patched HTML, and patch notes.',
    inputSchema: {
      type: 'object',
      properties: {
        html: {
          type: 'string',
          description: 'Full HTML document or fragment to audit.',
        },
        allowed_hosts: {
          type: 'array',
          items: { type: 'string' },
          description: 'Approved third-party script hosts for PCI DSS 6.4.3 (exact host or *.domain wildcard).',
        },
        allowedHosts: {
          type: 'array',
          items: { type: 'string' },
          description: 'Alias for allowed_hosts.',
        },
        payment_page: {
          type: 'boolean',
          description: 'Force payment-page mode so sha256 integrity hashes are flagged as deprecated.',
        },
        nonce: {
          type: 'string',
          maxLength: 128,
          description: 'Fresh per-response base64 nonce for inline scripts when inserting a missing CSP. Existing policies are preserved.',
        },
        demo: {
          type: 'boolean',
          description: 'Audit the built-in vulnerable checkout HTML demo.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'compute_sri_hash',
    description:
      'Compute an exact Subresource Integrity digest (sha256-, sha384-, or sha512-<base64>) for a JavaScript or CSS file. Defaults to sha384 for PCI DSS 4.0 Req 6.4.3 checkout assets.',
    inputSchema: {
      type: 'object',
      properties: {
        content: {
          type: 'string',
          description: 'Exact file bytes as text to hash.',
        },
        source: {
          type: 'string',
          description: 'Alias for content.',
        },
        text: {
          type: 'string',
          description: 'Alias for content.',
        },
        algorithm: {
          type: 'string',
          enum: ['sha256', 'sha384', 'sha512'],
          description: 'Digest algorithm. Defaults to sha384.',
        },
      },
      additionalProperties: false,
    },
  },
];

function resolveHtmlArgs(args: unknown): { html: string; options: AuditOptions } {
  if (typeof args === 'string') return { html: args, options: {} };
  const obj = asObject(args);
  if (!obj) throw new InputError('Tool arguments must be an object');
  const html = typeof obj.html === 'string' ? obj.html : obj.demo === true ? DEMO_HTML : undefined;
  if (html === undefined) throw new InputError('Provide html or demo: true');
  const rawHosts = obj.allowed_hosts ?? obj.allowedHosts;
  if (rawHosts !== undefined && (!Array.isArray(rawHosts) || rawHosts.some((item) => typeof item !== 'string'))) {
    throw new InputError('allowed_hosts must be an array of host names');
  }
  const allowedHosts = (rawHosts as string[] | undefined) ?? [];
  const options: AuditOptions = { allowedHosts };
  if (typeof obj.payment_page === 'boolean') options.paymentPage = obj.payment_page;
  if (obj.paymentPage === true) options.paymentPage = true;
  const nonce = typeof obj.nonce === 'string' && obj.nonce.trim() ? obj.nonce.trim() : undefined;
  options.patch = {
    assets: {},
    rewrites: {},
    allowedHosts,
    ...(nonce ? { nonce } : {}),
  };
  return { html, options };
}

function textResult(value: unknown, isError = false): Json {
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  return { content: [{ type: 'text', text }], isError };
}

async function callTool(name: string, args: unknown): Promise<Json> {
  if (name === 'audit_html_sri') {
    const { html, options } = resolveHtmlArgs(args);
    const result = auditHtml(html, options);
    return textResult(result);
  }
  if (name === 'compute_sri_hash') {
    const obj = asObject(args);
    if (!obj) throw new InputError('Tool arguments must be an object');
    const content = obj.content ?? obj.source ?? obj.text;
    if (typeof content !== 'string') throw new InputError('content must be a string');
    const algorithm = normalizeAlgorithm(obj.algorithm, 'sha384');
    const hash = sriHash(content, algorithm);
    return textResult({ algorithm, hash, token: `'${hash}'`, integrity: hash });
  }
  throw new InputError(`Unknown tool: ${name}`);
}

async function handleRequest(request: JsonRpcRequest): Promise<void> {
  const id = request.id;
  const isNotification = id === undefined;
  const method = request.method;
  if (!isNotification && typeof method !== 'string') {
    send({ jsonrpc: '2.0', id: id ?? null, error: { code: -32600, message: 'Invalid Request' } });
    return;
  }
  if (typeof method !== 'string') return;
  if (isNotification) return;
  const reqId = id ?? null;
  const params = asObject(request.params) ?? {};

  if (method === 'initialize') {
    const protocolVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : '2024-11-05';
    send({
      jsonrpc: '2.0',
      id: reqId,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'srihash', version: '1.0.0' },
        instructions:
          'SRIHash audits HTML for Subresource Integrity and frontend supply-chain risk (PCI DSS 4.0 Req 6.4.3). Call audit_html_sri with html or demo:true, and compute_sri_hash for exact sha384/sha512 integrity attributes.',
      },
    });
    return;
  }
  if (method === 'ping') {
    send({ jsonrpc: '2.0', id: reqId, result: {} });
    return;
  }
  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id: reqId, result: { tools: TOOLS } });
    return;
  }
  if (method === 'tools/call') {
    const name = params.name;
    if (typeof name !== 'string') {
      send({ jsonrpc: '2.0', id: reqId, error: { code: -32602, message: 'Tool name is required' } });
      return;
    }
    if (!TOOLS.some((tool) => tool.name === name)) {
      send({ jsonrpc: '2.0', id: reqId, error: { code: -32602, message: `Unknown tool: ${name}` } });
      return;
    }
    try {
      const result = await callTool(name, params.arguments);
      send({ jsonrpc: '2.0', id: reqId, result });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Tool execution failed';
      send({ jsonrpc: '2.0', id: reqId, result: textResult(message, true) });
    }
    return;
  }
  if (method === 'resources/list') {
    send({ jsonrpc: '2.0', id: reqId, result: { resources: [] } });
    return;
  }
  if (method === 'prompts/list') {
    send({ jsonrpc: '2.0', id: reqId, result: { prompts: [] } });
    return;
  }
  send({ jsonrpc: '2.0', id: reqId, error: { code: -32601, message: 'Method not found' } });
}

async function handleLine(line: string): Promise<void> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      const obj = asObject(item);
      if (obj) await handleRequest(obj as JsonRpcRequest);
    }
    return;
  }
  const obj = asObject(parsed);
  if (!obj) {
    send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } });
    return;
  }
  await handleRequest(obj as JsonRpcRequest);
}

let started = false;

export function runMcp(): void {
  if (started) return;
  started = true;
  let buffer = '';
  let chain: Promise<void> = Promise.resolve();
  const enqueue = (line: string) => {
    chain = chain.then(() => handleLine(line)).catch(() => {
      send({ jsonrpc: '2.0', id: null, error: { code: -32603, message: 'Internal error' } });
    });
  };
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: string) => {
    buffer += chunk;
    for (;;) {
      if (/^content-length:/i.test(buffer)) {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd < 0) return;
        const header = buffer.slice(0, headerEnd);
        const match = /content-length:\s*(\d+)/i.exec(header);
        if (!match) {
          buffer = buffer.slice(headerEnd + 4);
          continue;
        }
        const length = Number(match[1]);
        const start = headerEnd + 4;
        if (buffer.length < start + length) return;
        const body = buffer.slice(start, start + length);
        buffer = buffer.slice(start + length);
        enqueue(body);
        continue;
      }
      const newline = buffer.indexOf('\n');
      if (newline < 0) return;
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (line) enqueue(line);
    }
  });
  process.stdin.on('end', () => {
    const remaining = buffer.trim();
    buffer = '';
    if (remaining) enqueue(remaining);
  });
}

const entry = process.argv[1] ?? '';
if (/(?:^|\/)(?:mcp|index)\.(?:ts|js|mjs)$/.test(entry)) {
  runMcp();
}
