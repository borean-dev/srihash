# SRIHash

> Audit HTML and CDN script tags in CI for missing Subresource Integrity hashes and CSP drift.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://srihash.borean.dev](https://srihash.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/srihash@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_html_sri`
- `compute_sri_hash`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
