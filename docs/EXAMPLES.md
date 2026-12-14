# HoneyBadger Usage Examples

## CLI

### Scan a public GitHub repo
    honeybadger scan github.com/someone/some-skill

### Scan with strict paranoia
    honeybadger scan github.com/someone/some-skill --paranoia strict

### Offline scan of a local directory
    honeybadger scan ./my-local-project --offline

### Human-readable output
    honeybadger scan github.com/someone/some-skill --format text

### Verify an update hasn't changed
    honeybadger scan github.com/someone/some-skill --installed-sha abc123... --db ./audit.jsonl

A matching digest only reuses a prior PASS when the audit DB already holds a
complete PASS record for the same source content under the same policy;
otherwise the full scan runs. Each reuse appends an `"audit_reused": true`
receipt record.

### Detect MCP tool definition changes (rug-pull detection)
    honeybadger scan github.com/someone/some-mcp --installed-tool-hash def456...

### Audit-cache bypass (full scan even when already verified)
    honeybadger scan github.com/someone/some-skill --force

### Scan a monorepo subdirectory
    honeybadger scan github.com/someone/monorepo --path skills/my-skill

### Write audit trail (JSONL)
    honeybadger scan github.com/someone/some-skill --db ./audit.jsonl

### SARIF output
    honeybadger scan github.com/someone/some-skill --format sarif

### Rules CLI
    honeybadger rules list          # List all available rules
    honeybadger rules explain <rule-id>  # Show detailed information about a specific rule

### Scan via SSH URL
    honeybadger scan git@github.com:someone/some-skill.git

Note: When scanning private repositories via SSH URL, you must have SSH keys properly configured and added to your SSH agent. The repository must be accessible using your default SSH key or the key specified in your SSH configuration.

### SARIF output example
    honeybadger scan github.com/someone/some-skill --format sarif

### Rules CLI example
    honeybadger rules list          # List all available rules
    honeybadger rules explain SECRET_IN_CODE  # Show detailed information about a specific rule

### SSH URL scan example
    honeybadger scan git@github.com:someone/some-skill.git

## MCP Server

### Start as MCP server
    honeybadger --mcp-server

### JSON-RPC call example (tools/call)
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "honeybadger_scan",
    "arguments": {
      "repo_url": "github.com/someone/some-skill",
      "paranoia": "family"
    }
  }
}
```

### MCP tool parameters

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `repo_url` | string | Yes | GitHub or GitLab repository URL, or local filesystem path |
| `paranoia` | string | No | `minimal`, `family`, `strict`, or `paranoid` (default: `family`) |
| `installed_sha` | string | No | SHA256 of currently installed version archive |
| `installed_tool_hash` | string | No | SHA256 of installed MCP tool definitions |
| `path` | string | No | Subdirectory within repo to scan |
| `trust_target_ignore` | bool | No | Trust a target-authored `.honeybadgerignore` (default: `false`) |
| `ignore_file` | string | No | Operator-supplied `.honeybadgerignore` policy path |

### Attestation fields
`attested` is a **presence** signal, not verification: `true` means the scan
found a build-attestation workflow (`actions/attest-build-provenance`)
configured in the repository source. No artifact signature was verified —
source scans carry only a commit SHA, never a release-artifact digest the
GitHub attestation API could be keyed by. `attested_basis` states what the
flag was derived from (`workflow_configured` when attested, `none` when not).

### Response example
```json
{
  "type": "result",
  "verdict": "PASS",
  "reasoning": "No findings at or above threshold",
  "key_finding": "",
  "finding_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
  "cve_count": 0,
  "cve_max_severity": "",
  "attested": false,
  "attested_basis": "none",
  "llm_model": "",
  "llm_used": false,
  "paranoia": "family",
  "effective_paranoia": "family",
  "scanned_at": "2026-04-05T12:00:00Z",
  "duration_ms": 3200
}
```

## NDJSON Output Events (CLI)

Each line is a self-contained JSON object:

```
{"type":"sandbox","available":false,"reason":"...","sandbox_type":"","effective_paranoia":"family"}
{"type":"progress","phase":"fetch","message":"Fetching repository..."}
{"type":"progress","phase":"scan","message":"Running security scanners..."}
{"type":"finding","severity":"HIGH","check":"secrets","file":"config.go","line":3,"message":"..."}
{"type":"cve","severity":"HIGH","check":"cve","package":"lodash","version":"4.17.4","id":"GHSA-xxxx","summary":"...","fixed_in":"4.17.5","references":["https://osv.dev/vulnerability/GHSA-xxxx"]}
{"type":"health","stars":42,"contributors":3,"age_days":365,"last_commit_days":7,...}
{"type":"result","verdict":"FAIL","reasoning":"...","finding_counts":{...},...}
```

CVE events carry a `reason` field only when severity could not be graded from a
CVSS v3/v4 score (neither the osv.dev batch response nor the follow-up
`/v1/vulns/{id}` record supplied one). In that case `severity` falls back to
`MEDIUM` and `reason` is set to `"severity_unknown"`, letting operators
distinguish a graded MEDIUM from an ungraded fallback:

```
{"type":"cve","severity":"MEDIUM","check":"cve","package":"acme","version":"1.2.3","id":"GHSA-yyyy","reason":"severity_unknown","references":["https://osv.dev/vulnerability/GHSA-yyyy"]}
```

## Exit Codes (CLI)

| Code | Meaning |
|------|---------|
| 0 | PASS -- safe to install |
| 1 | WARN -- review recommended |
| 2 | FAIL -- do not install |
| 3 | Error or unknown verdict |

The MCP server returns errors inline in the tool result rather than using exit codes.

## Scanning MCP tool definitions

### Capture a server's tool manifest

First, retrieve the `tools/list` response from the MCP server and save it to a file:

    # Using mcp-client or any MCP-compatible tool to capture tools/list output
    mcp-client stdio -- ./my-mcp-server 2>/dev/null \
      | jq '.result' > tools.json

### Scan tool definitions from a manifest

    honeybadger scan ./my-mcp-server --tool-manifest tools.json

HoneyBadger reads `tools.json` (a `tools/list` JSON response) and analyzes every
tool definition for prompt injection, Unicode obfuscation, cross-tool shadowing,
and capability mismatch. The server binary is never executed during scanning.

### Rug-pull detection against an approved baseline

Save the approved tool definitions once, then compare on each scan:

    # Save approved baseline
    cp tools.json approved.json

    # Later, after an update, detect changes
    honeybadger scan ./my-mcp-server --tool-manifest tools.json --tool-baseline approved.json

Any tool definitions that differ from `approved.json` are flagged as rug-pull
findings, letting you detect silent behavior changes between server versions.

## CI/CD Integration

### GitHub Action step
```yaml
- name: Security scan before deploy
  run: |
    go install github.com/famclaw/honeybadger/cmd/honeybadger@latest
    honeybadger scan github.com/${{ github.repository }} --paranoia family
```
