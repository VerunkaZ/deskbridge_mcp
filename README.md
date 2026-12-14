# DeskBridge

Local file access for Notion AI via MCP. DeskBridge is a Windows-tested, self-hosted HTTP server for a dedicated workspace. By default it exposes only listing and bounded text reads under `files/`. An explicit local-development profile exposes the larger tool inventory. It is not the official Notion MCP server and does not sync Notion pages.

## Original tool inventory

![Original DeskBridge inventory: 15 read tools and 12 write and control tools](docs/original-tool-inventory.svg)

By default, DeskBridge exposes only `list_files` and `read_text_file`. The image shows the original inventory, not what a particular agent can access. The other tools require the local opt-in profile and may also need individual configuration or approval.

<details>
<summary>Tool IDs and profile requirements</summary>

| Profile | Purpose | Tool IDs |
| --- | --- | --- |
| Read-only (default) | Browse and read text | `list_files`, `read_text_file` |
| Workspace only | Find and inspect files | `search_file_names`, `get_file_info` |
| Workspace only | Manage files and folders | `create_directory`, `create_text_file`, `edit_text_file`, `rename_entry`, `move_trash` |
| Workspace only | Read project exports | `get_project_manifest`, `read_project_file_chunk` |
| Workspace only | Read and copy reference files | `read_reference_file_chunk`, `copy_reference_file` |
| Workspace only | Read audit logs | `list_notion_logs`, `read_notion_log` |
| Workspace + Outlook configuration | Read Outlook Bridge exports | `outlook_bridge_list`, `outlook_bridge_open`, `outlook_bridge_read`, `outlook_bridge_close` |
| Workspace + Whisper opt-in | Run local transcription jobs | `whisper_preflight`, `whisper_start`, `whisper_status`, `whisper_stop` |
| Workspace + maintenance opt-in | Use the gated maintenance pilot | `maintenance_prepare`, `maintenance_execute`, `maintenance_status`, `maintenance_stop` |

See the [server profile diagram](docs/mcp-tool-inventory.svg) and [Notion permissions checklist](docs/README.md).

</details>

## Set up your own folder

The core server was tested on Windows with Node.js 24.19.0. Python is only needed for optional modules. From PowerShell in the repository:

```powershell
npm ci --ignore-scripts
$env:MCP_PROFILE = "read-only"
$env:MCP_WORKSPACE_ROOT = Join-Path (Get-Location) 'local-workspace'
# Or choose your own dedicated absolute folder, for example 'D:\My MCP Files'.
@('files/reference', 'shared', 'inputs', 'input-logs', 'trash', 'audit/backups') |
  ForEach-Object { New-Item -ItemType Directory -Force -Path (Join-Path $env:MCP_WORKSPACE_ROOT $_) | Out-Null }
$env:MCP_BEARER_TOKEN = node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
npm start
```

Set the variables in the same shell in which you launch the server. They are not loaded from a configuration file. Generate a fresh token for each installation and store it outside the served tree if you need it again.

| Folder under your chosen root | Purpose in the opt-in workspace profile |
| --- | --- |
| `files/`, `shared/` | Writable areas, subject to tool restrictions |
| `files/reference/`, `inputs/`, `input-logs/` | Read-only through ordinary tools; the reference tools can read or copy files without changing the source |
| `trash/`, `audit/backups/` | Server-managed trash and backups |
| `audit/` | Server-managed audit logs |
| `files/projects/` | Optional project exports; create it only if you use that feature |

Use a dedicated folder, not an entire drive, home directory or existing shared data tree. Keep credentials, private configuration, and data that should not be exposed out of the tree. Do not use symlinks or junctions to map in other folders. The bearer token permits use of whichever tools the server profile exposes; it is not a per-user permission system. Path checks are not a substitute for OS-level permissions.

## Address and authentication

- **On the same computer:** `http://127.0.0.1:3000/health` checks liveness. Configure a Streamable HTTP client at `http://127.0.0.1:3000/mcp` and send `Authorization: Bearer <your token>`. The loopback address is standard on every computer. It is not a personal or LAN IP. The server binds to loopback only; use `MCP_PORT` to change the port if it is in use.
- **Notion Custom Agent:** Notion cannot reach your machine's loopback or LAN address. Its [custom MCP connection](https://www.notion.com/help/mcp-connections-for-custom-agents) needs a remotely reachable URL and supports header-based authentication. If remote access is needed, use a separately reviewed HTTPS endpoint in front of this loopback service and expose only a dedicated, minimally scoped workspace. This project does not configure a tunnel, open a firewall port, or supply an endpoint URL. Follow your organization’s approval and access rules before connecting a remote agent.

## From local folders to a Notion Custom Agent

The original setup used a Windows-hosted server for the files, ngrok for the HTTPS connection, and a Notion Custom Agent as the MCP client. The following steps reproduce that architecture with your own folder and credentials. They do not reproduce the original private endpoint or the original agent configuration.

```text
Notion Custom Agent -> ngrok HTTPS endpoint -> local MCP server (loopback) -> dedicated workspace
```

### 1. Verify the local server

Complete **Set up your own folder** first and leave the server running. Use a new workspace containing only synthetic data. In a separate PowerShell window:

```powershell
curl.exe -fsS http://127.0.0.1:3000/health
curl.exe -i http://127.0.0.1:3000/mcp
```

Expect a JSON response with `"status":"ok"` from the first command and HTTP `401` from the second. Change the port in both commands if you set `MCP_PORT`. The first route is a public liveness check when forwarded; it does not read files. The MCP route requires a bearer token. This server uses Streamable HTTP, and a browser GET is not an authenticated MCP session.

Create a sample file in your test workspace, for example `files/demo.txt` with the text `DeskBridge online.` Keep your MCP bearer token available in a password manager or another approved secret store.

### 2. Open a temporary ngrok HTTPS endpoint

Install the [ngrok agent for Windows](https://ngrok.com/download/windows) and follow the [ngrok quickstart](https://ngrok.com/docs/start). Configure the agent with the **ngrok authtoken** from your own account, then run the tunnel in a separate terminal:

```powershell
ngrok config add-authtoken "<YOUR_NGROK_AUTHTOKEN>"
ngrok http http://127.0.0.1:3000 --inspect=false
```

Replace the placeholder before running the first command. Substitute your actual local port if different. Copy the **HTTPS forwarding URL printed by ngrok**, not the local HTTP address or the inspection URL. The MCP URL is that HTTPS base with `/mcp` appended. If the assigned URL changes, update the connection in Notion. Keep the local server and tunnel running for the duration of the test; stop both when done.

The ngrok authtoken authenticates the tunnel process to ngrok. It does **not** authenticate requests to MCP. The separate `MCP_BEARER_TOKEN` authenticates the Notion connection to your server. Do not copy one token into the other field or commit either token.

Test from a terminal before opening Notion. Replace the placeholder on the first line with the base URL printed by ngrok:

```powershell
$base = 'https://your-endpoint.example'
curl.exe -fsS -H 'ngrok-skip-browser-warning: 1' "$base/health"
curl.exe -i -H 'ngrok-skip-browser-warning: 1' "$base/mcp"
```

Expect the same health JSON and HTTP `401`, respectively. The diagnostic header only skips ngrok's browser warning; it is not authentication. If the forwarding route does not work, check that the server is still running and that both commands use the same local port. If MCP answers without requiring authentication, stop the tunnel and resolve that before connecting an agent.

### 3. Connect an isolated Notion Custom Agent

Follow the [official Notion setup guide](https://www.notion.com/help/mcp-connections-for-custom-agents). A workspace admin must allow custom MCP servers; the connection may also require the endpoint to be approved. The feature is documented for Business and Enterprise workspaces.

1. In a separate test agent, open **Settings  >  Tools & Access  >  Add connection  >  Custom MCP server**.
2. Enter the ngrok HTTPS URL ending in `/mcp`. Select header-based authentication and use `Authorization` with the value `Bearer <YOUR_MCP_BEARER_TOKEN>`. Do not enter the ngrok authtoken here.
3. Enable only `list_files` and `read_text_file` for the initial test and require manual approval. Do not enable write, log, Outlook, Whisper or maintenance tools for this test.
4. Ask the agent to read `files/demo.txt` with `read_text_file`. Confirm that the tool ran and that the response contains the expected synthetic text. A connection badge alone does not verify a file read.
5. On `401`, check the endpoint and bearer header; if tools do not appear, check admin approval, the exact `/mcp` path and whether both processes are running. After testing, disconnect the test agent and stop the tunnel.

### Remote access boundary

The tunnel exposes an HTTPS endpoint to the internet; loopback binding alone no longer makes the application private. Keep the server in its default `read-only` profile for this disposable demo. The token grants access to both server tools. Notion's tool selection limits that agent, not other clients holding the token. Do not tunnel the expanded `workspace` profile. Do not expose a production data folder with this example. Use a separate, least-privilege workspace, follow your organization's approval process, and rotate credentials if disclosed. See [ngrok's explanation of what it can see](https://ngrok.com/docs/gateway/security-dev-productivity/what-data-ngrok-can-see): HTTPS is terminated by ngrok by default, and disabling local inspection does not prevent the service from handling request contents. Do not enable full capture for sensitive traffic.

The review build was verified locally. The ngrok and Notion steps are documented reproduction steps and were not rerun against the original installation.



## Optional local features

Only for local development. Set `MCP_PROFILE=workspace` to opt in to file writes, exports and audit tools. Optional integrations also require their individual configuration. Do not use this profile with an internet-facing endpoint.

| Variable | Purpose |
| --- | --- |
| `MCP_EXPORT_PROJECTS` | Comma-separated folder names under `files/projects/`, for example `sample-project,second-project`. Only these project names are accepted by the export tools. Unset means no project exports. |
| `MCP_OUTLOOK_ROOT` | Absolute local folder for a read-only Outlook Bridge. Reads root JSON manifests and files under `Attachments/`; never sends mail or writes there. Unset disables reads. |
| `MCP_ENABLE_WHISPER=1` | Enables Windows Whisper operations. Also set `MCP_PYTHON_EXE`, `MCP_WHISPER_MODELS` and `MCP_FFMPEG_BIN` to absolute local paths, and create `files/audio/` and `files/transcripts/`. Requires an existing Python/Whisper runtime, models and FFmpeg; the server does not install them. |
| `MCP_ENABLE_MAINTENANCE=1` | Opts into the Windows maintenance pilot; needs the Python/model paths, transcripts folder and an existing audit log. The source-level gate still blocks mutating maintenance phases. |

Some older clients use different tool identifiers; this is not a drop-in replacement. Optional integrations are experimental and are not covered by the release smoke tests.

## Verify the copy

```powershell
npm run check
npm test
```

The harness starts a temporary loopback server and uses a disposable data folder. It checks both profiles, authentication, discovery, text reads, write restrictions and the project allowlist. It does not validate live Notion permissions or exercise optional jobs.

See [Security](SECURITY.md) for assumptions and reporting.
