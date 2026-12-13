# HiveC2 Server

A compact C2 teamserver in Rust: REST + WebSocket operator API, JWT sessions,
HTTP listeners with a live agent channel, tasking, file transfer, BOF
(AxScript/COFF) services, SOCKS/port-forward tunnels, and JSON persistence.

> **Authorized testing only.** Run it solely against systems you own or are
> contracted to test. This is a lab-grade implementation, not a stealth
> framework.

## Features

- **Operator API**: login/refresh (HS256 JWT), `/me`, OTP generation and
  validation, sync/subscribe, WebSocket connect/channel endpoints.
- **Listeners**: real HTTP sockets with agents registering, polling tasks and
  posting results; pause/resume/stop; duplicate binds rejected. Listener config
  accepts JSON or `Key: value` profiles.
- **Agents**: `hivec2-agent` implant generated on demand — the listener URL and
  key are appended as a config trailer (`HVC2CFG1` + length + JSON); tasking
  (shell, upload/download, execute, inject, BOF), live agent list and task
  history.
- **Services**: in-process COFF/BOF loader with Beacon API support, AxScript
  hooks.
- **Tunnels**: real data plane for SOCKS5, SOCKS4, local and remote port
  forwarding.
- **Operator data**: credentials, targets, downloads, screenshots, chat, tags
  and marks.
- **Security**: per-operator accounts, JWT access/refresh tokens, failed-login
  lockout (`--max-login-attempts`, `--lockout-seconds`), TLS 1.2/1.3 via rustls
  with generated self-signed certificates or supplied PEM.
- **Persistence**: `--db state.json` snapshots the state and restarts listeners
  on boot.

## Usage

```
hivec2-server [options]

      --interface <addr>          bind address (0.0.0.0)
      --port <port>               API port (4321)
      --endpoint <path>           API prefix (/endpoint)
  -p, --password <pass>           admin password (pass)
      --user <name>               admin user (admin)
      --operator <user:pass>      additional operators (repeatable)
      --access-hours <n>          access token lifetime (12)
      --refresh-hours <n>         refresh token lifetime (168)
      --max-login-attempts <n>    lock after n failures (5; 0 disables)
      --lockout-seconds <n>       lockout duration (300)
      --cert/--key <file>         TLS certificate/key (self-signed otherwise)
      --http                      plain HTTP instead of HTTPS
      --profile <profile.yaml>    read the Teamserver section
      --db <file>                 JSON persistence file
```

Example:

```powershell
.\hivec2-server.exe --operator op1:StrongPass --port 4321 --db state.json
```

Then use the operator console (`hivec2-client`) or the mobile shell from the
[client repository](https://github.com/taras-bel/hivec2-client).

## Build

```powershell
.\build.ps1              # Windows: server + agent (--features agent)
cargo build --release    # Linux / macOS: server only
```

The PE agent is Windows-only; on Unix the server still runs and can serve
pre-built agents generated on a Windows host.

## Tests

```powershell
.\verify.ps1
```

The script starts a fresh HTTP server and checks authentication (wrong password,
token enforcement, `/me`), operator lockout (401s then 429), a real listener
socket, duplicate-bind rejection, agent generation with an embedded config
trailer, agent registration/tasking/output, BOF and token ops on Windows,
tunnels, downloads, persistence restart, and WebSocket events. It prints
`FAILURES: n`; a green run is `FAILURES: 0`.

## Protocol notes

The REST paths and JSON shapes follow the established Adaptix-style operator
API so existing tooling can talk to it. The agent wire protocol is our own
compact JSON over HTTP (drop-in simple), documented in the source; it is not
byte-compatible with the original packed binary agent protocol.

## Limitations

- Only HTTP listeners are implemented; SMB/TCP/DNS transports are not.
- The agent is deliberately plain: no evasion, persistence, or process
  injection beyond the documented task set.
- The default certificate is self-signed; use `--cert/--key` for a trusted one.
- Internet exposure requires your own hosting/firewall; verification is done on
  loopback/LAN.

## License

GPL-3.0-or-later.
