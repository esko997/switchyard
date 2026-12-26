# Switchyard

One control desk for heterogeneous devices. Native services, containers, and Android endpoints share an inventory and policy model—not an execution environment.

**Observation is the default; operations require separate authority and approval.** Switchyard wraps native supervisors rather than becoming a scheduler. There is no automatic failover or workload reconciliation. Page loads, live streams, and ordinary reads serve cached evidence without polling devices.

![Switchyard Web Desk — Workloads view with fictional example catalog](docs/images/desk-workloads.png)

## Quickstart: offline example

Install Python 3.11+ and [uv](https://docs.astral.sh/uv/), then run from this checkout:

```sh
uv sync --locked
uv run --locked switchyard --catalog catalogs/example.json web
# Open http://127.0.0.1:8710
```

The tracked catalog is fictional (`source`, `destination`, a static-page workload `foobar`, and a user service `notes-sync`). No collector or operation policy is enabled by this command; declared hosts need not exist, and unknown runtime state stays unknown.

In another terminal:

```sh
uv run --locked switchyard --catalog catalogs/example.json inventory
uv run --locked switchyard --catalog catalogs/example.json fleet
uv run --locked switchyard --catalog catalogs/example.json plan-migration foobar destination
```

`plan-migration` produces an offline proposal with explicit evidence gaps, not a runnable script. Nothing is installed, contacted, started, or stopped by these commands.

### Rootless Podman option

```sh
podman build --file Containerfile --tag localhost/switchyard:local .
tools/run-container.sh demo --image localhost/switchyard:local
# GET-only fictional desk: http://localhost:8710 (requires host slirp4netns)
```

The image packages Python 3.13 and locked dependencies with an allowlisted build context and no private fleet state. For a real control plane, [integrated container mode](docs/container.md) preserves canonical catalog/state paths under the control user's UID with explicit SSH, Android SDK, and playbook mounts—**packaging, not isolation**.

## Configure your own fleet

Keep private addresses, accounts, serials, and policy in git-ignored files outside the tracked examples:

```sh
cp catalogs/example.json catalogs/home-lab.json
cp catalogs/collectors.example.json catalogs/home-lab.collectors.json
cp catalogs/operations.example.json catalogs/home-lab.operations.json
cp catalogs/ansible.example.json catalogs/home-lab.ansible.json
```

Review all four before enabling them—`operations.example.json` **grants authority** for shell, fleet keys, deployment, and a named service, and is not needed for observation.

The catalog seeds the host registry and workload store once; afterwards those databases are authoritative (use `hosts-export`/`hosts-import` and `export`/`import` with revision checks). State defaults under `~/.local/state/switchyard` (override with `--state-dir`) and is namespaced by the catalog's absolute path. Use the same catalog, state, and configuration across web, CLI, and MCP consumers.

### Device lease authority

The control host's private state directory holds one `leases/leases.sqlite3` for the fleet. A lease coordinates access; it does not authorize an operation or fence a disconnected actor. Collector `ledger` paths remain resource-label hints (for example, `DEVICE_ACCESS_HOSTA.md` maps to host ID `host-a`). Existing installations must follow the [offline lease migration](docs/access.md#migrating-an-existing-authority).

### Enable observation

![Switchyard Web Desk — Hosts view with fictional example catalog](docs/images/desk-hosts.png)

Edit the collector seed before first use (or update an already-seeded host in the registry) with real SSH account/address, expected hostname, trusted host keys, resource label, and exact unit/runtime allowlists:

```sh
uv run --locked switchyard --catalog catalogs/home-lab.json \
  --collectors catalogs/home-lab.collectors.json collect-host source
uv run --locked switchyard --catalog catalogs/home-lab.json \
  --collectors catalogs/home-lab.collectors.json fleet
uv run --locked switchyard --catalog catalogs/home-lab.json \
  --collectors catalogs/home-lab.collectors.json web
```

Collection is explicit and read-only, verifies hostname and SSH trust, holds the device lease through transport cleanup, and installs nothing on remote Linux hosts (requires remote Python 3 and standard Linux tools). Container inspection refuses daemon socket-activation paths.

For Android, configure an exact immutable **USB serial**, host ID, user/profile, and package allowlist. SDK selection checks `ANDROID_HOME`, `ANDROID_SDK_ROOT`, then `~/Android/Sdk`, using only that root's `platform-tools/adb` against an already-running local server and registered transport (no automatic server restart, wireless connect, install, UI input, or wakeup).

An independently launched monitor samples only opted-in Linux hosts (default example cadences: 10 s CPU/memory/systemd, 60 s storage, 300 s full inventory; Android remains manual; busy hosts defer without queueing):

```sh
uv run --locked switchyard --catalog catalogs/home-lab.json \
  --collectors catalogs/home-lab.collectors.json monitor
# Ctrl+C stops; --cycles 4 bounds dispatch batches, not seconds.
```

### Host registry and SSH identity

Host edits are compare-and-swap on the registry revision. SSH pins are tied to host IDs: address changes mark a host unverified, unpinned hosts refuse address edits, and key changes require a leased scan plus explicit fingerprint confirmation. The Hosts view edits descriptions and connection details; CLI `host-update --connection --allowlists` also updates collector allowlists. The Agents view shows active device leases, compute pool state, and lock ledgers without granting agent lifecycle control.

## Workload ownership and operations

Every workload is a revisioned record in `<state>/operations/<catalog-hash>/deploy.sqlite3`:

| Relation | Meaning |
| --- | --- |
| `observed` | A named definition bound to exact native resources; watching only |
| `registered` | An application described by its owner; metadata only |
| `deployed` | An instance created by Switchyard, with journaled placement and ownership |

Discovery never creates a definition, and definitions or registrations never grant control. See the [workload spec](docs/spec/workload.md); a separate operations file grants capabilities:

```sh
uv run --locked switchyard --catalog catalogs/home-lab.json \
  --collectors catalogs/home-lab.collectors.json \
  --operations catalogs/home-lab.operations.json web
```

Structured operations follow **inspection → expiring plan → explicit approval & request ID → leased execution → durable receipt**. Reusing a request ID with identical intent returns the original receipt rather than running twice; unknown outcomes require inspection, never blind retry.

- **Existing services:** exact systemd services, Quadlet services, and complete Compose projects can receive inspect/start/stop/restart authority without installing, pulling, recreating, or migrating.
- **Deployments:** stored templates deploy rootless Podman/Quadlet workloads with ownership labels, port claims, generation gates, health checks, upgrades, and undeploy ([deployment](docs/deploy.md)).
- **Cold migration:** the general planner is offline; the executable static-page rehearsal is a narrow recipe ([disposable rehearsal](docs/disposable-workload.md)).
- **Shell:** explicitly granted SSH accounts can run unrestricted `/bin/sh` scripts (not a sandbox or sudo grant). Scripts are stored in private receipts; reference secret files rather than embedding values and declare every additional device touched.
- **Fleet SSH keys:** separately approved enrollment, rotation, removal, and reconciliation preserve manual SSH config; private keys remain on their source hosts.
- **Ansible:** operator-owned playbooks use registry-generated pinned inventory, check-mode plans, and separately approved applies; MCP is read-only ([Ansible](docs/ansible.md)).

## Agent device leases

Use the same control host and state directory for all device access:

```sh
switchyard lease run source --scope "inspect service" -- sh -c 'ssh "$SWITCHYARD_SSH_TARGET" uname -n'
switchyard lease hold destination --scope "multi-step maintenance"
switchyard lease release LEASE_ID
switchyard lease status source
switchyard lease list --json
```

`run` holds the lease for the command and exports connection metadata. Release `hold` leases by exact ID as soon as completion is confirmed (deadlines default to 60 minutes, max 120; never hold device leases while building). Suspect or blocked devices require operator inspection before clearing. See [access](docs/access.md) and [remote agents](docs/remote-agents.md).

`tools/install-agent-cli.sh` installs configured CLI wrappers. `tools/install-services.sh --lan-address ADDRESS --allowed-clients CIDR` installs systemd user services; inspect its options before running.

## LAN access

Loopback `127.0.0.1:8710` trusts local processes—never expose it directly via a public bind, tunnel, or reverse proxy. For LAN control, initialize TLS and set an operator password at a terminal:

```sh
switchyard tls init --name desk.home.arpa --name 192.168.50.5
switchyard auth set-password
switchyard web --lan --host 192.168.50.5 --port 8712 --allowed-clients 192.168.50.0/24
```

LAN mode requires HTTPS, session CSRF protection or a scoped access key, and client verification of the local CA fingerprint. `--allowed-clients CIDR` restricts the client subnet (defaulting to `/24` or `/64` on a private literal bind). A legacy `--lan-read-only` listener is **not authentication**; prefer authenticated HTTPS. See [authentication and enrollment](docs/auth.md).

## MCP

The official Python MCP SDK serves stdio (no unauthenticated network MCP listener is installed):

```json
{
  "mcpServers": {
    "switchyard": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/switchyard", "--locked", "switchyard-mcp", "--catalog", "/path/to/switchyard/catalogs/example.json"]
    }
  }
}
```

Add your reviewed absolute `--collectors`, `--operations`, and `--state-dir` flags only when needed. Reads share cached state with CLI/web; explicit inspection contacts hosts. Remote MCP exposes a narrower read/lease surface.

## Reference

- [Architecture](docs/architecture.md), [domain model](docs/domain-model.md), [fictional model shapes](docs/domain-examples.json)
- [Device access](docs/access.md), [observation contract](docs/observation-contract.md), [agent briefing](docs/agent-briefing.md)
- [Workload specification](docs/spec/workload.md), [deployment](docs/deploy.md), [registered-application tokens](docs/tokens.md)
- [Ansible](docs/ansible.md), [remote agents](docs/remote-agents.md), [authentication](docs/auth.md)
- [Rootless container packaging and systemd setup](docs/container.md)
- [Disposable rehearsal](docs/disposable-workload.md), [roadmap](docs/roadmap.md)

Tests run against isolated fixtures and temporary ledgers (a test pass does not establish host operation support):

```sh
uv run --locked python -m unittest discover -s tests -v
```

## License

Switchyard is licensed under the [GNU General Public License](LICENSE), version 3 or (at your option) any later version (`GPL-3.0-or-later`).

The UI has no frontend build step or external font request. The bundled Big Shoulders and Source Sans 3 font files remain separately licensed under the SIL Open Font License 1.1; see [FONT-LICENSES.txt](switchyard/static/FONT-LICENSES.txt).
