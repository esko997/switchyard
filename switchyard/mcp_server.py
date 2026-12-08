"""Official MCP SDK adapter; the supported entry point is stdio only.

Catalog, cache, collector and operations paths are supplied only at startup.
Observation stays read-only. Explicit operations require operator configuration;
the shell tool is unrestricted unprivileged shell, not a command allowlist.

Remote mode (`--remote --origin-host H`, used by `switchyard mcp` on other hosts through the
switchyard-mcp-remote wrapper) serves only cache reads and device leases: no edits, collection,
inspection, planning, execution or shell, and every `lease_hold` is a detached hold attributed to the
calling host (and its Paseo agent).
"""

import argparse
from pathlib import Path
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from .agent_leases import PASEO_ID, USER_NAME
from .core import Service

# Default-deny: a tool not named here is never registered on a remote-mode server.
REMOTE_TOOLS = frozenset({
    "inventory", "fleet", "hosts", "device_locks", "agents", "operation_policy", "operation_receipts",
    "operation_receipt", "fleet_keys", "definition_inventory", "store_status", "lease_hold", "lease_release", "lease_renew",
    "artifact_publish", "artifact_list", "artifact_get", "artifact_delete",
    "ai_quota_get", "ai_quota_report",
    "compute_hosts", "compute_claim", "compute_queue", "compute_cancel",
    "android_devices", "android_pair", "android_install", "android_push",
    "android_pull", "android_sync", "android_shell", "android_screenshot",
    "android_nodes", "android_stage_apk", "android_node_push", "android_file_jobs",
})


class _StrictMCP(FastMCP):
    """Keep SDK dispatch, but do not silently discard unsupported arguments."""

    def __init__(self, service: Service, *, allowed: frozenset[str] | None = None, **kwargs: Any):
        self._allowed = allowed
        super().__init__("Switchyard", **kwargs)
        self._service = service

    def add_tool(self, fn: Any, name: str | None = None, **kwargs: Any) -> None:
        if self._allowed is not None and (name or fn.__name__) not in self._allowed:
            return
        super().add_tool(fn, name=name, **kwargs)

    async def list_tools(self) -> list[Any]:
        tools = await super().list_tools()
        for tool in tools:
            if tool.name == "plan_migration":
                declared = self._service.definition_inventory()["workloads"]
                tool.inputSchema["properties"]["workload_id"]["enum"] = [record["id"] for record in declared]
            tool.inputSchema["additionalProperties"] = False
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        for tool in await self.list_tools():
            if tool.name == name:
                properties = set(tool.inputSchema.get("properties", {}))
                required = set(tool.inputSchema.get("required", []))
                if not required <= set(arguments) <= properties:
                    raise ValueError("only the advertised tool arguments are accepted")
                break
        return await super().call_tool(name, arguments)


def create_mcp(
    catalog: str | Path, *,
    state_dir: str | Path | None = None, collectors_path: str | Path | None = None,
    operations_path: str | Path | None = None, origin_host: str | None = None,
    agent_id: str | None = None, origin_user: str | None = None,
) -> FastMCP:
    """Create a fresh SDK server without collecting or starting transport I/O. A non-None `origin_host`
    selects remote mode (see module docstring)."""
    service = Service(catalog, state_dir=state_dir, collectors_path=collectors_path,
                      operations_path=operations_path)
    remote = origin_host is not None
    if remote:
        service.redact_commands = True  # Shell scripts in receipts stay on the control host.
        if origin_host not in {record["id"] for record in service.hosts()["hosts"]}:
            raise ValueError(f"--origin-host must be a registry host ID, not {origin_host!r}")
        if agent_id is not None and not PASEO_ID.fullmatch(agent_id):
            raise ValueError("--agent-id is not a Paseo agent ID")
        if origin_user is not None and not USER_NAME.fullmatch(origin_user):
            raise ValueError("--origin-user is not a user name")
    elif agent_id is not None or origin_user is not None:
        raise ValueError("--agent-id and --origin-user require remote mode (--origin-host)")
    declared = service.inventory()
    cached = service.fleet()
    # Only observed workloads (definition form) are migration-proposal inputs; discovery never grants authority.
    # Core remains authoritative if a client disregards the advertised choices.
    workload_ids = [w["id"] for w in service.definition_inventory()["workloads"]]
    WorkloadID = Annotated[str, Field(strict=True, min_length=1, max_length=128, json_schema_extra={"enum": workload_ids})]
    DeviceID = Annotated[str, Field(strict=True, min_length=1, max_length=128, json_schema_extra={"enum": [d["id"] for d in declared["devices"]]})]
    HostID = Annotated[str, Field(strict=True, min_length=1, max_length=128, json_schema_extra={"enum": [h["id"] for h in cached["hosts"] if h["collection_enabled"]]})]
    ID = Annotated[str, Field(strict=True, min_length=1, max_length=128)]
    Script = Annotated[str, Field(strict=True, min_length=1, max_length=16384)]
    Timeout = Annotated[int, Field(strict=True, ge=1, le=240)]
    Approval = Annotated[bool, Field(strict=True)]
    mcp = _StrictMCP(
        service,
        allowed=REMOTE_TOOLS if remote else None,
        instructions=(f"Remote Switchyard for agents on {origin_host}: cached reads and device leases only. Take a "
                      "lease (lease_hold) before any access from your host to another registry host and release it "
                      "(lease_release) once completion is confirmed. A missed deadline keeps the device reserved. "
                      "Busy means wait or defer, never bypass. Edits, collection, operations and shell run on the control host."
                      if remote else
                      "Inventory and fleet read declarations/cache without contacting hosts. collect_host explicitly performs bounded read-only inspection. Legacy plan_migration is a non-executable proposal. operation_policy reports opt-in authority. plan_operation prepares an expiring exact plan; execute_operation needs explicit approval and a request ID. shell runs unrestricted unprivileged shell only on enrolled hosts with declared extra host leases. Never automatically retry execution or shell; inspect durable receipts after uncertain outcomes. No operations configuration means no execution authority."),
    )

    def annotations() -> ToolAnnotations:
        return ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    @mcp.tool(annotations=annotations())
    def inventory() -> dict[str, Any]:
        """Read hosts and every workload in the workload store (observed, registered, deployed); never contact devices."""
        return service.inventory()

    @mcp.tool(annotations=annotations())
    def fleet() -> dict[str, Any]:
        """Read cached definitions, native resources, environments and monitoring; never contact a host."""
        return service.fleet()

    @mcp.tool(annotations=annotations())
    def hosts() -> dict[str, Any]:
        """Read editable host descriptions, registry revision, verification and pinned fingerprints; never contact hosts."""
        return service.hosts()

    @mcp.tool(annotations=annotations())
    def device_locks() -> dict[str, Any]:
        """Read durable device reservations, suspect status, and recent events. Never acquires a lease or contacts a device."""
        return service.device_locks()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def lease_hold(device: ID, scope: Annotated[str, Field(strict=True, min_length=1, max_length=512)],
                   ttl_minutes: Annotated[int, Field(strict=True, ge=1, le=120)] = 60,
                   owner: Annotated[str, Field(strict=True, min_length=1, max_length=512)] | None = None) -> dict[str, Any]:
        """Reserve a device for multi-step work and return connection hints and a deadline. Release as soon as done; cooperative holds auto-expire at their deadline. This does not authorize access."""
        if remote:
            # The control host cannot observe the owning agent's process.
            return service.agent_leases().hold(device, scope=scope, ttl=ttl_minutes * 60, owner=owner, detached=True,
                                               worktree=f"{origin_host}:mcp", origin_host=origin_host,
                                               agent_id=agent_id, origin_user=origin_user)
        return service.agent_leases().hold(device, scope=scope, ttl=ttl_minutes * 60, owner=owner)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def lease_release(lease_id: ID) -> dict[str, Any]:
        """Confirm completion and release a hold by its lease ID. Does not release an attached command."""
        return service.agent_leases().release(lease_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def lease_renew(lease_id: ID, ttl_minutes: Annotated[int, Field(strict=True, ge=1, le=120)]) -> dict[str, Any]:
        """Extend an active hold's deadline. Never contacts the device or renews a suspect reservation."""
        return service.agent_leases().renew(lease_id, ttl=ttl_minutes * 60)

    @mcp.tool(annotations=annotations())
    def agents() -> dict[str, Any]:
        """Read cached Paseo daemon/agent metadata and local device-lock ownership; never contact hosts."""
        return service.agents()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def update_host_description(host_id: ID, changes: Annotated[dict[str, Any], Field(strict=True)], expected_revision: ID) -> dict[str, Any]:
        """Save descriptive host metadata at an exact revision. Cannot edit connections, scan or pin keys. On conflict review the current hosts; never overwrite automatically."""
        allowed = {"name", "platform", "architecture", "capabilities", "notes"}
        if not changes or not set(changes) <= allowed:
            raise ValueError("only descriptive host fields are accepted")
        for key, value in changes.items():
            if key == "capabilities":
                if not isinstance(value, list) or len(value) > 128 or not all(
                    isinstance(item, str) and 1 <= len(item) <= 128 for item in value
                ) or len(set(value)) != len(value):
                    raise ValueError("capabilities must be a bounded unique list of strings")
            elif not isinstance(value, str) or len(value) > 8192:
                raise ValueError("host descriptions must be bounded strings")
        return service.update_host(host_id, changes, expected_revision=expected_revision, connection=False)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True))
    def collect_host(host_id: HostID) -> dict[str, Any]:
        """Explicitly inspect a configured host read-only, updating cache/access ledger, never workloads."""
        return service.collect_host(host_id)

    @mcp.tool(annotations=annotations())
    def plan_migration(workload_id: WorkloadID, target_id: DeviceID) -> dict[str, Any]:
        """Propose a cold migration for a defined workload ID, never a discovered resource or execution."""
        return service.plan_migration(workload_id, target_id)

    @mcp.tool(annotations=annotations())
    def observe_local() -> dict[str, Any]:
        """Explicitly read basic facts about this control-plane host, not a catalog device."""
        return service.observe_local()

    @mcp.tool(annotations=annotations())
    def operation_policy() -> dict[str, Any]:
        """Read configured shell hosts and managed workload authority; never contact a host."""
        return service.operation_policy()
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True))
    def inspect_workload(workload_id: ID, request_id: ID) -> dict[str, Any]:
        """Explicit leased read-only inspection of an existing service authorized for lifecycle control. Updates receipts/evidence, never starts or adopts services. Required before planning for adopted systemd, Quadlet and Compose services."""
        return service.inspect_workload(workload_id, request_id=request_id)


    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def plan_operation(action: ID, workload_id: ID, target_id: ID | None = None) -> dict[str, Any]:
        """Plan a granted action for a workload, including start/stop/restart of deployed workloads. Adopted services require fresh inspect_workload evidence. Use operation_policy for capability discovery. Never executes."""
        return service.plan_operation(action, workload_id, target_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def execute_operation(plan_id: ID, approved: Approval, request_id: ID) -> dict[str, Any]:
        """Execute one exact prepared plan only with approved=true. Request ID binds intent; never retry automatically."""
        return service.execute_operation(plan_id, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def shell(host_id: ID, script: Script, request_id: ID, timeout_seconds: Timeout = 30,
              extra_host_ids: list[ID] | None = None) -> dict[str, Any]:
        """Run unrestricted unprivileged /bin/sh on a named enrolled host, not a command allowlist.

        Declare every additional enrolled host touched by the script in extra_host_ids
        to hold its lease too. No sudo/password automation or automatic retries.
        Foreground time/output are bounded; detached effects may outlive transport.
        Receipts omit scripts/output; replay returns the receipt, not recovered output.
        """
        if len(script.encode("utf-8")) > 16384:
            raise ValueError("shell script exceeds 16 KiB")
        return service.run_shell(host_id, script, timeout_seconds=timeout_seconds,
                                 request_id=request_id, extra_host_ids=extra_host_ids)

    @mcp.tool(annotations=annotations())
    def operation_receipts() -> list[dict[str, Any]]:
        """Read durable operation receipts without contacting hosts or recovering shell output."""
        return service.operation_receipts()

    @mcp.tool(annotations=annotations())
    def operation_receipt(operation_id: ID) -> dict[str, Any]:
        """Inspect one durable operation receipt, including uncertain outcomes; never execute anything."""
        return service.operation_receipt(operation_id)

    @mcp.tool(annotations=annotations())
    def fleet_keys() -> dict[str, Any]:
        """Read cached membership, fingerprints and directed connection status; never contact hosts."""
        return service.fleet_keys()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True))
    def inspect_fleet_keys(host_ids: list[ID], request_id: ID) -> dict[str, Any]:
        """Explicit leased read-only SSH inspection. Does not create keys or enroll hosts; inspect receipts after uncertainty."""
        return service.inspect_fleet_keys(host_ids, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def plan_fleet_keys(action: ID, host_ids: list[ID]) -> dict[str, Any]:
        """Prepare enroll/remove/rotate/reconcile from cached inspection; no remote changes. Reconcile may use an empty list."""
        return service.plan_fleet_keys(action, host_ids)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def execute_fleet_keys(plan_id: ID, approved: Approval, request_id: ID) -> dict[str, Any]:
        """Apply an exact fleet-key plan with approved=true; partial/offline peers are not atomic rollback. Never automatically retry."""
        return service.execute_fleet_keys(plan_id, approved=approved, request_id=request_id)

    @mcp.tool(annotations=annotations())
    def definition_inventory() -> dict[str, Any]:
        """Read observed workloads in the editor's definition form and the store's compare-and-swap revision; no host access."""
        return service.definition_inventory()

    @mcp.tool(annotations=annotations())
    def store_status() -> dict[str, Any]:
        """Read what the workload store holds, where each record came from and whether the seed catalog differs; no host access."""
        return service.store_status()

    @mcp.tool(annotations=annotations())
    def propose_workload_definition(resource_id: ID, workload_id: ID,
                                    name: Annotated[str, Field(strict=True, min_length=1, max_length=4096)],
                                    purpose: Annotated[str, Field(strict=True, min_length=1, max_length=8192)],
                                    supporting_resource_ids: list[ID] | None = None) -> dict[str, Any]:
        """Review promotion of a cached service or scheduled job, not an environment. Definition only; grants no lifecycle authority."""
        return service.propose_workload_definition(
            resource_id, workload_id=workload_id, name=name, purpose=purpose,
            supporting_resource_ids=supporting_resource_ids,
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def save_workload_definition(definition: dict[str, Any], expected_revision: ID) -> dict[str, Any]:
        """Create a reviewed observed workload at the exact store revision. On conflict review again; never overwrite automatically."""
        return service.save_workload_definition(definition, expected_revision=expected_revision)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def update_workload_definition(workload_id: ID, definition: dict[str, Any], expected_revision: ID) -> dict[str, Any]:
        """Update a canonical definition with immutable ID and revision checks; cannot grant lifecycle authority or silently migrate ownership."""
        return service.update_workload_definition(workload_id, definition, expected_revision=expected_revision)

    # ---- deployed workloads (docs/deploy.md): Switchyard-created, template-based ----------------

    @mcp.tool(annotations=annotations())
    def templates() -> Any:
        """List stored deploy templates (host-free application specs with immutable revisions)."""
        return service.deployments().templates()

    @mcp.tool(annotations=annotations())
    def template(reference: ID) -> Any:
        """Read one template as `id` or `id@revision`."""
        return service.deployments().template(reference)

    @mcp.tool(annotations=annotations())
    def deployments() -> Any:
        """List deployed instances with host, generation, state and port claims; never contacts hosts."""
        return service.deployments().list()

    @mcp.tool(annotations=annotations())
    def deployment(instance_id: ID) -> Any:
        """Read one deployed instance: placement, native identities, claims and last receipt; never contacts hosts."""
        return service.deployments().show(instance_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True))
    def deploy_plan(instance_id: ID, host_id: ID, template: ID | None = None,
                    ports: dict[str, Annotated[int, Field(strict=True, ge=1, le=65535)]] | None = None,
                    addresses: dict[str, ID] | None = None, datasets: dict[str, ID] | None = None,
                    params: dict[str, str] | None = None, records: dict[str, str] | None = None,
                    install_fenced: Approval = False) -> Any:
        """Prepare an expiring deploy plan: read-only inspection of the target under its lease, resolved image digest,
        rendered files (configuration files included), port claims, LAN exposure, devices, exclusive resources and
        every precondition. `params` sets the template's declared parameters; `records` adds name-to-address records
        for templates that generate host records. `install_fenced` installs it with a revoked token and starts
        nothing (a second holder of an exclusive resource such as a GPU; move it with deploy_switch_plan).
        Executes nothing; omit template to redeploy a retired instance."""
        return service.deployments().plan(instance_id=instance_id, host_id=host_id, template=template, ports=ports,
                                          addresses=addresses, datasets=datasets, params=params, records=records,
                                          install_fenced=install_fenced)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True))
    def deploy_upgrade_plan(instance_id: ID, template: ID, params: dict[str, str] | None = None) -> Any:
        """Plan an upgrade to an explicitly higher revision (ID@REVISION) of the same template. Keeps
        the instance ID, host, bound endpoints and datasets; fenced instances stay fenced. Review downtime,
        files, claims and exclusive resources before calling deploy_apply. Does not stop or modify the workload."""
        return service.deployments().upgrade_plan(instance_id, template, params=params)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True))
    def deploy_refresh_plan(instance_id: ID, params: dict[str, str] | None = None,
                            add_records: dict[str, str] | None = None, remove_records: list[str] | None = None) -> Any:
        """Prepare an expiring plan to change a running instance's configuration files in place: re-rendered
        against the current host registry, parameters and records, with a per-file diff read from the host under
        its lease. Image, ports and datasets cannot change this way. Executes nothing."""
        return service.deployments().refresh_plan(instance_id, params=params, add_records=add_records,
                                                  remove_records=remove_records or ())

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def deploy_refresh_apply(plan_id: ID, approved: Approval, request_id: ID) -> Any:
        """Write the planned configuration files only with approved=true, restart if the changed files require it,
        and run the health checks. Generation and start token are unchanged. Never retry automatically."""
        return service.deployments().refresh_apply(plan_id, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def deploy_apply(plan_id: ID, approved: Approval, request_id: ID) -> Any:
        """Install or upgrade the planned workload only with approved=true. Request ID binds intent; never retry automatically."""
        return service.deployments().apply(plan_id, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def deploy_action(instance_id: ID, action: Annotated[str, Field(strict=True, json_schema_extra={"enum": ["fence", "unfence", "start", "stop"]})],
                      approved: Approval = False, request_id: ID | None = None) -> Any:
        """Fence (stop and revoke the start token), unfence, start or stop a Switchyard-deployed instance.
        Without approved=true and a request ID this only previews."""
        return service.deployments().act(instance_id, action, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True))
    def deploy_verify(instance_id: ID | None = None, request_id: ID | None = None) -> Any:
        """Compare a Switchyard-deployed instance on its host with the journal, under the host lease; omit
        instance_id to verify every placement. Read-only on the host: reports drift such as running-while-fenced
        or valid-token-while-fenced, repairs nothing. Re-enforce a drifted fence with deploy_action fence."""
        manager = service.deployments()
        return manager.verify_all() if instance_id is None else manager.verify(instance_id, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True))
    def undeploy_plan(instance_id: ID, delete_data: Approval = False) -> Any:
        """Prepare an expiring undeploy plan for an owned instance; data is kept unless delete_data is true. Executes nothing."""
        return service.deployments().undeploy_plan(instance_id, delete_data=delete_data)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def undeploy_apply(plan_id: ID, approved: Approval, request_id: ID) -> Any:
        """Remove the owned resources named in an undeploy plan only with approved=true; never retry automatically."""
        return service.deployments().undeploy_apply(plan_id, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True))
    def deploy_switch_plan(target: ID, restore_on_failure: Approval = False) -> Any:
        """Prepare an expiring plan that moves the target's exclusive host resource (for example the GPU) to it: under
        one host lease, fence the current holder (stop, prove the pod gone, revoke its token), then unfence and start
        the target and run its health checks. With restore_on_failure the previous holder is started again once if
        the target fails and is proven stopped; default off. Reads the host under its lease; executes nothing."""
        return service.deployments().switch_plan(target, restore_on_failure=restore_on_failure)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def deploy_switch_apply(plan_id: ID, approved: Approval, request_id: ID) -> Any:
        """Execute a switch plan only with approved=true: one lease, one receipt, never retried; the same request ID
        returns the same receipt. The result names every placement's end state and the step timings."""
        return service.deployments().switch_apply(plan_id, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True))
    def deploy_pull_start(host_id: ID, image: str | None = None, template: ID | None = None, approved: Approval = False,
                          request_id: ID | None = None) -> Any:
        """Start a detached pull of one image (registry/repository[:tag][@sha256:digest], or a template's image) on a
        deploy host, by digest, after disk checks; it runs on the host under the user's systemd manager and survives
        a lost connection. Without approved=true and a request ID this only previews. One pull per image at a time."""
        return service.deployments().pull_start(host_id, image=image, template=template, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True))
    def deploy_pull_status(host_id: ID, image: str | None = None, template: ID | None = None) -> Any:
        """Read one image's detached pull on the host under its lease (running, succeeded, failed, interrupted,
        present or absent, with layer progress); updates the journal. Changes nothing on the host."""
        return service.deployments().pull_status(host_id, image=image, template=template)

    @mcp.tool(annotations=annotations())
    def deploy_pulls() -> Any:
        """Journaled detached image pulls with their last known state; never contacts hosts."""
        return service.deployments().pulls()

    # ---- registration of adopted applications (docs/spec/workload.md): metadata only ------------

    @mcp.tool(annotations=annotations())
    def registered_applications() -> Any:
        """List registered (adopted) application bundles with revisions and provenance; never contacts hosts."""
        return service.deployments().registered_applications()

    @mcp.tool(annotations=annotations())
    def registered_application(reference: ID) -> Any:
        """Read one registered application bundle as `id` or `id@revision`."""
        return service.deployments().registered_application(reference)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def register_application(document: dict[str, Any], expected_revision: Annotated[int, Field(strict=True, ge=0)],
                             submitted_by: ID | None = None) -> Any:
        """Register a workload-spec Bundle describing one existing (adopted) application: validated, revision-checked
        (0 for new), stored with provenance. Metadata only: grants no lifecycle authority and contacts no host."""
        return service.deployments().register_application(
            document, expected_revision=expected_revision, submitted_by=submitted_by, source="mcp",
            host_ids=[record["id"] for record in service.hosts()["hosts"]])

    # ---- Start tokens for registered applications (docs/tokens.md) ----------------------------

    @mcp.tool(annotations=annotations())
    def token_show(application_id: ID, component: ID | None = None, host_id: ID | None = None) -> Any:
        """Read the journal of start tokens for a registered application. No host contact."""
        return service.tokens().show(application_id, component, host_id)

    @mcp.tool(annotations=annotations())
    def token_gate(application_id: ID, component: ID, host_id: ID) -> Any:
        """Return the token path, the exact line 1 expected for the current generation, and the canonical check
        for a shell script and a systemd ExecStartPre= line. Gates compare line 1 only. No host contact."""
        return service.tokens().gate(application_id, component, host_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True))
    def token_verify(application_id: ID, component: ID | None = None, host_id: ID | None = None,
                     request_id: ID | None = None) -> Any:
        """Compare token files on their hosts with the journal, under each host lease. Read-only on the host."""
        return service.tokens().verify(application_id, component, host_id, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def token_issue(application_id: ID, component: ID, host_id: ID, approved: Approval = False,
                    request_id: ID | None = None) -> Any:
        """Issue the start token for one component of a registered application on one authorized host. Without
        approved=true and a request ID this only previews. Writes one file; starts and stops nothing."""
        return service.tokens().issue(application_id, component, host_id, approved=approved, request_id=request_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True))
    def token_revoke(application_id: ID, component: ID, host_id: ID, approved: Approval = False,
                     request_id: ID | None = None) -> Any:
        """Revoke the start token for one component on one host. Without approved=true and a request ID this only
        previews. Revocation stops nothing that is running; it only makes the next gated start refuse."""
        return service.tokens().revoke(application_id, component, host_id, approved=approved, request_id=request_id)

    # ---- Access requests and keys (docs/auth.md): a model may approve read-only access at most ----

    def access():
        from .auth import Auth
        return Auth(service.state_dir, registry_hosts=lambda: [record["id"] for record in service.hosts()["hosts"]])

    @mcp.tool(annotations=annotations())
    def enrollment_requests() -> Any:
        """List pending and recent access requests from hosts and agents (codes, claimed identity, requested scope)."""
        return access().enrollments()

    @mcp.tool(annotations=annotations())
    def access_keys() -> Any:
        """List access keys with scope, hosts, expiry and last use. Never contains key material."""
        return access().keys()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def enrollment_approve(request_id: ID, label: ID | None = None,
                           expires_in_days: Annotated[int, Field(strict=True, ge=1, le=365)] | None = None) -> Any:
        """Approve an access request that asks for READ-ONLY access. Requests for lease or operate access are
        refused here and left pending for the operator's sign-in (approving them as read would consume them)."""
        from .auth import Identity
        manager = access()
        pending = {item["id"]: item for item in manager.enrollments()["pending"]}
        if request_id in pending and pending[request_id]["requested_scope"] != "read":
            raise ValueError("This request asks for " + pending[request_id]["requested_scope"]
                             + " access; only the operator can approve it (Access tab or `switchyard auth approve`)")
        return manager.approve(request_id, Identity("local"), scope="read", label=label, expires_in_days=expires_in_days)

    # ---- Ansible host initialization (docs/ansible.md): read-only over MCP -------------------

    def ansible():
        from types import SimpleNamespace
        from . import ansible_ops
        return ansible_ops.from_service(service, ansible_ops.config_path(SimpleNamespace(catalog=str(catalog), ansible_config=None)))

    @mcp.tool(annotations=annotations())
    def ansible_playbooks() -> Any:
        """List registered Ansible playbooks with repository state and per-host eligibility; never contacts hosts."""
        return ansible().playbooks()

    @mcp.tool(annotations=annotations())
    def ansible_playbook(playbook_id: ID) -> Any:
        """One registered Ansible playbook: repository state, plays, roles, the variables it exposes and recent
        plans, runs and receipts. Reads the repository locally; never contacts hosts. Registering, planning and
        applying are not available over MCP."""
        return ansible().playbook(playbook_id)

    @mcp.tool(annotations=annotations())
    def ansible_variables(playbook_id: ID) -> Any:
        """Variables a registered playbook exposes (type, description, which may be overridden, which are secret)
        and what the repository inventory sets for each allowed host. Secret values are never returned."""
        return ansible().discover(playbook_id)

    @mcp.tool(annotations=annotations())
    def ansible_plans() -> Any:
        """List stored Ansible check-mode plans; planning and applying stay with the operator (desk or CLI)."""
        return ansible().plans()

    @mcp.tool(annotations=annotations())
    def ansible_receipts() -> Any:
        """List durable Ansible apply receipts (changed tasks, commit, status)."""
        return ansible().receipts()

    # ---- Stored static HTML pages and artifacts (available on local and remote MCP) ------------

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def artifact_publish(
        title: Annotated[str, Field(strict=True, min_length=1, max_length=200)],
        content: Annotated[str, Field(strict=True, min_length=1, max_length=7_500_000)],
        filename: Annotated[str, Field(strict=True, min_length=1, max_length=128)] = "index.html",
        project: Annotated[str, Field(strict=True, min_length=1, max_length=64)] | None = None,
        slug: Annotated[str, Field(strict=True, min_length=1, max_length=64)] | None = None,
        content_type: Annotated[str, Field(strict=True, min_length=1, max_length=64)] | None = None,
        encoding: Annotated[str, Field(strict=True, json_schema_extra={"enum": ["utf-8", "base64"]})] = "utf-8",
        notes: Annotated[str, Field(strict=True, min_length=1, max_length=4096)] | None = None,
        tags: list[Annotated[str, Field(strict=True, min_length=1, max_length=48)]] | None = None,
    ) -> dict[str, Any]:
        """Publish a static HTML page or artifact to Switchyard's centralized Desk store (kept until deleted).
        Provide a stable `slug` (optionally with `project`) to update the same URL across iterations.
        HTML pages are served in a strict sandbox (no same-origin access to Switchyard).
        For large files already on disk, prefer `switchyard artifact publish <file>` to avoid copying bytes through context."""
        return service.artifacts().publish(
            title=title,
            content=content,
            filename=filename,
            content_type=content_type,
            encoding=encoding,
            project=project,
            slug=slug,
            notes=notes,
            tags=tags,
            origin_host=origin_host,
            origin_user=origin_user,
            agent_id=agent_id,
            source="mcp",
        )

    @mcp.tool(annotations=annotations())
    def artifact_list(
        project: Annotated[str, Field(strict=True, min_length=1, max_length=64)] | None = None,
        tag: Annotated[str, Field(strict=True, min_length=1, max_length=48)] | None = None,
    ) -> dict[str, Any]:
        """List stored artifacts and HTML pages in Switchyard (metadata only, newest first)."""
        return service.artifacts().list(project=project, tag=tag)

    @mcp.tool(annotations=annotations())
    def artifact_get(artifact_id: ID) -> dict[str, Any]:
        """Read metadata and URLs for one stored artifact by ID."""
        try:
            return service.artifacts().get(artifact_id)
        except KeyError as error:
            raise ValueError(str(error)) from None

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False))
    def artifact_delete(artifact_id: ID) -> dict[str, Any]:
        """Permanently delete a stored artifact by ID."""
        try:
            return service.artifacts().delete(artifact_id)
        except KeyError as error:
            raise ValueError(str(error)) from None

    # ---- Fleet-wide passive AI model quotas (available on local and remote MCP) ----------------

    @mcp.tool(annotations=annotations())
    def ai_quota_get(
        account_group: Annotated[str, Field(strict=True, min_length=1, max_length=64)] = "personal",
    ) -> dict[str, Any]:
        """Read merged fleet-wide passive AI model quota snapshots (Claude, Antigravity, Codex) with live reset rollover."""
        return service.ai_quota().snapshot(account_group=account_group)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def ai_quota_report(
        providers: list[dict[str, Any]],
        source_host: Annotated[str, Field(strict=True, min_length=1, max_length=64)] | None = None,
        account_group: Annotated[str, Field(strict=True, min_length=1, max_length=64)] = "personal",
    ) -> dict[str, Any]:
        """Report sanitized local passive AI quota snapshots to Switchyard (monotonic merge by quota_captured_at)."""
        import socket
        host = origin_host or source_host or socket.gethostname().split(".")[0]
        return service.ai_quota().report(providers, source_host=host, account_group=account_group)

    # ---- Opt-in compute pool recommendation, atomic host leasing & bounded FIFO queue ----------

    def _compute():
        manager = service.compute()
        if manager is None:
            raise ValueError("No compute pool is configured (create a sibling <catalog>.compute.json file)")
        return manager

    @mcp.tool(annotations=annotations())
    def compute_hosts(
        min_ram_gib: Annotated[float, Field(ge=0, le=4096)] = 0,
        min_cpus: Annotated[int, Field(strict=True, ge=0, le=1024)] = 0,
        min_disk_gib: Annotated[float, Field(ge=0, le=65536)] = 0,
        min_vram_gib: Annotated[float, Field(ge=0, le=1024)] = 0,
        arch: ID | None = None,
        tools: list[ID] | None = None,
    ) -> dict[str, Any]:
        """List opt-in compute pool hosts with live RAM/CPU/disk/VRAM headroom, auto-detected build utilities,
        declared capabilities, lease status, and active queue tickets. Never contacts hosts."""
        from .compute import parse_size_mib
        return _compute().hosts(
            min_ram_mib=parse_size_mib(min_ram_gib, "min_ram_gib"),
            min_cpus=min_cpus,
            min_disk_mib=parse_size_mib(min_disk_gib, "min_disk_gib"),
            min_vram_mib=parse_size_mib(min_vram_gib, "min_vram_gib"),
            arch=arch,
            tools=tools,
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def compute_claim(
        scope: Annotated[str, Field(strict=True, min_length=1, max_length=512)] | None = None,
        min_ram_gib: Annotated[float, Field(ge=0, le=4096)] = 0,
        min_cpus: Annotated[int, Field(strict=True, ge=0, le=1024)] = 0,
        min_disk_gib: Annotated[float, Field(ge=0, le=65536)] = 0,
        min_vram_gib: Annotated[float, Field(ge=0, le=1024)] = 0,
        arch: ID | None = None,
        tools: list[ID] | None = None,
        preferred_hosts: list[ID] | None = None,
        exclude_hosts: list[ID] | None = None,
        ttl_minutes: Annotated[int, Field(strict=True, ge=1, le=120)] = 60,
        queue: Annotated[bool, Field(strict=True)] = True,
        queue_timeout_minutes: Annotated[int, Field(strict=True, ge=1, le=60)] | None = None,
        offer_window_seconds: Annotated[int, Field(strict=True, ge=30, le=300)] | None = None,
        ticket_id: ID | None = None,
        owner: Annotated[str, Field(strict=True, min_length=1, max_length=512)] | None = None,
    ) -> dict[str, Any]:
        """Recommend an eligible compute-pool host matching resource/tool requirements and atomically lock it with
        a cooperative Switchyard lease (60-120 min, renewable via lease_renew; release via lease_release when done).
        If no host is free and queue=true, creates a bounded FIFO queue ticket across any matching pool host; pass
        ticket_id later to check or convert an offered host into a lease before its short offer window expires."""
        from .compute import parse_size_mib
        try:
            return _compute().claim(
                scope=scope,
                min_ram_mib=parse_size_mib(min_ram_gib, "min_ram_gib"),
                min_cpus=min_cpus,
                min_disk_mib=parse_size_mib(min_disk_gib, "min_disk_gib"),
                min_vram_mib=parse_size_mib(min_vram_gib, "min_vram_gib"),
                arch=arch,
                tools=tools,
                preferred_hosts=preferred_hosts,
                exclude_hosts=exclude_hosts,
                ttl_minutes=ttl_minutes,
                queue=queue,
                queue_timeout_seconds=queue_timeout_minutes * 60 if queue_timeout_minutes is not None else None,
                offer_window_seconds=offer_window_seconds,
                ticket_id=ticket_id,
                owner=owner,
                detached=True,
                worktree=f"{origin_host}:mcp" if remote else "switchyard:mcp",
                origin_host=origin_host,
                origin_user=origin_user,
                agent_id=agent_id,
            )
        except KeyError as error:
            raise ValueError(str(error)) from None

    @mcp.tool(annotations=annotations())
    def compute_queue() -> dict[str, Any]:
        """Inspect active queued and offered compute host tickets (FIFO order, wait/offer deadlines)."""
        return _compute().queue()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def compute_cancel(ticket_id: ID) -> dict[str, Any]:
        """Cancel a queued or offered compute ticket so any offered host immediately passes to the next waiter."""
        try:
            return _compute().cancel(ticket_id)
        except KeyError as error:
            raise ValueError(str(error)) from None

    # ---- unified Android USB & Wireless ADB hub -----------------------------------------------

    def _android():
        manager = service.android()
        if manager is None:
            raise ValueError("No Android hub is configured (create a sibling <catalog>.android.json file)")
        return manager

    def _android_owner(owner: str | None) -> str:
        if owner:
            return owner
        if remote and origin_host:
            return f"{origin_user or 'agent'}@{origin_host}:mcp"
        return "switchyard:mcp"

    @mcp.tool(annotations=annotations())
    def android_devices(
        probe: Annotated[bool, Field(strict=True)] = False,
    ) -> dict[str, Any]:
        """List configured Android devices across Switchyard's ADB bridges (USB + Wireless mDNS ADB),
        lock states, unregistered transports, and active wireless pairing services."""
        return _android().devices(probe_props=probe)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_pair(
        address: Annotated[str, Field(strict=True, min_length=3, max_length=128)],
        code: Annotated[str, Field(strict=True, min_length=6, max_length=6)],
        bridge_host: ID | None = None,
    ) -> dict[str, Any]:
        """Pair an Android 11+ Wireless ADB device (host:port + 6-digit pairing code) on the bridge host."""
        return _android().pair(address, code, bridge_host=bridge_host)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_install(
        device_id: ID,
        apk_path: Annotated[str, Field(strict=True, min_length=1, max_length=1024)] | None = None,
        content_base64: Annotated[str, Field(strict=True, min_length=1)] | None = None,
        replace: Annotated[bool, Field(strict=True)] = True,
        grant: Annotated[bool, Field(strict=True)] = False,
        downgrade: Annotated[bool, Field(strict=True)] = False,
        lease_id: ID | None = None,
        wait_seconds: Annotated[int, Field(strict=True, ge=0, le=600)] = 0,
        owner: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
        scope: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
    ) -> dict[str, Any]:
        """Install an APK onto a Switchyard Android device (USB or Wireless ADB) under an enforced per-device lease.
        Supply apk_path (on the control host) or content_base64."""
        import base64
        from pathlib import Path
        if bool(apk_path) == bool(content_base64):
            raise ValueError("Supply exactly one of apk_path or content_base64")
        raw = base64.b64decode(content_base64) if content_base64 else Path(apk_path).read_bytes()
        return _android().install(
            device_id,
            raw,
            replace=replace,
            grant=grant,
            downgrade=downgrade,
            lease_id=lease_id,
            wait_seconds=wait_seconds,
            owner=_android_owner(owner),
            scope=scope,
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_push(
        device_id: ID,
        remote_path: Annotated[str, Field(strict=True, min_length=2, max_length=1024)],
        content_text: str | None = None,
        content_base64: str | None = None,
        local_path: Annotated[str, Field(strict=True, min_length=1, max_length=1024)] | None = None,
        backup: Annotated[bool, Field(strict=True)] = True,
        lease_id: ID | None = None,
        wait_seconds: Annotated[int, Field(strict=True, ge=0, le=600)] = 0,
        owner: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
        scope: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
    ) -> dict[str, Any]:
        """Push a config or data file to an Android device under an enforced per-device lease (backup=true by default)."""
        import base64
        from pathlib import Path
        provided = sum(x is not None for x in (content_text, content_base64, local_path))
        if provided != 1:
            raise ValueError("Supply exactly one of content_text, content_base64, or local_path")
        if content_text is not None:
            raw = content_text.encode("utf-8")
        elif content_base64 is not None:
            raw = base64.b64decode(content_base64)
        else:
            raw = Path(local_path).read_bytes()
        return _android().push(
            device_id,
            raw,
            remote_path,
            backup=backup,
            lease_id=lease_id,
            wait_seconds=wait_seconds,
            owner=_android_owner(owner),
            scope=scope,
        )

    @mcp.tool(annotations=annotations())
    def android_pull(
        device_id: ID,
        remote_path: Annotated[str, Field(strict=True, min_length=2, max_length=1024)],
        as_text: Annotated[bool, Field(strict=True)] = True,
        lease_id: ID | None = None,
        wait_seconds: Annotated[int, Field(strict=True, ge=0, le=600)] = 0,
        owner: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
        scope: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
    ) -> dict[str, Any]:
        """Pull a file from an Android device under a per-device lease (returns UTF-8 text or base64)."""
        import base64
        meta, raw = _android().pull(
            device_id,
            remote_path,
            max_bytes=4 * 1024 * 1024,
            lease_id=lease_id,
            wait_seconds=wait_seconds,
            owner=_android_owner(owner),
            scope=scope,
        )
        if as_text:
            return {**meta, "content_text": raw.decode("utf-8", errors="replace")}
        return {**meta, "content_base64": base64.b64encode(raw).decode("ascii")}

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_sync(
        device_id: ID,
        local_path: Annotated[str, Field(strict=True, min_length=1, max_length=1024)],
        remote_root: Annotated[str, Field(strict=True, min_length=2, max_length=1024)],
        dry_run: Annotated[bool, Field(strict=True)] = False,
        backup: Annotated[bool, Field(strict=True)] = True,
        delete: Annotated[bool, Field(strict=True)] = False,
        lease_id: ID | None = None,
        wait_seconds: Annotated[int, Field(strict=True, ge=0, le=600)] = 0,
        owner: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
        scope: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
    ) -> dict[str, Any]:
        """Synchronize a local config file or directory on the control host to an Android device (SHA-256 diff; changed files only)."""
        return _android().sync(
            device_id,
            local_path,
            remote_root,
            dry_run=dry_run,
            backup=backup,
            delete=delete,
            lease_id=lease_id,
            wait_seconds=wait_seconds,
            owner=_android_owner(owner),
            scope=scope,
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_shell(
        device_id: ID,
        argv: list[str] | None = None,
        command: Annotated[str, Field(strict=True, min_length=1, max_length=2048)] | None = None,
        timeout: Annotated[float, Field(ge=1.0, le=300.0)] = 60.0,
        lease_id: ID | None = None,
        wait_seconds: Annotated[int, Field(strict=True, ge=0, le=600)] = 0,
        owner: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
        scope: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
    ) -> dict[str, Any]:
        """Run a shell command on a Switchyard Android device (USB or Wireless ADB) under an enforced per-device lease."""
        return _android().shell(
            device_id,
            argv=argv,
            command=command,
            timeout=timeout,
            lease_id=lease_id,
            wait_seconds=wait_seconds,
            owner=_android_owner(owner),
            scope=scope,
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_screenshot(
        device_id: ID,
        publish_artifact: Annotated[bool, Field(strict=True)] = True,
        project: ID | None = None,
        slug: ID | None = None,
        title: Annotated[str, Field(strict=True, min_length=1, max_length=160)] | None = None,
        lease_id: ID | None = None,
        wait_seconds: Annotated[int, Field(strict=True, ge=0, le=600)] = 0,
        owner: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
        scope: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None,
    ) -> dict[str, Any]:
        """Capture a PNG screenshot from an Android device under a lease and optionally publish it to Switchyard Artifacts."""
        meta, _ = _android().screenshot(
            device_id,
            publish_artifact=publish_artifact,
            project=project,
            slug=slug,
            title=title,
            lease_id=lease_id,
            wait_seconds=wait_seconds,
            owner=_android_owner(owner),
            scope=scope,
        )
        return meta

    @mcp.tool(annotations=annotations())
    def android_nodes() -> dict[str, Any]:
        """List enrolled Android companion nodes (LAN & Tailscale telemetry), staged APK inbox releases, and pending file jobs."""
        return service.android_nodes().list_nodes()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_stage_apk(
        target_devices: list[str],
        apk_path: Annotated[str, Field(strict=True, min_length=1, max_length=1024)] | None = None,
        content_base64: Annotated[str, Field(strict=True, min_length=1)] | None = None,
        filename: Annotated[str, Field(strict=True, min_length=1, max_length=120)] | None = None,
        label: Annotated[str, Field(strict=True, min_length=1, max_length=160)] | None = None,
        package_name: Annotated[str, Field(strict=True, min_length=1, max_length=128)] | None = None,
        version_name: Annotated[str, Field(strict=True, min_length=1, max_length=64)] | None = None,
        version_code: Annotated[int, Field(strict=True, ge=1)] | None = None,
        notes: Annotated[str, Field(strict=True, min_length=1, max_length=512)] | None = None,
    ) -> dict[str, Any]:
        """Stage an APK into Switchyard's Deploy Inbox for one or more companion Android devices (or ['*'] for all)."""
        import base64
        from pathlib import Path
        if bool(apk_path) == bool(content_base64):
            raise ValueError("Supply exactly one of apk_path or content_base64")
        raw = base64.b64decode(content_base64) if content_base64 else Path(apk_path).read_bytes()
        fname = filename or (Path(apk_path).name if apk_path else "app.apk")
        return service.android_nodes().stage_apk(
            raw,
            filename=fname,
            target_devices=target_devices,
            label=label,
            package_name=package_name,
            version_name=version_name,
            version_code=version_code,
            notes=notes,
            origin_host=origin_host,
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def android_node_push(
        device_id: ID,
        remote_path: Annotated[str, Field(strict=True, min_length=2, max_length=1024)],
        content_text: str | None = None,
        content_base64: str | None = None,
        local_path: Annotated[str, Field(strict=True, min_length=1, max_length=1024)] | None = None,
        backup: Annotated[bool, Field(strict=True)] = True,
    ) -> dict[str, Any]:
        """Queue a config file push for an unplugged/Tailscale Android companion node (applied inside the device's allowlisted sync roots)."""
        import base64
        from pathlib import Path
        provided = sum(x is not None for x in (content_text, content_base64, local_path))
        if provided != 1:
            raise ValueError("Supply exactly one of content_text, content_base64, or local_path")
        if content_text is not None:
            raw = content_text.encode("utf-8")
        elif content_base64 is not None:
            raw = base64.b64decode(content_base64)
        else:
            raw = Path(local_path).read_bytes()
        return service.android_nodes().queue_file_push(
            device_id,
            raw,
            remote_path,
            backup=backup,
            origin_host=origin_host,
        )

    @mcp.tool(annotations=annotations())
    def android_file_jobs(device_id: ID | None = None) -> dict[str, Any]:
        """Inspect queued and completed companion-node config file sync jobs."""
        return service.android_nodes().list_file_jobs(device_id=device_id)

    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description="Switchyard MCP server (stdio; operations opt-in)")
    parser.add_argument("--catalog", required=True, help="operator-owned JSON catalog path")
    parser.add_argument("--state-dir", help="operator-owned observation cache directory")
    parser.add_argument("--collectors", help="operator-owned collector configuration JSON path")
    parser.add_argument("--operations", help="operator-owned operations configuration JSON path")
    parser.add_argument("--remote", action="store_true",
                        help="serve agents on another host: reads and leases only; requires --origin-host")
    parser.add_argument("--origin-host", help="registry host ID of the remote caller (implies --remote)")
    parser.add_argument("--agent-id", help="the remote caller's Paseo agent ID (lease attribution)")
    parser.add_argument("--origin-user", help="the remote caller's user name (attribution without an agent)")
    args = parser.parse_args()
    if args.remote and not args.origin_host:
        parser.error("--remote requires --origin-host")
    try:
        mcp = create_mcp(args.catalog, state_dir=args.state_dir, collectors_path=args.collectors,
                         operations_path=args.operations, origin_host=args.origin_host,
                         agent_id=args.agent_id, origin_user=args.origin_user)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
