<!--
Copyright: (c) 2026, Mike Wiebe (@mikewiebe) mwiebe@cisco.com
GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
-->

# `nd_interfaces_workflow` network integration target

This target qualifies `cisco.nd.nd_interfaces_workflow` against live Nexus Dashboard fabrics. It exercises all fifteen interface-family adapters, aggregate lifecycle behavior, shared snapshots, implicit policy transitions, policy-independent explicit deletion, conflicts, output controls, invalid inputs, optional property packs, and guarded cleanup.

## Run the target

Run this as an Ansible **network integration** target from the collection root. Do not use the generic `ansible-test integration` command.

```shell
ansible-test network-integration nd_interfaces_workflow \
  --inventory /absolute/path/to/inventory.yaml \
  --python 3.11 -v --truncate 0
```

Put the target variables in inventory or associated inventory/group variables. The profile selector is exactly `nd_iw_profile`; `nd_iw_test_profile` is not an alias.

| `nd_iw_profile` | Check-mode coverage | Additional live behavior |
|---|---|---|
| `smoke` | Minimal family payloads plus batched merged-create, merged-update, and deleted previews; core aggregation, cache, output, conflict, and request-count checks | Applies the lifecycle, checks idempotency, and cleans reserved identities |
| `full` | Maximal payloads, the replaced preview, implicit-transition metadata, mutex alternatives, invalid cases, optional packs, and all smoke checks | Attempts create/update/replace/delete, merged and replaced accessHost↔trunkHost transitions, opposite-family Ethernet deletion/reset, and prerequisite-approved optional packs when live mutation is enabled |
| `destructive` | Full coverage plus a separately opted-in authoritative `overridden` preview | May apply the guarded fabric-wide override; deployment remains separately gated |

The defaults are `nd_iw_profile: smoke`, `nd_iw_execution_mode: check`, and `nd_iw_enable_live_mutation: false`. Check mode still queries the live controller and validates plans, but it must send no mutation or deployment requests.

Historical ten-family measurements on one fabric, before `ethernet_routed` joined the matrix, were:

- Smoke profile: **57.56 seconds**
- Full check profile: **306.82 seconds** (about 5 minutes 7 seconds)

These are reference measurements, not timeouts. A run covering all families performs additional routed and dot1q planning and lifecycle requests,
so replace these figures after collecting a comparable run. Controller load, latency, and selected families can change runtime. The role
is guarded with `run_once`, and selected fabrics run serially to protect the shared lab.

### Scale and request-count invariants

The target treats request counts as part of the module contract:

- Configured-interface inventory is shared by every resource group and fetched per targeted switch and page, never per family or interface.
- The independent verifier reads every raw inventory page, including pages after the first 500 records, before asserting presence or
  deletion. It calculates the expected number of inventory GETs from those raw pages and requires the workflow's GET count to match.
- Any additional transition/delete safety inventory is shared for the whole workflow rather than repeated for each candidate.
- Intended vPC-pair inventory is fetched once per deterministic page for the fabric. The resulting authoritative peer map is shared by
  every vPC resource group, so access and trunk groups do not repeat per-primary peer-lookup GETs.
- Equal vPC names on different pairs remain independent pair-scoped resources; reciprocal peer echoes must agree.
- A real cross-policy transition uses one destination-family PUT per interface because Nexus Dashboard does not expose a bulk transition API.
- Unconfigured ports at their switch-role default (`trunkHost` on a leaf or ToR, `routedHost` on a spine or border switch) continue
  through the established bulk-create path, so ordinary access-port provisioning remains
  one bulk request per switch rather than one PUT per interface.
- Compatible physical resets, logical removals, and deployments remain consolidated. The live Ethernet delete scenario asserts that two
  opposite-family deletes on one switch share one logical normalize group and send no deployment when deployment is disabled. ND 4.3.1
  can reject the first normalize body with an empty `description`; the existing one-time no-description retry then makes two wire requests.
- An exact `deploy: true` replay after an earlier `deploy: false` mutation can deploy already-staged intent with zero new interface
  mutations. Candidate selection reuses the fabric switch rows already fetched for identity resolution, adds no GET, and sends all
  qualifying explicitly requested identities in one de-duplicated deployment POST.
- Only an explicitly normalized `outOfSync` or `pending` switch status qualifies for deployment-only execution. An `inSync`, absent, or unknown status
  does not trigger deployment. A vPC target qualifies when either authoritative peer is explicitly out of sync or pending.
- Switch sync status is coarser than interface sync status. Unrelated pending intent on the same switch can therefore cause a harmless
  redeploy of a requested interface, but the request never expands to unrelated interface identities.
- A later replay cannot recover interfaces implicitly removed because they were omitted from an earlier `overridden` resource. A future
  deployment-only task must name each intended target explicitly.

### Compact result contract

The complete configured-family snapshot remains available internally for planning, conflict detection, transition safety, and authoritative
override behavior. Successful public output has one authoritative resource-level representation and deliberately avoids repeating task
inputs or snapshots:

- The top level contains `changed`, `planned_changed`, `mutation_count`, `target_switch_ids`, `resources`, `request_stats`, and
  `execution`. It does not echo `check_mode`, `output_level`, `fabric_name`, or `config_actions`, and it does not duplicate
  `before`, `after`, or `diff`.
- Each ordered resource result retains `resource_index`, `type`, `module`, `state`, `changed`, `planned_changed`, `before`,
  `after`, and `after_verified`.
- `resources[].operations` is the single action ledger. Each entry reports `action`, `switch_ip`, `switch_id`,
  `interface_name`, and `status`. Transitions also report `from_policy_type` and `to_policy_type`. Update, transition, and
  physical-reset entries can report `changes: [{path, before, after}]`; creates and logical deletes omit leaf deltas.
- Safe updates to an existing port-channel or vPC member additionally report `requested_state`, `effective_state`,
  `member_limited`, `applied_fields`, and `suppressed_fields`; the effective projection retains controller-owned member policy
  and ownership fields while applying only the explicitly permitted member updates.
- Physical Ethernet normalization is `action: reset`; logical removal is `action: delete`. Check mode reports `status: planned`.
  Normal mode carries the matching execution outcome into the same operation entry, so `execution.items` is not duplicated.
- `output_level: info` adds `resources[].proposed`. `output_level: debug` adds `resources[].proposed`,
  `resources[].family_before`, and `resources[].family_after`. The selected output level is an input control and is not echoed.
- `request_stats` contains only interface/fabric-link read, cache, refresh, overlay, and vPC metrics. `execution.mutations_sent` and
  `execution.deployments_sent` are the sole write-request counters.

Post-mutation verification is optional and disabled by default. A successful mutating task without a `verify` mapping, or with
`verify.enabled: false`, skips the second interface-inventory read. Its resource groups return projected intended `after` state with
`after_verified: false`, while `interface_inventory_refreshes` and `interface_inventory_dirty_refetches` remain zero. Setting
`verify.enabled: true` preserves explicit controller readback and returns observed `after` state with `after_verified: true`. Initial
discovery and safety reads are never skipped, and partial or failed write execution forces reconciliation for diagnostics.

Resource snapshot scope remains state-aware:

- `merged`, `replaced`, and `deleted` report only identities explicitly listed in the corresponding resource group under `before`
  and `after`.
- `overridden` remains authoritative and reports the complete selected-family scope because omitted resources are intentional mutation
  targets.
- Target records include `policy_type`. Cross-policy transitions and policy-independent deletes therefore show the actual source policy
  in `before` and the destination or normalized policy in `after`.
- Logical deletion removes the requested identity from `after`. Physical Ethernet deletion keeps the requested identity in
  `after` with the defaults-only policy for its switch role: `trunkHost` or `routedHost` on NX-OS, `iosXeTrunkHost` or `iosXeRoutedHost` on IOS-XE.
- Port-channel and vPC members remain nested in their requested aggregate-interface policy; unrelated Ethernet-family records are not
  added.
- Full-family debug projection and compact operation deltas are derived in memory and require no additional controller GETs.
- A successful deployment-only run, and its prospective check-mode form, reports top-level `changed: true`,
  `planned_changed: false`, and `mutation_count: 0`; each resource remains unchanged. Check mode reports deployment status
  `would_deploy` while both write counters stay zero.

## Live and destructive safety gates

Normal live reconciliation requires both:

```yaml
nd_iw_execution_mode: live
nd_iw_enable_live_mutation: true
```

Selecting authoritative overridden tests, even in check mode, additionally requires:

```yaml
nd_iw_profile: destructive
nd_iw_enable_destructive: true
```

The generic all-family destructive run skips dot1q and both routed override families. NX-OS Ethernet routed override resets every managed
`routedHost` omitted from the task, including a separately prepared subinterface parent. To exercise that state, use an isolated
resource-owner fabric containing no unrelated managed routed interfaces, select only `ethernet_routed`, satisfy the normal destructive
fabric gates, and additionally set:

```yaml
nd_iw_selected_families: [ethernet_routed]
nd_iw_enable_ethernet_routed_override: true
```

NX-OS routed port-channel override can remove every managed `l3Po` omitted from the task. Exercise it only on an isolated,
exclusively owned routed port-channel scope with the corresponding dedicated gate:

```yaml
nd_iw_selected_families: [port_channel_routed]
nd_iw_enable_port_channel_routed_override: true
```

NX-OS dot1q override resets every omitted managed `dot1qTunnelHost` interface across the fabric. An empty
`config: []` has the same family-wide authority; it is not an exact reserved-port cleanup. The dedicated branch requires:

```yaml
nd_iw_selected_families: [ethernet_dot1q_tunnel_host]
nd_iw_enable_ethernet_dot1q_override: true
```

All override branches also require the normal destructive profile/opt-in, the exact fabric mapping's
`isolated_resource_owner: true`, its name in `nd_iw_destructive_fabrics`, and `nd_iw_override_scope_confirmed: true`.
Set these only after confirming exclusive ownership of the entire selected managed-policy scope. Setup, cleanup, and
ordinary lifecycle deletion always name the reserved identities explicitly.

Physical deployment is independently gated by `nd_iw_enable_deploy: true`. Leave it false unless the reserved interfaces may safely be deployed. The target cleans only its reserved identities before and after live execution; `nd_iw_cleanup_strict` defaults to true so cleanup failures fail the run.

With that gate enabled, `deploy_controls.yaml` stages an exact reserved configuration with deployment disabled, previews an identical
deployment-only replay in check mode, performs the identical replay as one zero-mutation deployment, and replays it once more. The final
no-deployment assertion is conditional on the independently observed switch status having converged to `inSync`; a shared switch can
remain out of sync because of unrelated lab intent.

Some shared-lab inventories or wrapper tooling use a `STOP` marker as an operator safety interlock. If one is present, do not delete, bypass, or automate around it. Confirm why the marker was placed, that the fabric and reserved resources are available, and that the owner has authorized the run before clearing it. A stale marker can explain why an otherwise valid invocation does not start, but it must not be assumed stale.

## Fabric and inventory mapping

The supported fabric discriminators are:

- `vxlanEbgp`
- `vxlanIbgp`
- `externalConnectivity`

`aimlVxlanEbgp` and `aimlVxlanIbgp` are intentionally excluded from this target for now. `interface_flow_rules` is also outside this
interface-aggregator matrix. `nd_manage_links` owns fabric-link resources rather than a host-interface family and is likewise not an
aggregator resource type; the target verifies both exclusions before mutation.

`nd_iw_selected_fabric_types` defaults to all three supported discriminators. For a one-fabric run, set it to a one-item list. Each selected fabric must have an enabled matrix entry, an inventory host present in `hostvars`, the real fabric name, and the management IP of a reserved primary switch. The inventory host must securely supply `ansible_host`, `ansible_user`, and `ansible_password`; do not commit those credentials to this target.

Use the following exact override families:

| Fabric | Inventory/fabric overrides | Switch overrides |
|---|---|---|
| `vxlanEbgp` | `nd_iw_vxlan_ebgp_inventory_host`, `nd_iw_vxlan_ebgp_fabric_name` | `nd_iw_vxlan_ebgp_switch_primary`, plus `nd_iw_vxlan_ebgp_vpc_peer1` and `nd_iw_vxlan_ebgp_vpc_peer2` for vPC families |
| `vxlanIbgp` | `nd_iw_vxlan_ibgp_inventory_host`, `nd_iw_vxlan_ibgp_fabric_name` | `nd_iw_vxlan_ibgp_switch_primary`, plus `nd_iw_vxlan_ibgp_vpc_peer1` and `nd_iw_vxlan_ibgp_vpc_peer2` for vPC families |
| `externalConnectivity` | `nd_iw_external_inventory_host`, `nd_iw_external_fabric_name` | `nd_iw_external_switch_primary`, plus `nd_iw_external_vpc_peer1` and `nd_iw_external_vpc_peer2` for vPC families |

The matrix also defines a `secondary` slot for future scenarios. Both vPC peer management addresses are required when vPC families are selected; independent raw verification binds the expected interface to both authoritative switch serials.

The preflight reads the mapped fabric and, when `nd_iw_verify_fabric_type` is true, requires its observed discriminator to match the matrix. Empty required switch mappings are rejected before test mutation. Operators must verify that every nonempty mapping is a reserved lab resource; preflight does not infer ownership from an address value.

## Interface-family capabilities

Each fabric currently lists the same fifteen `candidate_families`:

- `ethernet_access`
- `ethernet_dot1q_tunnel_host`
- `ethernet_routed`
- `ethernet_trunk_host`
- `loopback`
- `port_channel_access`
- `port_channel_dot1q_tunnel_host`
- `port_channel_routed`
- `port_channel_trunk_host`
- `subinterface_managed`
- `subinterface_unmanaged`
- `svi`
- `vpc_access`
- `vpc_dot1q_tunnel`
- `vpc_trunk_host`

Use `nd_iw_selected_families` to restrict a run. A family is active only when it is selected, is present in the fabric `candidate_families`, is not in `unsupported_families`, is permitted by any optional `supported_families` allow-list, and supports the fabric discriminator in the property matrix. Candidate families declared unsupported are exercised as `nd_iw_unsupported_cases` and must fail in check mode without reporting a change. A per-family string or discriminator/default mapping in `unsupported_expected_error` can constrain the diagnostic.

The checked-in mappings currently declare no unsupported families. Add an exclusion only after collecting controller evidence, and keep it as a subset of `candidate_families`; preflight rejects unknown or inconsistent names. Live setup and cleanup send only active, declared-supported resource types.

The standalone loopback target covers numeric-string input for `route_map_tag` and verifies the integer value ND returns;
the workflow property matrix includes that field. Direct new `mplsLoopback` creation
([#595](https://github.com/CiscoDevNet/ansible-nd/issues/595)) remains a separate follow-up and is not counted as a
passing live case. Loopback is still a supported workflow family.

## Lab prerequisites

Before selecting a family, reserve controller-visible resources that will not collide with other tests:

- Physical interfaces for Ethernet cases and physical member interfaces for port channels. The checked-in NX-OS routed cases reserve
  `Ethernet1/52` and `Ethernet1/53` for routed Ethernet plus `Ethernet1/54` and `Ethernet1/55` for routed port-channels by default;
  override every identity that is not test-owned. Routed port-channel IDs default to 921 and 922.
- Two dedicated, unused NX-OS physical ports for `ethernet_dot1q_tunnel_host`: `nd_iw_ethernet_dot1q_primary`
  (default `Ethernet1/56`) and `nd_iw_ethernet_dot1q_secondary` (default `Ethernet1/57`) on the mapped primary switch.
  These defaults are distinct from every other checked-in Ethernet case, subinterface parent, and aggregate member.
  Override them if absent on the hardware or not exclusively reserved. They must not be fabric links, peer links,
  port-channel/vPC members, or parent interfaces. A port name is not evidence of ownership; retain all module safety checks.
  Dot1q uses the existing `nd_iw_access_vlan` and `nd_iw_access_vlan_alternate` fixtures (3101/3102 by default).
- A valid vPC pair and per-peer member interfaces for vPC cases.
- Three unused physical member ports for `port_channel_dot1q_tunnel_host`:
  `nd_iw_port_channel_dot1q_member1`, `nd_iw_port_channel_dot1q_member2`, and `nd_iw_port_channel_dot1q_member3`
  default to `Ethernet1/58`, `Ethernet1/59`, and `Ethernet1/60`. Its port-channel IDs default to 931 and 932.
  Override these ports on hardware with fewer interfaces or when another test owns them.
- Two unused physical member ports on each vPC peer for `vpc_dot1q_tunnel`:
  `nd_iw_vpc_dot1q_peer1_member1` / `nd_iw_vpc_dot1q_peer2_member1` default to `Ethernet1/10`, and
  `nd_iw_vpc_dot1q_peer1_member2` / `nd_iw_vpc_dot1q_peer2_member2` default to `Ethernet1/11`.
  Its vPC and generated port-channel IDs default to 971 and 972. These reservations do not overlap the other checked-in family defaults.
- Routed parent interfaces for managed and unmanaged subinterfaces.
- Test-owned loopback, port-channel, subinterface, SVI, vPC, and VLAN identifiers matching the reserved-resource overrides.
- Existing NetFlow monitors/samplers, QoS and queuing policies, and controller/switch support for PFC or VLAN mapping when those optional packs are exercised.

Subinterface writes are intentionally fail-closed in the aggregator. Their Ethernet or port-channel parent must either already exist in
routed mode or be supplied as a compatible parent resource in the same workflow with deployment enabled. A parent not already
operationally discovered as routed is deployed as an exact target first; the workflow waits for discovered routed mode before writing
the child, then deploys the child. With `deploy: false`, that same combination fails before writes, including in check mode. The
accepted parent contracts are `routedHost` and
`iosXeRoutedHost` for NX-OS and IOS-XE Ethernet, and `l3Po` and `iosXeL3PortChannel` for NX-OS and IOS-XE port-channels. The dependency
scheduler orders parent creation or update before child work and child deletion before parent mutation or deletion. It rejects missing,
structurally incompatible, access, or trunk parents and rejects a parent mutation while an undeleted child remains.

Optional live packs are gated by `nd_iw_optional_prerequisites`, a mapping of prerequisite name to boolean. Set a prerequisite true only after verifying the referenced object or hardware capability in that fabric. Check-profile previews prove model normalization and zero-write planning, but they do not prove that a named NetFlow or QoS object exists. Object existence remains a live prerequisite.
The managed-subinterface optional preview includes its routed Ethernet parent in the same check-mode workflow, so the result does not
depend on a parent left behind by an earlier live test.

Configured loopback cases use the standalone module's discriminated union: `network_os_type` is required and `policy_type` must be one
of the three managed NX-OS policies (`loopback`, `ipfmLoopback`, `mplsLoopback`) or six managed IOS-XE policies (`iosXeLoopback`,
`iosXeLoopbackShutNoshut`, `iosXeUnderlayLoopback`, `iosXeInternalLoopback`, `csrLoopback`, `csr1kvLoopback`) appropriate to that OS.
Identifier-only loopback deletion intentionally omits both discriminators. The checked-in live property matrix covers only the classic
NX-OS `loopback` policy today. IPFM, MPLS, and IOS-XE property packs are explicit follow-up work; IOS-XE requires an explicitly
declared IOS-XE test inventory.

Configured `ethernet_routed` cases use the standalone module's outer network-OS discriminator. The checked-in live matrix covers NX-OS
`routedHost`, including derived `policy_type`, all controller-object-independent policy fields, guarded optional NetFlow/QoS/PFC fields,
and reset to the default policy for the switch role. IOS-XE `iosXeRoutedHost` needs a separately declared IOS-XE switch and free interface and is
not inferred from the NX-OS fabric mappings.

Configured `ethernet_dot1q_tunnel_host` cases are NX-OS-only (`network_os_type: nx-os`, `policy_type: dot1qTunnelHost`).
They reuse the batched create/update/replace/delete lifecycle, stage-only idempotency, exact-target deploy replay,
repeated-type checks, and mixed-family workflow. Full property branches use the authoritative standalone model;
`monitor` is deliberately excluded. Percentage and PPS storm-control levels are separate valid variants, with same-class
and cross-class mixed units as rejection cases. Each variant cleans its exact reserved identities before the next variant.
Link-up debounce, FEC off, and referenced NetFlow/QoS/PFC fields retain the explicit optional prerequisites documented
above (`linkup_debounce_supported`, `fec_off_supported`, `l2_netflow_monitor_exists`, `netflow_sampler_supported`,
`qos_policy_exists`, `queuing_policy_exists`, `pfc_supported`); they are not enabled for live use by adding this family.
Physical deletion is verified as reset to the default policy for the switch role. This definition does not claim live qualification
on a particular controller release or switch platform; the separate standalone dot1q target remains available.

Configured `port_channel_dot1q_tunnel_host` and `vpc_dot1q_tunnel` cases are also NX-OS-only. Their parent policies are
`dot1qTunnelPoHost` and `dot1qTunnelVpc`, both using `mode: dot1qTunnel` and the public `access_vlan` field. The workflow
catalog covers their create, update, replacement, override, and delete payloads, including physical member changes.
The port-channel cases omit the unsupported `monitor` field. The vPC cases use shared VLAN intent and per-peer
member ports, IDs, descriptions, and additional CLI. Referenced NetFlow/QoS/PFC packs retain their explicit prerequisites;
catalog entries alone do not claim live qualification for every fabric type, platform, or controller version.

The full check-only profile cannot deterministically preview a sibling-policy transition without first seeding live source state. The full live profile uses the standalone Ethernet access and trunk-host modules to establish deterministic sibling-policy sources, then verifies implicit accessHost↔trunkHost transitions under both `merged` and `replaced`, transition metadata, idempotency, and policy-independent deletion through the opposite Ethernet type. It also verifies that physical deletion resets both interfaces to the default `trunkHost` policy without physical deployment. Other structural domains and source policies remain unit-tested until each combination has a safe, model-backed live setup path; do not use fabric-owned loopbacks, SVIs, peer links, or other controller-owned interfaces merely to manufacture transition coverage.

The Ethernet `routedHost → accessHost` and `accessHost → trunkHost` cross-policy PUTs now have recorded live qualification. The latter was
verified on `nac-msd-fabric1` for `10.122.84.182/Ethernet1/40` with `state: replaced`: one staged PUT, an authoritative post-write refetch,
and a zero-change check-mode replay. Deployment was disabled, so this qualifies controller intent mutation rather than physical switch
deployment. The reverse trunk-to-access scenario and all port-channel, vPC, managed/unmanaged subinterface, SVI, and loopback
cross-policy combinations remain qualification workloads, not completed qualification claims. Run them against each intended Nexus
Dashboard release and fabric type before production use.
