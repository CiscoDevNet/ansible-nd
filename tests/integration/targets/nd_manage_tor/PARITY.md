# `nd_manage_tor` Harness Parity

This document maps every scenario in the original `tasks/main.yml` suite to
the ND 4.x harness. On supported Nexus Dashboard versions, the harness runs
alongside the original suite by default. The fabric-wide harness
`overridden` scenario requires explicit opt-in.

Run the target with its default selection:

```bash
ansible-test network-integration nd_manage_tor \
  --inventory /absolute/path/to/inventory.networking
```

Run the original suite only:

```bash
ansible-test network-integration nd_manage_tor \
  --inventory /absolute/path/to/inventory.networking \
  --skip-tags nd4x_demo
```

Run only the harness scenarios that do not use the fabric-wide override:

```bash
ansible-test network-integration nd_manage_tor \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_preflight,nd4x_demo_gathered,nd4x_demo_merged,nd4x_demo_negative,nd4x_demo_deleted
```

The overridden scenario is fabric-wide and can remove associations that are
not listed in its configuration. Run it only on a disposable or explicitly
reserved fabric:

```bash
ansible-test network-integration nd_manage_tor \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_preflight,nd4x_demo_overridden
```

For that run, set `nd4x_tor_destructive_tests_enabled=true` under the
inventory host or group variables. An explicit overridden run fails with
instructions if the flag is missing or false. `ansible-test` does not pass
Ansible `-e/--extra-vars` arguments through to the generated integration playbook.

## Scenario mapping

| Original scenario | Harness replacement | Coverage |
|---|---|---|
| Remove reserved associations before testing | Scenario-local setup and `always` cleanup in every mutating harness file | Cleanup is isolated per scenario |
| Gather associations before changes | `GATHERED EMPTY` in `nd4x_demo_gathered.yaml` | `gathered`, unchanged result, before/after equality |
| Create a single ToR/leaf association in check, normal, and idempotent modes | `MERGED CREATE` in `nd4x_demo_merged.yaml` | Harness check-mode snapshot, apply, idempotency, returned resource IDs, REST membership |
| Create a ToR VPC pair/leaf VPC pair in check, normal, and idempotent modes | `MERGED CREATE VPC` | VPC topology, all four switch IDs, apply/idempotency, REST membership |
| Accept a VPC leaf pair without supplied resources in check mode | `NEGATIVE` in `nd4x_demo_negative.yaml` | Check-mode-only acceptance and changed result |
| Reject deploy without save | `NEGATIVE` in `nd4x_demo_negative.yaml` | Expected check-mode failure and exact validation message |
| Gather associations after creation | `GATHERED AFTER CREATE` | Read-only result, at least two associations, REST membership |
| Update single ToR port channels in check, normal, and idempotent modes | `MERGED UPDATE` | Resource drift application, returned resource IDs, REST membership, idempotency |
| Re-apply unchanged supplied resource IDs | `MERGED IDEMPOTENT` | No predictive, apply, or idempotency change |
| Omit port channels and retain ND allocation | `MERGED RESOURCE OMIT` | Omitted IDs are not treated as drift |
| Omit resources under overridden state | `OVERRIDDEN` in `nd4x_demo_overridden.yaml` | Fabric-wide predictive snapshot, executable reserved-scope preflight, and reverse-diff regression; destructive opt-in |
| Change supplied port channels to new values | `MERGED RESOURCE DRIFT` | Changed result and returned 521/522 resource IDs |
| Delete a single ToR in check, normal, and idempotent modes | `DELETED SINGLE` in `nd4x_demo_deleted.yaml` | Delete phases, idempotency, REST absence |
| Delete the ToR VPC pair | `DELETED VPC` | Delete phases, REST absence |
| Gather associations after all deletions | `DELETED GATHERED` | Read-only gathered result and REST absence |
| Final cleanup | Scenario-local `always` cleanup | Cleanup executes after success or failure |

## Harness assertions

Every mutating harness call snapshots the complete
`accessAssociations?includeCandidates=false` collection before and after
predictive execution. The scenarios also validate association membership and
controller-persisted resource allocations with post-apply GET queries, and
assert module-returned resource IDs where the original suite exercises them.
VPC REST assertions normalize both switch pairs into canonical identities and
normalize resource fields back onto switch IDs, so ND primary/peer orientation
does not weaken the exact association or resource-to-switch checks.

The overridden scenario first runs a read-only overridden operation in check
mode and rejects the testbed if any existing association is outside the two
reserved test association identities. Only after that scope preflight passes
does the scenario create its test associations or run the real overridden
operation.

Harness setup and final cleanup remain protected by `always` where applicable,
but cleanup failures are no longer ignored; a failed cleanup is reported as a
test failure so leftover associations cannot be silently missed.

The target supports Nexus Dashboard 4.2.1 and later. The preflight gates the
harness scenarios on that version and leaves the original suite unchanged.

## Latest live validation

Revalidated on 2026-12-11 after the review fixes against Nexus Dashboard
4.3.1.175 using Ansible Core 2.18.20. Each scenario ran separately with
its harness tags on the reserved ToR/leaf and vPC topology.

| Harness scenario | Play recap | Result |
|---|---:|---|
| `gathered` | `ok=28 changed=2 failed=0 skipped=7` | Passed |
| `merged` | `ok=28 changed=5 failed=0 skipped=3` | Passed |
| `negative` | `ok=11 changed=1 failed=0 skipped=2` | Passed |
| `deleted` | `ok=23 changed=3 failed=0 skipped=10` | Passed |
| `overridden` | `ok=22 changed=2 failed=0 skipped=4` | Passed with explicit opt-in and scope preflight |

All five runs reported zero unreachable, rescued, and ignored tasks. A
separate guard check with the destructive flag disabled failed as expected
before any controller call.

The final controller query returned an empty association list. This
validation pass covered the harness scenarios only.
