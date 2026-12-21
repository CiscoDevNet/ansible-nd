# `nd_manage_policy_group` Harness Parity

The legacy suite under `tests/` is intentionally unchanged. The ND 4.x
harness scenarios live under `tasks/nd4x_demo_*.yaml` and run as part of the
normal target suite when the ND version preflight reports support.

The harness scenarios use `ND4X-PG-` descriptions and target-local cleanup, so
they do not remove resources created by the legacy suite or by other users.
Each scenario captures a clean switch-side running-configuration baseline after
its setup cleanup and requires final cleanup to restore that baseline.
Mutation checkpoints that need stronger proof perform a fresh gathered-state
read and, where applicable, a direct switch diff assertion.

## Scenario mapping

### `tests/merged.yaml` → `tasks/nd4x_demo_merged.yaml`

| Original scenario | Harness coverage |
|---|---|
| TC1 create `switch_freeform` | `MERGED TC1` |
| TC2 repeated create/idempotency | `MERGED TC2`, harness idempotency phase |
| TC3 BFD prerequisite and same-template second group | `MERGED TC3-PRE`, `MERGED TC3` |
| TC4 template-input update and priority preservation | `MERGED TC4` |
| TC5 post-update idempotency | `MERGED TC5` |
| TC6 BFD template-input update | `MERGED TC6` |
| TC7 bulk create | `MERGED TC7` |
| TC8 bulk idempotency | `MERGED TC8`, harness idempotency phase |
| TC9 missing description failure | `MERGED TC9` |
| TC10 clock creation | `MERGED TC10` |
| TC11 clock `HOUR_OFFSET` update | `MERGED TC11` |
| TC12 clock idempotency | `MERGED TC12`, harness idempotency phase |
| TC13 switch membership update | `MERGED TC13` |
| TC14 membership idempotency | `MERGED TC14`, harness idempotency phase |
| TC15 mixed-update setup | `MERGED TC15` |
| TC16 membership plus template-input update | `MERGED TC16` |

### `tests/deleted.yaml` → `tasks/nd4x_demo_deleted.yaml`

| Original scenario | Harness coverage |
|---|---|
| TC1 delete with deploy | `DELETED TC1` |
| TC2 already-deleted idempotency | `DELETED TC2`, harness idempotency phase |
| TC3 nonexistent delete | `DELETED TC3` |
| TC4 pending normal-template cleanup | `DELETED TC4`, `TC4B` |
| TC5 `switch_freeform` source cleanup | `DELETED TC5`, `TC5B` |

### `tests/gathered.yaml` → `tasks/nd4x_demo_gathered.yaml`

| Original scenario | Harness coverage |
|---|---|
| TC1 gather all | `GATHERED TC1` |
| TC2 template-name multi-match | `GATHERED TC2` |
| TC3 template-name single-match | `GATHERED TC3` |
| TC4 template plus description exact match | `GATHERED TC4` |
| TC5 gather by policy ID | `GATHERED TC5` |
| TC6 nonexistent template | `GATHERED TC6` |
| TC7 nonexistent policy ID | `GATHERED TC7` |
| TC8 multiple filter entries | `GATHERED TC8` |
| TC9 gathered-output structure | `GATHERED TC9` |
| TC10 repeated gather equality | `GATHERED TC10` |
| TC11 gathered field values | `GATHERED TC11` |

### `tests/gathered_round_trip.yaml` → `tasks/nd4x_demo_round_trip.yaml`

| Original scenario | Harness coverage |
|---|---|
| TC1 gathered → merged idempotent replay | `RT TC1` |
| TC2 gathered → merged membership update | `RT TC2` |
| TC3 gathered → merged priority update | `RT TC3` |
| TC4 gathered → merged template-input update | `RT TC4` |
| TC5 gathered → deleted single entry | `RT TC5` |
| TC6 gathered → deleted remaining entries | `RT TC6` |
| TC7 repeated delete | `RT TC7` |
| TC8 update by gathered policy ID | `RT TC8` |
| TC9 delete by gathered policy ID | `RT TC9` |
| TC10 full delete and recreate from snapshot | `RT TC10` |
| TC11 `switch_freeform` mark-delete fallback | `RT TC11` |

### `tests/special_cases.yaml` → `tasks/nd4x_demo_special.yaml`

| Original scenario | Harness coverage |
|---|---|
| A.TC1 force-create duplicate with description | `SPECIAL A.TC1` |
| A.TC2 force-create without description | `SPECIAL A.TC2` |
| B.TC3 merged global check mode | `SPECIAL B.TC3` |
| B.TC4 deleted global check mode | `SPECIAL B.TC4` |
| C.TC5 create with `deploy: false` | `SPECIAL C.TC5` plus retained manual verification |
| C.TC6 membership removal with `deploy: false` | `SPECIAL C.TC6` plus retained manual verification |
| D.TC7 gather by policy ID | `SPECIAL D.TC7` |
| D.TC8 update by policy ID | `SPECIAL D.TC8` |
| D.TC9 delete by policy ID | `SPECIAL D.TC9` |
| D.TC10 unknown ID in merged state | `SPECIAL D.TC10` |
| D.TC11 unknown ID in deleted state | `SPECIAL D.TC11` |
| D.TC12 mixed ID update and composite create | `SPECIAL D.TC12` |
| E.TC13 missing `name` | `SPECIAL E.TC13` |
| E.TC14 duplicate composite key | `SPECIAL E.TC14` |
| F.TC15 BFD prerequisite and bulk create | `SPECIAL F.TC15` |
| F.TC15b BFD bulk idempotency | `SPECIAL F.TC15b`, harness idempotency phase |
| Optional switch management-IP selector | `SPECIAL G.TC16` when inventory exposes `fabricManagementIp` |

### `tests/template_input_validation.yaml` → `tasks/nd4x_demo_template_input_validation.yaml`

| Original scenario | Harness coverage |
|---|---|
| TC1 valid template inputs | `TIV-TC1` |
| TC2 unknown template-input key | `TIV-TC2` |
| TC3 wrong integer type | `TIV-TC3` |
| TC4 gathered-output replay | `TIV-TC4` |
| TC5 same-template cache smoke test | `TIV-TC5` |
| TC6 validation in global check mode | `TIV-TC6` |
| TC7 deletion bypasses template validation | `TIV-TC7` |

## Execution

The legacy suite and harness run through the target's normal execution path.
Use `--skip-tags nd4x_demo` to run only the legacy suite. Every supported
module-specific harness tag is also applied to the preflight include, so a
state-specific run executes preflight first. Preflight records
`nd4x_supported`; the selected scenario then runs only when the controller is
ND 4.x or newer.

The supported tags for this module are:

- `nd4x_demo_merged`
- `nd4x_demo_gathered`
- `nd4x_demo_round_trip`
- `nd4x_demo_deleted`
- `nd4x_demo_special`
- `nd4x_demo_template_input_validation`

The generic `nd4x_demo_replaced`, `nd4x_demo_negative`,
`nd4x_demo_merged_fanout`, and `nd4x_demo_overridden` tags are not exposed here
because this module has no corresponding harness scenario includes.

Before live testing, create the local integration files from the provided
templates and fill in the controller, credentials, fabric, and three test
switch values. These files are local-only and must not be committed:

```bash
cp tests/integration/inventory.networking.template \
  tests/integration/inventory.networking
cp tests/integration/integration_config.yml.template \
  tests/integration/integration_config.yml
```

Run a harness scenario with `ansible-test` from the collection root. Replace
the inventory path with an absolute path to the local inventory:

```bash
ansible-test network-integration nd_manage_policy_group \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_merged \
  -vv
```

Individual harness groups can be selected with:

```bash
ansible-test network-integration nd_manage_policy_group \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_gathered \
  -vv

ansible-test network-integration nd_manage_policy_group \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_round_trip \
  -vv

ansible-test network-integration nd_manage_policy_group \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_deleted \
  -vv

ansible-test network-integration nd_manage_policy_group \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_special \
  -vv

ansible-test network-integration nd_manage_policy_group \
  --inventory /absolute/path/to/inventory.networking \
  --tags nd4x_demo_template_input_validation \
  -vv
```

To run only the unchanged legacy suite, skip the aggregate harness tag:

```bash
ansible-test network-integration nd_manage_policy_group \
  --inventory /absolute/path/to/inventory.networking \
  --skip-tags nd4x_demo \
  -vv
```

## Live testing status

Live testing on December 8–10, 2026 used rebased commit `8002f2d2`. The
MERGED, ROUND-TRIP, DELETED, and template-input validation reruns included
their local prefix-list fixture changes. MERGED and ROUND-TRIP also used the
switch-config matcher fix.
Preflight passed, confirming ND 4.x support, fabric membership for all three
test switches, and the expected snapshot scope.

```text
ok=10 changed=0 unreachable=0 failed=0 skipped=1 rescued=0 ignored=0
```

Earlier runs encountered the HTTP 207 `No Commands to execute` response tracked
in [issue #601](https://github.com/CiscoDevNet/ansible-nd/issues/601).
The reruns progressed past that response. The table records the outcomes on
the rebased branch.

### Live scenario results

All six harness suites passed their live reruns and final cleanup for the cases
supported by the current lab.

| Harness scenario | Result | Play recap |
|---|---|---|
| `nd4x_demo_merged` | Passed TC1–TC16. Final cleanup confirmed no harness-owned policy groups remained and all three switches matched their running-config baselines. | `ok=122 changed=12 unreachable=0 failed=0 skipped=22` |
| `nd4x_demo_gathered` | Passed all 11 cases and verified final cleanup on all three switches. | `ok=59 changed=2 unreachable=0 failed=0 skipped=10` |
| `nd4x_demo_round_trip` | Passed TC1–TC11, including snapshot recreation. Final cleanup confirmed no harness-owned policy groups remained and all three switches matched their running-config baselines. | `ok=98 changed=16 unreachable=0 failed=0 skipped=10` |
| `nd4x_demo_deleted` | Passed TC1–TC5, including TC4B and TC5B. Final cleanup confirmed that no harness-owned policy groups remained and fresh running-config reads matched the baselines on all three switches. | `ok=61 changed=8 unreachable=0 failed=0 skipped=12` |
| `nd4x_demo_special` | Passed TC1–TC16 with the replacement third switch. Final cleanup confirmed no harness-owned policy groups remained and all three switches matched their running-config baselines. | `ok=116 changed=17 unreachable=0 failed=0 skipped=16` |
| `nd4x_demo_template_input_validation` | December 10 rerun passed TC1–TC7 with the dedicated TC1 prefix list. Final cleanup confirmed no harness-owned policy groups remained and all three switches matched their running-config baselines. | `ok=59 changed=5 unreachable=0 failed=0 skipped=12` |

An earlier ROUND-TRIP run stopped at TC10a when Nexus Dashboard reported
switch 1 as unreachable. The December 9 rerun completed TC10, TC11, and
final cleanup.

An earlier template-input validation run passed TC1–TC7 but failed final
cleanup after the TC1 fixture caused removal of the pre-existing
`system vlan long-name` command on switch 1. The successful rerun used a
dedicated prefix list after that command was restored and the original
baseline was verified.
