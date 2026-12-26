# VRF integration test fixtures

Use a dedicated test fabric and reserve the names in each case's
`target_vrf_names` for that case. Setup removes stale VRFs with those exact
names. Once setup succeeds, the runner removes the same fixtures when the
case finishes, including after an assertion fails. Some cases reuse VRF or
VLAN IDs, so run them sequentially.

The `sanity` and `overridden` cases use `state: overridden`, which can remove
VRFs omitted from the request. The `staged` cases use the default fabric-wide
attachment scope, so they can stage detachments for omitted VRFs. Before any
of these cases runs, setup stops if it finds a VRF outside the case's fixture
list. This check is a snapshot.
Do not run other writers against the fabric during these tests.
