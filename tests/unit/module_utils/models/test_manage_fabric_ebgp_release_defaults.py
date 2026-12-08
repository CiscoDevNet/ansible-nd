# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Release-gated eBGP defaults and gathered replay contracts."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from ansible.module_utils.common.arg_spec import ModuleArgumentSpecValidator

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import ValidationError
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_ai_ebgp_vxlan import FabricAiEbgpVxlanModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_ebgp_vxlan import FabricEbgpModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric_ai_ebgp_vxlan import ManageAiEbgpVxlanFabricOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric_ebgp_vxlan import ManageEbgpFabricOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend

FAMILIES = (
    pytest.param(FabricEbgpModel, ManageEbgpFabricOrchestrator, id="ebgp"),
    pytest.param(FabricAiEbgpVxlanModel, ManageAiEbgpVxlanFabricOrchestrator, id="ai-ebgp"),
)
DEFAULTS = {
    "ai_load_sharing_opcode": False,
    "ai_load_sharing_packet_sequence_number": False,
    "ai_load_sharing_queuepair": False,
    "allow_smart_switch_ha": False,
    "auto_smart_switch_vpc_pair_ha": False,
    "bfd_min_rx_interval": 50,
    "bfd_multiplier": 3,
    "bfd_pim": False,
    "bfd_tx_interval": 50,
    "bgp_allow_as_in": True,
    "dlb_all_interfaces": True,
    "enable_secure_default_vrf": False,
    "hypershield_ha_peer_link_subnet": "10.12.0.0/22",
    "hypershield_ha_peer_link_subnet_granularity": "/30",
    "hypershield_ha_source_intf": "loopback1023",
    "hypershield_ha_source_subnet": "10.11.0.0/23",
    "hypershield_ha_vlan": 3601,
    "ntp_auth_algorithm": "aes128cmac",
    "ntp_auth_enable": False,
    "ntp_auth_key_id": 1,
    "ntp_auth_key_type": "7",
    "per_vrf_unique_loopback_auto_provision": False,
    "per_vrf_unique_loopback_auto_provision_v6": False,
    "per_vrf_unique_loopback_ip_range": "10.6.0.0/22",
    "per_vrf_unique_loopback_ipv6_range": "fd00::a06:0/112",
    "pim_auth_use_keychain": False,
    "use_hypershield_source_loopback_for_ha": False,
}


def _orchestrator(orchestrator, version, *, state="merged"):
    rest = RestSend({"check_mode": False, "state": state})
    rest.controller_product_version = version
    return orchestrator(rest_send=rest)


@pytest.mark.parametrize(("model_class", "orchestrator"), FAMILIES)
@pytest.mark.parametrize("version", ("4.2.1", "4.2(1)", "4.3.1", "4.4.1"))
def test_ebgp_omitted_release_defaults_are_filtered_only_on_older_controllers(model_class, orchestrator, version):
    """Every declared newer default uses existing product-version filtering without argspec injection."""
    model = model_class.from_config({"fabric_name": "ebgp_defaults", "management": {"bgp_asn": "65001"}})
    _orchestrator(orchestrator, version).preflight([model])
    payload = model.to_payload()["management"]
    spec = model_class.get_argument_spec()["config"]["options"]["management"]["options"]
    for field, expected in DEFAULTS.items():
        alias = type(model.management).model_fields[field].alias
        assert field not in model.management.model_fields_set
        assert "default" not in spec[field]
        if version.startswith("4.2"):
            assert alias not in payload
        else:
            assert payload[alias] == expected


@pytest.mark.parametrize(("model_class", "orchestrator"), FAMILIES)
@pytest.mark.parametrize(("field", "value"), DEFAULTS.items())
def test_ebgp_supplied_newer_values_including_false_defaults_are_rejected_on_4_2(model_class, orchestrator, field, value):
    """Explicit default-equal values remain supplied input and cannot evade their release gate."""
    model = model_class.from_config({"fabric_name": "ebgp_defaults", "management": {"bgp_asn": "65001", field: value}})
    with pytest.raises(RuntimeError, match=rf"management\.{field}.*requires ND 4\.3\.1"):
        _orchestrator(orchestrator, "4.2.1").preflight([model])


@pytest.mark.parametrize(("model_class", "orchestrator"), FAMILIES)
@pytest.mark.parametrize("state", ("merged", "replaced"))
def test_ebgp_gathered_bfd_pim_survives_create_replay(model_class, orchestrator, state):
    """
    # Summary

    Replay the observed BFD for PIM setting into a new ND 4.3.1 fabric.

    ## Test

    - The result and public gathered config contain the observed value.
    - Ansible argument validation and the create request preserve the value.

    ## Classes and Methods

    - FabricBaseModel.to_gathered_config()
    - NDBaseOrchestrator.create()
    """
    response = {"name": "ebgp_source", "management": {"type": orchestrator.fabric_inventory_management_type, "bgpAsn": "65001", "bfdPim": True}}
    observed = model_class.from_response(response)
    assert observed.to_config()["management"]["bfd_pim"] is True
    gathered = observed.to_gathered_config()
    assert gathered["management"]["bfd_pim"] is True
    gathered["fabric_name"] = "ebgp_copy"

    validated = ModuleArgumentSpecValidator(model_class.get_argument_spec()).validate({"state": state, "config": [gathered]})
    assert validated.error_messages == []
    proposed = model_class.from_config(validated.validated_parameters["config"][0])
    instance = _orchestrator(orchestrator, "4.3.1", state=state)
    instance.preflight([proposed])
    with patch.object(orchestrator, "_request") as request:
        instance.create(proposed)

    request.assert_called_once()
    payload = request.call_args.kwargs["data"]
    assert payload["name"] == "ebgp_copy"
    assert payload["management"]["bfdPim"] is True


@pytest.mark.parametrize(("model_class", "orchestrator"), FAMILIES)
def test_ebgp_bfd_pim_replacement_preserves_omission_and_honors_false(model_class, orchestrator):
    """
    # Summary

    Preserve the existing BFD for PIM exact-state omission policy.

    ## Test

    - Omitting the setting preserves the observed value without a diff.
    - Explicit false changes the value on ND 4.3.1.

    ## Classes and Methods

    - NDBaseModel.prepare_for_replacement()
    - NDBaseModel.get_diff()
    """
    config = {"fabric_name": "ebgp_source", "management": {"bgp_asn": "65001"}}
    existing_config = {**config, "management": {**config["management"], "bfd_pim": True}}
    existing = model_class.from_response(model_class.from_config(existing_config).to_payload())

    omitted = model_class.from_config(config)
    explicit = model_class.from_config({**config, "management": {**config["management"], "bfd_pim": False}})
    _orchestrator(orchestrator, "4.3.1", state="replaced").preflight([omitted, explicit])

    preserved = omitted.prepare_for_replacement(existing)
    assert preserved.to_payload()["management"]["bfdPim"] is True
    assert existing.get_diff(preserved, exclude_unset=False)
    changed = explicit.prepare_for_replacement(existing)
    assert changed.to_payload()["management"]["bfdPim"] is False
    assert not existing.get_diff(changed, exclude_unset=False)


@pytest.mark.parametrize(("model_class", "orchestrator"), FAMILIES)
def test_ebgp_explicit_empty_newer_collection_is_gated_by_presence(model_class, orchestrator):
    """An empty but supplied keychain collection is still newer-release input."""
    model = model_class.from_config({"fabric_name": "ebgp_defaults", "management": {"bgp_asn": "65001", "pim_keys": []}})
    with pytest.raises(RuntimeError, match=r"management\.pim_keys.*requires ND 4\.3\.1"):
        _orchestrator(orchestrator, "4.2.1").preflight([model])


@pytest.mark.parametrize(("model_class", "orchestrator"), FAMILIES)
def test_unique_ipv6_loopback_pool_rejects_bare_address(model_class, orchestrator):
    config = {"fabric_name": "ebgp_defaults", "management": {"bgp_asn": "65001", "per_vrf_unique_loopback_ipv6_range": "fd00::a46:0"}}
    with pytest.raises(ValidationError, match="explicit IPv6 prefix length"):
        model_class.from_config(config)


@pytest.mark.parametrize(("model_class", "orchestrator"), FAMILIES)
def test_unique_ipv6_loopback_pool_preserves_explicit_prefix_on_4_3(model_class, orchestrator):
    value = "fd00::a46:0/112"
    config = {"fabric_name": "ebgp_defaults", "management": {"bgp_asn": "65001", "per_vrf_unique_loopback_ipv6_range": value}}
    model = model_class.from_config(config)
    _orchestrator(orchestrator, "4.3.1").preflight([model])
    payload = model.to_payload()
    assert payload["management"]["perVrfUniqueLoopbackIpv6Range"] == value
    observed = model_class.from_response(payload)
    assert observed.get_diff(model, exclude_unset=True)
