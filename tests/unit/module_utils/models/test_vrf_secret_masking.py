# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Shreyas Srish (@shrsr) <ssrish@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""VRF secret tagging: BGP password, recursive discovery, CLI/template containers."""

from __future__ import annotations

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import SecretStr, ValidationError
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.config_models import (
    VrfAttachmentConfigModel,
    VrfChildConfigModel,
    VrfConfigModel,
    VrfParentConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_data_models import (
    VrfDataModel,
    VxlanFabricInstance,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_attachment_models import VrfAttachmentDetailModel, VrfAttachmentModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_template_keys import is_sensitive_vrf_template_key
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_argument_specs import (
    drop_unset_vrf_template_keys,
    mark_vrf_template_config_no_log,
    vrf_parent_argument_spec,
    vrf_standalone_argument_spec,
)
from ansible_collections.cisco.nd.plugins.module_utils.utils import NO_LOG_PLACEHOLDER

CANARY = "c0de359a"
ECHO = "aabbccdd"
CHANGED = "11223344"
MASK = NO_LOG_PLACEHOLDER


def _existing(password=ECHO):
    return VrfDataModel.from_response(
        {
            "fabricName": "AK-VXLAN",
            "vrfName": "BLUE",
            "vrfType": "vxlanIbgp",
            "fabricData": {"bgpPassword": password, "bgpPasswordKeyType": "type7"},
        }
    )


def _proposed(password=None):
    fabric = {"bgpPasswordKeyType": "type7"}
    if password is not None:
        fabric["bgpPassword"] = password
    return VrfDataModel.from_config(
        {
            "fabricName": "AK-VXLAN",
            "vrfName": "BLUE",
            "vrfType": "vxlanIbgp",
            "fabricData": fabric,
        }
    )


def test_vrf_bgp_password_fields_are_tagged_and_encrypt_is_not():
    for model_cls in (VrfConfigModel, VrfChildConfigModel, VrfParentConfigModel, VxlanFabricInstance):
        assert "bgp_password" in model_cls.secret_field_keys(by_alias=False)
        assert "bgpPassword" in model_cls.secret_field_keys(by_alias=True)
        assert "bgp_passwd_encrypt" not in model_cls.secret_field_keys(by_alias=False)
        assert "bgp_password_key_type" not in model_cls.secret_field_keys(by_alias=False)


def test_vrf_argument_spec_marks_bgp_password_no_log():
    assert vrf_standalone_argument_spec()["bgp_password"]["no_log"] is True
    assert vrf_parent_argument_spec()["child_fabric_config"]["options"]["bgp_password"]["no_log"] is True


def test_playbook_config_masks_display_and_keeps_request_values():
    model = VrfConfigModel.from_config(
        {"vrf_name": "BLUE", "bgp_password": CANARY, "bgp_passwd_encrypt": "type7"},
        context={"state": "merged"},
    )
    assert model.to_config()["bgp_password"] == MASK
    assert model.to_internal_config()["bgp_password"] == CANARY
    assert model.to_payload()["bgpPassword"] == CANARY


def test_parent_child_secret_discovery_is_recursive():
    raw = {
        "vrf_name": "BLUE",
        "child_fabric_config": [{"fabric_name": "AK-VXLAN", "bgp_password": CANARY, "bgp_passwd_encrypt": "type7"}],
    }
    assert VrfParentConfigModel.collect_secret_values(raw) == {CANARY}
    parent = VrfParentConfigModel.from_config(raw, context={"state": "merged"})
    display = parent.to_config()
    assert display["child_fabric_config"][0]["bgp_password"] == MASK
    internal = parent.to_internal_config()
    assert internal["child_fabric_config"][0]["bgp_password"] == CANARY


def test_vrf_data_model_discovers_playbook_and_fabric_data_passwords():
    assert VrfDataModel.collect_secret_values({"vrf_name": "BLUE", "bgp_password": CANARY}) == {CANARY}
    assert VrfDataModel.collect_secret_values({"fabricData": {"bgpPassword": ECHO}}) == {ECHO}
    assert VrfDataModel.collect_secret_values({"child_fabric_config": [{"fabric_name": "AK-VXLAN", "bgp_password": CANARY}]}) == {CANARY}


def test_get_echoed_password_is_registered_and_omitted_from_gathered():
    existing = _existing(password=ECHO)
    assert existing.collect_model_secret_values() == {ECHO}
    gathered = existing.to_gathered_config()
    assert "bgp_password" not in gathered
    assert "bgp_passwd_encrypt" not in gathered
    assert existing._public_config_with_bgp_key_type()["bgp_passwd_encrypt"] == "type7"
    display = existing.to_config()
    fabric = display["fabric_data"]
    assert MASK in (fabric.get("bgp_password"), fabric.get("bgpPassword"))
    assert existing.to_payload()["fabricData"]["bgpPassword"] == ECHO
    assert "bgpPassword" not in existing.to_diff_dict().get("fabricData", {})


def test_get_echoed_non_string_password_is_still_registered():
    existing = _existing(password=11223344)
    assert existing.collect_model_secret_values() == {"11223344"}
    assert "bgp_password" not in existing.to_gathered_config()


def test_same_password_is_idempotent_and_new_password_is_a_change():
    existing = _existing()
    assert existing.get_diff(_proposed(ECHO), exclude_unset=True)
    assert not existing.get_diff(_proposed(CHANGED), exclude_unset=True)
    assert existing.get_diff(_proposed(None), exclude_unset=True)
    omitted = VrfDataModel.from_config({"fabricName": "AK-VXLAN", "vrfName": "BLUE", "vrfType": "vxlanIbgp"})
    assert existing.get_diff(omitted, exclude_unset=True)


CLI_CANARY = "interface loopback10\n description POC-CLI-CANARY-359"
TEMPLATE_CANARY = "POC-TMPL-CANARY-359"


def test_vrf_cli_and_template_containers_are_tagged_not_as_secrets():
    assert "freeform_config" in VrfAttachmentConfigModel.sensitive_container_keys(by_alias=False)
    assert "freeform_config" not in VrfAttachmentConfigModel.secret_field_keys(by_alias=False)
    for model_cls in (VrfConfigModel, VrfParentConfigModel, VrfDataModel):
        assert "vrf_template_config" in model_cls.sensitive_container_keys(by_alias=False)
        assert "vrf_template_config" not in model_cls.secret_field_keys(by_alias=False)
    assert "freeform_config" in VrfConfigModel.sensitive_container_keys(by_alias=False)


def test_vrf_argument_spec_marks_cli_no_log_but_not_the_template_mapping():
    assert vrf_standalone_argument_spec()["attach"]["options"]["freeform_config"]["no_log"] is True
    assert vrf_parent_argument_spec()["attach"]["options"]["freeform_config"]["no_log"] is True
    # Ansible would register every template value, and a short one such as "1" masks unrelated output.
    # no_log is declared per supplied key instead; see mark_vrf_template_config_no_log().
    assert not vrf_standalone_argument_spec()["vrf_template_config"].get("no_log")


def test_freeform_config_is_hidden_in_display_kept_for_request_and_diff():
    raw = {
        "vrf_name": "BLUE",
        "attach": [{"ip_address": "192.0.2.10", "freeform_config": CLI_CANARY}],
    }
    assert VrfConfigModel.collect_secret_values(raw) == {CLI_CANARY}
    assert VrfDataModel.collect_secret_values(raw) == {CLI_CANARY}
    model = VrfConfigModel.from_config(raw, context={"state": "merged"})
    display = model.to_config()
    assert display["attach"][0]["freeform_config"] == MASK
    assert CLI_CANARY not in str(display)
    assert model.to_internal_config()["attach"][0]["freeform_config"] == CLI_CANARY
    assert model.to_diff_dict()["attach"][0]["freeform_config"] == CLI_CANARY
    gathered = model.to_gathered_config()
    assert "freeform_config" not in gathered["attach"][0]
    same = VrfConfigModel.from_config(raw, context={"state": "merged"})
    changed = VrfConfigModel.from_config(
        {"vrf_name": "BLUE", "attach": [{"ip_address": "192.0.2.10", "freeform_config": "hostname changed"}]},
        context={"state": "merged"},
    )
    assert model.get_diff(same, exclude_unset=True)
    assert not model.get_diff(changed, exclude_unset=True)


TEMPLATE_PUBLIC = {"vrfName": "BLUE", "vrfSegmentId": "50010", "nveId": "1", "bgpPasswordKeyType": "3"}
TEMPLATE = {**TEMPLATE_PUBLIC, "bgpPassword": TEMPLATE_CANARY}


def _user_defined(template_config=None, **extra):
    data = {"fabricName": "AK-VXLAN", "vrfName": "BLUE", "vrfType": "userDefined", "vrfTemplateName": "CustomTemplate1", **extra}
    if template_config is not None:
        data["vrfTemplateConfig"] = template_config
    return VrfDataModel.from_config(data)


def test_vrf_template_config_masks_only_credential_entries_and_keeps_request_and_diff():
    raw = {"vrf_name": "BLUE", "vrf_template_name": "CustomTemplate1", "vrf_template_config": TEMPLATE}
    assert VrfConfigModel.collect_secret_values(raw) == {TEMPLATE_CANARY}
    model = VrfConfigModel.from_config(raw, context={"state": "merged"})
    assert model.to_config()["vrf_template_config"] == {**TEMPLATE_PUBLIC, "bgpPassword": MASK}
    assert TEMPLATE_CANARY not in str(model.to_config())
    assert model.to_internal_config()["vrf_template_config"] == TEMPLATE
    assert model.to_payload()["vrfTemplateConfig"] == TEMPLATE
    assert model.to_diff_dict()["vrfTemplateConfig"] == TEMPLATE
    assert model.to_gathered_config()["vrf_template_config"] == TEMPLATE_PUBLIC

    data = _user_defined(TEMPLATE)
    assert data.collect_model_secret_values() == {TEMPLATE_CANARY}
    assert data.to_config()["vrf_template_config"] == {**TEMPLATE_PUBLIC, "bgpPassword": MASK}
    assert data.to_payload()["vrfTemplateConfig"]["bgpPassword"] == TEMPLATE_CANARY
    assert data.to_gathered_config()["vrf_template_config"] == TEMPLATE_PUBLIC
    assert data.get_diff(_user_defined(dict(TEMPLATE)), exclude_unset=True)
    assert not data.get_diff(_user_defined({**TEMPLATE, "nveId": "2"}), exclude_unset=True)
    assert not data.get_diff(_user_defined({**TEMPLATE, "bgpPassword": "other"}), exclude_unset=True)


def test_registered_template_values_do_not_mask_unrelated_output():
    remove_values = pytest.importorskip("ansible.module_utils.basic").remove_values
    values = _user_defined(TEMPLATE).collect_model_secret_values() | VrfDataModel.collect_secret_values({"vrf_template_config": TEMPLATE})
    result = {"vrf_id": 50010, "vlan_id": 2310, "vrf_int_mtu": 9216, "vrf_name": "probe359_VRF", "note": TEMPLATE_CANARY}
    assert remove_values(result, values) == {**result, "note": MASK}


@pytest.mark.parametrize(
    ("key", "sensitive"),
    [
        ("vrfVlanId", False),
        ("nveId", False),
        ("maxBgpPaths", False),
        ("bgpPasswordKeyType", False),
        ("instanceValues.loopbackId", False),
        ("coreData.vrfVlanName", False),
        ("fabricData.bgpPasswordKeyType", False),
        ("fabricData.bgpPassword", True),
        ("VRF_LITE_CONN", True),
        ("bgpPassword", True),
        ("customKnob", True),
        ("VRFVLANID", True),
    ],
)
def test_vrf_template_keys_are_sensitive_unless_known_public(key, sensitive):
    assert is_sensitive_vrf_template_key(key) is sensitive
    for model_cls in (VrfConfigModel, VrfParentConfigModel, VrfDataModel):
        assert model_cls._is_sensitive_container_key(key) is sensitive  # pylint: disable=protected-access


def test_unknown_template_keys_are_masked_registered_and_omitted_from_gathered():
    template = {"vrfVlanId": "2310", "customKnob": "zz-custom-359"}
    raw = {"vrf_name": "BLUE", "vrf_template_name": "CustomTemplate1", "vrf_template_config": template}
    assert VrfConfigModel.collect_secret_values(raw) == {"zz-custom-359"}
    model = VrfConfigModel.from_config(raw, context={"state": "merged"})
    assert model.to_config()["vrf_template_config"] == {"vrfVlanId": "2310", "customKnob": MASK}
    assert model.to_payload()["vrfTemplateConfig"] == template
    assert model.to_gathered_config()["vrf_template_config"] == {"vrfVlanId": "2310"}
    data = _user_defined(template)
    assert data.collect_model_secret_values() == {"zz-custom-359"}
    assert data.to_gathered_config()["vrf_template_config"] == {"vrfVlanId": "2310"}
    replay = _user_defined(data.to_gathered_config()["vrf_template_config"])
    assert replay.prepare_for_replacement(data).vrf_template_config == template


def test_template_config_spec_declares_supplied_keys_with_no_log_on_sensitive_ones():
    spec = vrf_standalone_argument_spec()
    params = {
        "config": [
            {"vrf_name": "BLUE", "vrf_template_config": {"nveId": "1", "bgpPassword": TEMPLATE_CANARY}},
            {"vrf_name": "RED", "vrf_template_config": {"customKnob": "x"}},
            {"vrf_name": "GREEN"},
        ]
    }
    mark_vrf_template_config_no_log(spec, params)
    assert spec["vrf_template_config"] == {
        "type": "dict",
        "options": {
            "bgpPassword": {"type": "raw", "no_log": True},
            "customKnob": {"type": "raw", "no_log": True},
            "nveId": {"type": "raw", "no_log": False},
        },
    }


@pytest.mark.parametrize(
    "params",
    [None, {}, {"config": None}, {"config": "BLUE"}, {"config": ["BLUE", {"vrf_template_config": "x"}, {"vrf_template_config": None}]}],
)
def test_template_config_spec_is_unchanged_without_supplied_keys(params):
    spec = vrf_standalone_argument_spec()
    mark_vrf_template_config_no_log(spec, params)
    assert spec == vrf_standalone_argument_spec()


def test_unset_template_keys_from_other_config_items_are_dropped():
    params = {"config": [{"vrf_template_config": {"nveId": "1", "customKnob": None}}, {"vrf_template_config": None}, "BLUE"]}
    drop_unset_vrf_template_keys(params)
    assert params["config"] == [{"vrf_template_config": {"nveId": "1"}}, {"vrf_template_config": None}, "BLUE"]


def test_attachment_extra_config_is_a_sensitive_container():
    for model_cls in (VrfAttachmentModel, VrfAttachmentDetailModel):
        assert "extraConfig" in model_cls.redaction_keys()
        assert "extra_config" not in model_cls.secret_field_keys(by_alias=False)


def test_replacement_keeps_nd_template_config_when_omitted():
    candidate = _user_defined().prepare_for_replacement(_user_defined(TEMPLATE))
    assert candidate.vrf_template_config == TEMPLATE


def test_replacement_restores_nd_credential_entries_left_out_of_a_gathered_replay():
    existing = _user_defined(TEMPLATE)
    replay = _user_defined(existing.to_gathered_config()["vrf_template_config"])
    candidate = replay.prepare_for_replacement(existing)
    assert candidate.vrf_template_config == TEMPLATE
    assert existing.get_diff(candidate)
    assert replay.vrf_template_config == TEMPLATE_PUBLIC


def test_replacement_with_explicit_template_values_wins_and_empty_mapping_clears():
    existing = _user_defined(TEMPLATE)
    rotated = _user_defined({**TEMPLATE_PUBLIC, "bgpPassword": "c0ffee"}).prepare_for_replacement(existing)
    assert rotated.vrf_template_config["bgpPassword"] == "c0ffee"
    assert _user_defined({}).prepare_for_replacement(existing).vrf_template_config == {}


def test_replacement_does_not_add_template_config_to_other_vrf_types():
    existing = VrfDataModel.from_response({"fabricName": "AK-VXLAN", "vrfName": "BLUE", "vrfType": "vxlanIbgp", "vrfTemplateConfig": TEMPLATE})
    proposed = VrfDataModel.from_config({"fabricName": "AK-VXLAN", "vrfName": "BLUE", "vrfType": "vxlanIbgp"})
    assert proposed.prepare_for_replacement(existing).vrf_template_config is None


def _typed_password_models():
    return [
        VrfConfigModel.from_config({"vrf_name": "BLUE", "bgp_password": CANARY, "bgp_passwd_encrypt": "type7"}, context={"state": "merged"}),
        VrfChildConfigModel.model_validate({"fabric_name": "AK-VXLAN", "bgp_password": CANARY, "bgp_passwd_encrypt": "type7"}),
        # Parent validation keeps BGP settings under child_fabric_config, so build the instance directly to cover its serializer.
        VrfParentConfigModel.model_construct(vrf_name="BLUE", bgp_password=SecretStr(CANARY), bgp_passwd_encrypt="type7"),
        VxlanFabricInstance.model_validate({"bgpPassword": CANARY, "bgpPasswordKeyType": "type7"}),
    ]


@pytest.mark.parametrize("model", _typed_password_models(), ids=lambda model: type(model).__name__)
def test_typed_password_is_safe_in_default_dumps_and_representations(model):
    assert isinstance(model.bgp_password, SecretStr)
    for public in (
        repr(model),
        str(model),
        str(model.bgp_password),
        str(model.model_dump()),
        model.model_dump_json(),
        str(model.model_dump(context={"mode": "unknown"})),
        str(model.to_config()),
    ):
        assert CANARY not in public
    assert model.model_dump()["bgp_password"] == MASK
    assert model.model_dump(by_alias=True, context={"mode": "payload"})["bgpPassword"] == CANARY
    assert model.model_dump(context={"mode": "internal"})["bgp_password"] == CANARY
    assert model.collect_model_secret_values() == {CANARY}


def test_typed_password_still_reaches_nd_payloads_and_internal_config():
    config = VrfConfigModel.from_config({"vrf_name": "BLUE", "bgp_password": CANARY, "bgp_passwd_encrypt": "type7"}, context={"state": "merged"})
    assert config.to_payload()["bgpPassword"] == CANARY
    assert config.to_internal_config()["bgp_password"] == CANARY
    data = _existing(password=CANARY)
    assert data.to_payload()["fabricData"]["bgpPassword"] == CANARY
    assert data._fabric_bgp_password() == CANARY  # pylint: disable=protected-access


@pytest.mark.parametrize("password", ["zz12", "c0de 359", "abc", "a" * 33])
def test_hex_and_length_validation_is_preserved(password):
    with pytest.raises(ValidationError):
        VrfConfigModel.from_config({"vrf_name": "BLUE", "bgp_password": password, "bgp_passwd_encrypt": "type7"}, context={"state": "merged"})
    with pytest.raises(ValidationError):
        VrfChildConfigModel.model_validate({"fabric_name": "AK-VXLAN", "bgp_password": password, "bgp_passwd_encrypt": "type7"})


def test_free_form_fabric_data_password_is_safe_in_default_dumps_and_representations():
    data = _existing(password=CANARY)
    assert isinstance(data.fabric_data, dict)
    for public in (repr(data), str(data), str(data.model_dump()), data.model_dump_json(), str(data.model_dump(context={"mode": "unknown"}))):
        assert CANARY not in public
    assert data.fabric_data["bgpPassword"] == CANARY
