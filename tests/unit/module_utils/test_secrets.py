# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for common secret collection and masking helpers."""

from __future__ import annotations

import base64
import json

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import BaseModel
from ansible_collections.cisco.nd.plugins.module_utils.common.secrets import (
    LOG_SECRET_FIELDS,
    _mask_values,
    _walk_freeform,
    _walk_ntp_keys,
    _wire_name,
    collect_log_secret_values,
    collect_sensitive_values,
    mask_log_error,
    mask_log_fields,
    mask_sensitive_fields,
)


def test_wire_name_converts_snake_case_to_camel_case():
    assert _wire_name("default_vrf_ebgp_neighbor_password") == "defaultVrfEbgpNeighborPassword"


def test_mask_sensitive_fields_handles_nested_data_and_serialized_json_without_mutating_input():
    data = {
        "items": [{"password": "short", "secret": "!2SW#@$12", "other": "visible"}, {"password": None}],
        "template": json.dumps({"nested": [{"password": 12345678}]}),
    }
    original = json.loads(json.dumps(data))
    result = mask_sensitive_fields(data, ["password", "secret"], "########")
    assert result["items"] == [{"password": "########", "secret": "########", "other": "visible"}, {"password": None}]
    assert json.loads(result["template"]) == {"nested": [{"password": "########"}]}
    assert data == original


def test_mask_sensitive_fields_leaves_non_json_strings_untouched_and_rejects_empty_mask():
    assert mask_sensitive_fields({"message": "{not json", "password": ""}, ["password"]) == {
        "message": "{not json",
        "password": "********",
    }
    with pytest.raises(ValueError, match="non-empty"):
        mask_sensitive_fields({}, ["password"], "")


def test_mask_sensitive_fields_accepts_pydantic_models_without_mutating_them():
    class Credentials(BaseModel):
        password: str
        name: str

    model = Credentials(password="secret", name="vrf")
    assert mask_sensitive_fields(model, ["password"]) == {"password": "********", "name": "vrf"}
    assert model.password == "secret"


def test_collect_sensitive_values_finds_nested_serialized_and_inline_values():
    data = {
        "items": [{"password": "knownSecret"}, {"secret": 1234}, {"password": True}, {"password": ""}],
        "response": json.dumps({"nested": {"password": "serializedSecret"}}),
        "message": """response {'PASSWORD': 'inlineSecret', 'name': 'leaf'}""",
    }
    assert collect_sensitive_values(data, ["password", "secret"]) == {
        "knownSecret",
        "1234",
        "serializedSecret",
        "inlineSecret",
    }


def test_collect_sensitive_values_accepts_pydantic_models():
    class Credentials(BaseModel):
        password: str

    assert collect_sensitive_values(Credentials(password="modelSecret"), ["password"]) == {"modelSecret"}


@pytest.mark.parametrize(
    ("field", "alias"),
    [
        ("password", "password"),
        ("discovery_password", "discoveryPassword"),
        ("switch_password", "switchPassword"),
        ("bgp_password", "bgpPassword"),
        ("md5_authentication_key", "md5AuthenticationKey"),
        ("ospf_authentication_key", "ospfAuthenticationKey"),
        ("bgp_authentication_key", "bgpAuthenticationKey"),
        ("bfd_authentication_key", "bfdAuthenticationKey"),
        ("pim_hello_authentication_key", "pimHelloAuthenticationKey"),
        ("isis_authentication_key", "isisAuthenticationKey"),
        ("macsec_key_string", "macsecKeyString"),
        ("macsec_fallback_key_string", "macsecFallbackKeyString"),
        ("vrf_lite_macsec_key_string", "vrfLiteMacsecKeyString"),
        ("vrf_lite_macsec_fallback_key_string", "vrfLiteMacsecFallbackKeyString"),
        ("user_password", "password"),
        ("auth_key", "authKey"),
        ("ebgp_password", "ebgpPassword"),
        ("default_vrf_ebgp_neighbor_password", "defaultVrfEbgpNeighborPassword"),
    ],
)
def test_shared_masking_covers_nd_secret_field_names_and_aliases(field, alias):
    data = {"actual": {field: "actualSecret"}, "alias": {alias: "aliasSecret"}}
    assert mask_log_fields(data) == {"actual": {field: "********"}, "alias": {alias: "********"}}
    assert data == {"actual": {field: "actualSecret"}, "alias": {alias: "aliasSecret"}}


def test_shared_masking_covers_existing_secret_fields_and_aliases():
    fields = [
        "password",
        "discoveryPassword",
        "md5AuthenticationKey",
        "ospf_authentication_key",
        "bgpAuthenticationKey",
        "bfdAuthenticationKey",
        "pimHelloAuthenticationKey",
        "isisAuthenticationKey",
        "macsecKeyString",
        "macsecFallbackKeyString",
        "vrfLiteMacsecKeyString",
        "vrfLiteMacsecFallbackKeyString",
        "multisiteInterConnectBgpKey",
        "cloudSecKey",
        "user_password",
        "userPassword",
        "authKey",
        "ebgpPassword",
        "defaultVrfEbgpNeighborPassword",
        "macsecPrimaryKeyString",
        "secret",
        "bgpPasswdEncryptSecret",
        "sitePassword",
        "proxyPassword",
        "loginPassword",
        "encryptionKey",
        "ntpKey",
    ]
    for field in fields:
        data = {"nested": [{field: "knownSecret", "keyType": "type6"}]}
        assert mask_log_fields(data) == {"nested": [{field: "********", "keyType": "type6"}]}
        assert data["nested"][0][field] == "knownSecret"


def test_freeform_masking_recognizes_cli_secrets_and_keeps_other_content():
    cli = (
        "interface Ethernet1/1\n description password rotation\n username alice password 7 mypass\n"
        " snmp-server community private group network-operator\n feature bgp"
    )
    payload = {"templateInputs": {"CONFIG": cli, "PASSWORD": "different"}, "extraConfigLeaf": "key-string 6 mykey"}
    masked = mask_log_fields(payload)
    assert masked["templateInputs"]["CONFIG"] == (
        "interface Ethernet1/1\n description password rotation\n username alice password 7 ********\n"
        " snmp-server community ******** group network-operator\n feature bgp"
    )
    assert masked["templateInputs"]["PASSWORD"] == "********"
    assert masked["extraConfigLeaf"] == "key-string 6 ********"
    assert payload["extraConfigLeaf"] == "key-string 6 mykey"


def test_walk_freeform_only_masks_cli_secrets_in_freeform_fields_and_collects_values():
    values = set()
    data = {"template_inputs": "username alice password 7 cliSecret", "message": "password visible"}
    result = _walk_freeform(data, values=values)
    assert result == {"template_inputs": "username alice password 7 ********", "message": "password visible"}
    assert values == {"cliSecret"}


def test_walk_freeform_masks_cli_secrets_in_serialized_json():
    value = json.dumps({"extraConfigLeaf": "key-string 6 serializedCliSecret"})
    assert json.loads(_walk_freeform(value)) == {"extraConfigLeaf": "key-string 6 ********"}


def test_ntp_api_key_is_masked_in_context_and_not_mutated():
    payload = {
        "clusterConfig": {"ntpConfig": {"keys": [{"id": 1, "key": "controller-ntp-secret"}, {"id": 2, "key": None}]}},
        "other": {"key": "visible-identifier"},
        "message": "NTP key controller-ntp-secret rejected",
    }
    result = mask_log_fields(payload)
    assert result["clusterConfig"]["ntpConfig"]["keys"] == [{"id": 1, "key": "********"}, {"id": 2, "key": None}]
    assert result["other"]["key"] == "visible-identifier"
    assert result["message"] == "NTP key ******** rejected"
    assert payload["clusterConfig"]["ntpConfig"]["keys"][0]["key"] == "controller-ntp-secret"


def test_walk_ntp_keys_masks_only_keys_in_ntp_context_and_collects_values():
    values = set()
    data = {"ntp_config": {"keys": [{"key": "ntpSecret"}, {"key": None}]}, "other": {"key": "visible"}}
    assert _walk_ntp_keys(data, values=values) == {
        "ntp_config": {"keys": [{"key": "********"}, {"key": None}]},
        "other": {"key": "visible"},
    }
    assert values == {"ntpSecret"}


def test_ntp_api_key_in_serialized_json_is_masked():
    payload = {"response": json.dumps({"ntpConfig": {"keys": [{"key": "serialized-secret"}]}})}
    assert json.loads(mask_log_fields(payload)["response"]) == {"ntpConfig": {"keys": [{"key": "********"}]}}


def test_collect_log_secret_values_includes_registered_cli_ntp_and_encoded_secrets():
    site_password = "site-secret"
    member_password = "member-secret"
    data = {
        "discoveryPassword": "registeredSecret",
        "templateInputs": {"CONFIG": "username alice password 7 cliSecret"},
        "ntpConfig": {"keys": [{"key": "ntpSecret"}]},
        "site_password": site_password,
        "clusters": [{"password": member_password}],
    }
    assert collect_log_secret_values(data) == {
        "registeredSecret",
        "cliSecret",
        "ntpSecret",
        site_password,
        member_password,
        base64.b64encode(site_password.encode()).decode(),
        base64.b64encode(member_password.encode()).decode(),
    }
    assert LOG_SECRET_FIELDS.issuperset({"discovery_password", "discoveryPassword", "switchPassword"})


def test_encoded_site_and_federation_passwords_are_masked_in_messages():
    site_password = "site-secret"
    member_password = "member-secret"
    source = {"site_password": site_password, "clusters": [{"password": member_password}]}
    encoded_site = base64.b64encode(site_password.encode()).decode()
    encoded_member = base64.b64encode(member_password.encode()).decode()
    assert mask_log_fields(f"credentials {encoded_site} {encoded_member}", source) == "credentials ******** ********"
    assert source["clusters"][0]["password"] == member_password


def test_mask_values_redacts_inline_fields_and_known_values():
    message = """response {'password': 'embeddedSecret', 'name': 'leaf'}; failed for embeddedSecret"""
    assert _mask_values(message, {"embeddedSecret"}) == (
        """response {'password': "********", 'name': 'leaf'}; failed for ********"""
    )


def test_mask_preformatted_structures_and_repeated_values():
    message = """response {'password': 'embedded-secret', 'name': 'leaf'}; failed for embedded-secret"""
    assert mask_log_fields(message) == """response {'password': "********", 'name': 'leaf'}; failed for ********"""


def test_mask_log_error_redacts_values_from_associated_data():
    assert mask_log_error("request failed for controllerSecret", {"password": "controllerSecret"}) == "request failed for ********"


@pytest.mark.parametrize(
    "field",
    [
        "peer1_port_channel_configuration",
        "peer1PortChannelConfiguration",
        "peer2_port_channel_configuration",
        "peer2PortChannelConfiguration",
        "switch_domain_config",
        "switchDomainConfig",
        "peer_switch_domain_config",
        "peerSwitchDomainConfig",
        "switch_po_config",
        "switchPoConfig",
        "peer_switch_po_config",
        "peerSwitchPoConfig",
    ],
)
def test_vpc_cli_fields_mask_secrets_without_mutating_input(field):
    cli = "description uplink\nusername alice password 7 vpcSecret"
    payload = {field: cli}
    assert mask_log_fields(payload) == {field: "description uplink\nusername alice password 7 ********"}
    assert payload[field] == cli
