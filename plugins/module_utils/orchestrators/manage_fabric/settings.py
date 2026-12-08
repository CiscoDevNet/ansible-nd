# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from time import sleep
from typing import ClassVar

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import PrivateAttr, ValidationError, require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics import EpManageFabricsGet, EpManageFabricsPut
from ansible_collections.cisco.nd.plugins.module_utils.enums import OperationType
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.settings import (
    FabricExternalStreamingSettingsBlock,
    FabricSettingsBlock,
    FabricTelemetrySettingsBlock,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.settings_write_contract import (
    build_preserved_fabric_payload,
    project_current_settings_block,
    validate_fabric_settings_scope,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_argument_specs import nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base import NDBaseOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import SensitiveRequestLoggingError


class FabricSettingsOrchestrator(NDBaseOrchestrator[FabricSettingsBlock]):
    """Read one fabric and reconcile a settings block through its update endpoint."""

    model_class: ClassVar[type[FabricSettingsBlock]] = FabricSettingsBlock
    settings_key: ClassVar[str]
    query_one_endpoint: type = EpManageFabricsGet
    update_endpoint: type = EpManageFabricsPut
    # The generic state machine requires these declarations. Both methods
    # below reject these operations without calling an endpoint.
    query_all_endpoint: type = EpManageFabricsGet
    create_endpoint: type = EpManageFabricsPut
    delete_endpoint: type = EpManageFabricsPut

    _current_fabric: dict = PrivateAttr(default_factory=dict)
    _product_version: str = PrivateAttr(default="")
    _write_payload: dict | None = PrivateAttr(default=None)

    def _fabric_request(self, endpoint, operation: OperationType, data: dict | None = None):
        endpoint.set_identifiers(self.rest_send.params["fabric_name"])
        self.rest_send.sender.sensitive_payload = True
        try:
            return self._request(path=endpoint.path, verb=endpoint.verb, operation_type=operation, data=data)
        except SensitiveRequestLoggingError:
            raise
        except Exception:
            # A controller or transport error can echo the full fabric body.
            status = self.rest_send.return_code
            status_text = f" (HTTP {status})" if isinstance(status, int) and status >= 100 else ""
            raise RuntimeError(f"Fabric {endpoint.verb.value} failed{status_text}") from None

    def _read_fabric(self) -> dict:
        current = self._fabric_request(self.query_one_endpoint(), OperationType.QUERY)
        if not isinstance(current, dict) or current.get("name") != self.rest_send.params["fabric_name"]:
            raise ValueError("The controller did not return the exact requested fabric")
        return current

    def _settings_record(self, current: dict) -> dict:
        _release, family = validate_fabric_settings_scope(current, self._product_version)
        block = project_current_settings_block(current, self._product_version, self.settings_key)
        return {"name": current["name"], "fabric_type": family, "settings": self.model_class.owned_settings(block)}

    def query_all(self, **kwargs) -> list[dict]:
        current = self._read_fabric()
        self._product_version = self.rest_send.controller_product_version or ""
        self._current_fabric = current
        return [self._settings_record(current)]

    def prepare_mutations(self, *, existing: NDConfigCollection, proposed: NDConfigCollection, check_mode: bool) -> None:
        self._write_payload = None
        requested = next(iter(proposed))
        baseline = existing.get(requested.get_identifier_value())
        target = requested.prepare_for_replacement(baseline)
        if baseline.get_diff(target):
            return

        payload = build_preserved_fabric_payload(self._current_fabric, self._product_version)
        block = self.model_class.replace_owned_settings(payload.get(self.settings_key) or {}, target.settings)
        if self.settings_key == "telemetrySettings" and "flowCollection" in block:
            if "flowCollection" not in (payload.get(self.settings_key) or {}):
                block["flowCollection"].setdefault("flowCollectionModes", {})
        payload[self.settings_key] = block
        flow = (payload.get("telemetrySettings") or {}).get("flowCollection")
        if isinstance(flow, dict) and not {"trafficAnalytics", "flowCollectionModes"} <= flow.keys():
            raise ValueError("Cannot preserve telemetrySettings.flowCollection because required values are missing")
        if build_preserved_fabric_payload(payload, self._product_version) != payload:
            raise ValueError("The requested settings contain fields that the fabric PUT cannot accept")
        self._write_payload = payload

    def preflight_create(self, model_instances) -> None:
        if model_instances:
            raise ValueError("The fabric must exist before configuring its settings")

    def create(self, model_instance, **kwargs):
        raise ValueError("The fabric must exist before configuring its settings")

    def update(self, model_instance, **kwargs):
        if self._write_payload is None:
            raise ValueError("The complete writable fabric request was not prepared")
        return self._fabric_request(self.update_endpoint(), OperationType.UPDATE, self._write_payload)

    def verify_update(self, requested: FabricSettingsBlock) -> FabricSettingsBlock:
        """Confirm the scoped change and preservation with a bounded fresh read."""
        if self._write_payload is None:
            raise ValueError("The complete writable fabric request was not prepared")
        protected = {key: value for key, value in self._write_payload.items() if key != self.settings_key}
        for delay in (0, 1, 2):
            if delay:
                sleep(delay)
            current = self._read_fabric()
            actual = build_preserved_fabric_payload(current, self._product_version)
            if {key: value for key, value in actual.items() if key != self.settings_key} != protected:
                raise ValueError("A fresh GET after the accepted fabric PUT showed a change outside the requested settings block")
            observed = self.model_class.from_response(self._settings_record(current))
            if observed.get_diff(requested.prepare_for_replacement(observed)):
                return observed
        raise ValueError("ND accepted the fabric PUT, but fresh GETs did not confirm the requested settings")

    def delete(self, model_instance, **kwargs):
        raise ValueError("Deleting the fabric is outside the scope of this module")


class TelemetrySettingsOrchestrator(FabricSettingsOrchestrator):
    model_class = FabricTelemetrySettingsBlock
    settings_key = "telemetrySettings"


class ExternalStreamingSettingsOrchestrator(FabricSettingsOrchestrator):
    model_class = FabricExternalStreamingSettingsBlock
    settings_key = "externalStreamingSettings"


_ORCHESTRATORS = {
    "telemetrySettings": TelemetrySettingsOrchestrator,
    "externalStreamingSettings": ExternalStreamingSettingsOrchestrator,
}


def run_fabric_settings_module(settings_key: str, module_type: type[AnsibleModule]) -> None:
    orchestrator = _ORCHESTRATORS[settings_key]
    model = orchestrator.model_class
    argument_spec = nd_argument_spec()
    argument_spec.pop("output_level")
    argument_spec.update(model.get_argument_spec())
    module = module_type(
        argument_spec=argument_spec,
        required_if=[("state", state, ["settings"]) for state in ("merged", "replaced")],
        supports_check_mode=True,
    )
    require_pydantic(module)
    state = module.params["state"]
    supplied = module.params["settings"]
    if supplied is not None and state in {"deleted", "gathered"}:
        module.fail_json(msg=f"Omit settings when state is {state}")

    module.params["_sensitive_fabric_settings"] = True
    write_accepted = False
    try:
        fabric_name = module.params["fabric_name"]
        if not fabric_name.strip():
            raise ValueError("fabric_name must be a non-empty name")
        config = []
        if state != "gathered":
            config = [{"fabric_name": fabric_name, "settings": model.input_settings(supplied or {}), "intent": state}]
            # All writable states reconcile the settings of the same fabric.
            # Use the state machine's update path even for a settings reset.
            module.params["state"] = "replaced"
        machine = NDStateMachine(module=module, model_orchestrator=orchestrator, config=config)
        machine.manage_state()
        before = machine.before.get(fabric_name)
        after = machine.existing.get(fabric_name)
        if state == "gathered":
            result = {"changed": False, "gathered": model.owned_settings(before.settings, ansible_names=True)}
        else:
            changed = not before.get_diff(after)
            if changed and not module.check_mode:
                write_accepted = True
                after = machine.model_orchestrator.verify_update(next(iter(machine.proposed)))
            result = {
                "changed": changed,
                "before": model.owned_settings(before.settings, ansible_names=True),
                "after": model.owned_settings(after.settings, ansible_names=True),
            }
    except ValidationError as exc:
        details = set()
        for error in exc.errors(include_input=False):
            detail = ".".join(map(str, error["loc"]))
            if error["type"] == "literal_error" and (expected := error.get("ctx", {}).get("expected")):
                detail += f" (expected {expected})"
            elif error["type"] == "int_type":
                detail += " (expected an integer)"
            details.add(detail)
        error_message = f"Invalid fabric settings at {', '.join(sorted(details))}"
    except Exception as exc:
        error_message = str(exc)
    else:
        error_message = None
    finally:
        module.params["state"] = state
        del module.params["_sensitive_fabric_settings"]
    if error_message is not None:
        module.fail_json(msg=error_message, changed=write_accepted)
    module.exit_json(**result)
