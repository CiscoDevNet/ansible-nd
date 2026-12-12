#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2024, Gaspard Micol (@gmicol) <gmicol@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_rest
version_added: "1.3.0"
short_description: Allows direct access to the Cisco Nexus Dashboard REST API
description:
- Enables the management of Cisco Nexus Dashboard (ND) through direct access to the Cisco ND REST API.
author:
- Gaspard Micol (@gmicol)
options:
  method:
    description:
    - The HTTP method specifying the type of action to be performed in the request.
    - Use C(delete) for removing objects.
    - Use C(get) to retrieve or query objects.
    - Use C(post) to create new objects.
    - Use C(put) to update or replace existing objects entirely.
    - Use C(patch) to apply partial modifications to existing objects.
    type: str
    choices: [ delete, get, post, put, patch, DELETE, GET, POST, PUT, PATCH ]
    default: get
    aliases: [ action ]
  path:
    description:
    - The URI being used to execute API calls.
    type: str
    required: true
    aliases: [ uri ]
  content:
    description:
    - Sets the payload of the API request directly.
    type: raw
    aliases: [ payload ]
  file_path:
    description:
    - The file path containing the body of the HTTP request.
    type: path
    aliases: [ config_file ]
  file_key:
    description:
    - Multipart form field name for O(file_path). Defaults to C(file).
    type: str
    default: file
  file_content_type:
    description:
    - Optional MIME type for the uploaded file part. By default, the type is guessed from the file name.
    type: str
  file_ext:
    description:
    - Optional extension, with leading dot, for the uploaded file name.
    type: str
  suppress_previous:
    description:
    - When enabled the previous state of the object will not be checked if the O(method) used is PUT, PATCH or DELETE.
    - This causes the previous return value to be empty.
    type: bool
    aliases: [ no_previous, ignore_previous ]
    default: false
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- All payloads to the REST interface must be in YAML (if PyYAML package is installed) or JSON format using this module.
- HTTP 207 Multi-Status responses are accepted and their complete parsed body is returned in RV(jsondata).
- A successful task with HTTP 207 does not guarantee that every item succeeded or that asynchronous operations have completed.
- The module does not interpret individual results in HTTP 207 responses. Use endpoint-specific parsing of RV(jsondata) with C(failed_when)
  to determine failure and C(changed_when) to control change reporting. Perform follow-up requests when the endpoint requires them.
- For Cisco Nexus Dashboard REST API references, visit U(https://developer.cisco.com/docs/nexus-dashboard/latest/api-reference/)
"""

EXAMPLES = r"""
- name: Create Security Domain using POST method by providing a JSON payload
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains
    method: post
    content:
      {
        "spec": {
          "description": "Security Domain Test for nd_rest module.",
          "name": "ansible_security_domain_test"
        }
      }

- name: Create Security Domain using POST method by providing a YAML payload
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains
    method: post
    content:
      spec:
        description: "Security Domain Test for nd_rest module."
        name: "ansible_security_domain_test"

- name: Create Security Domain with POST method by providing a JSON file
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains
    method: post
    file_path: "path/to/json/file.json"

- name: Upload metadata under the inputFile field
  cisco.nd.nd_rest:
    path: /api/v1/infra/metadata/actions/upload
    method: post
    file_path: /tmp/metadata.tar.gz
    file_key: inputFile
    file_content_type: application/x-gzip
    file_ext: .gz

- name: Update Security Domain using PUT method by providing a JSON payload
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains/ansible_security_domain_test
    method: put
    content:
      {
        "spec": {
          "description": "Updated Security Domain Test for nd_rest module."
        }
      }

- name: Query Security Domain using GET method
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains/ansible_security_domain_test
    method: get
  register: query_one

- name: Query all Security Domains using GET method
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains
    method: get
  register: query_all

- name: Query all Security Domains ordered by name using GET method
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains?orderBy=spec.name
    method: get
  register: query_all_ordered_by_name

- name: Remove Security Domain using DELETE method
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /nexus/infra/api/aaa/v4/securitydomains/ansible_security_domain_test
    method: delete

- name: Create a Fabric Policy Template on NDO using POST method by providing a JSON payload
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: /mso/api/v1/templates
    method: post
    content:
      {
        "displayName": "ansible_nd_rest_fabric_policies_template",
        "fabricPolicyTemplate": {},
        "templateType": "fabricPolicy"
      }
  register: create_fabric_policies_template

- name: Update Fabric Policy Template on NDO using PATCH method by providing a JSON payload
  cisco.nd.nd_rest:
    host: nd
    username: admin
    password: SomeSecretPassword
    path: "/mso/api/v1/templates/{{ create_fabric_policies_template.current.templateId }}"
    method: patch
    content:
      [
        {
          "op": "replace",
          "path": "/fabricPolicyTemplate/template/domains",
          "value": [
            {
              "name": "ansible_nd_rest_physical_domain",
              "description": "Ansible nd_rest Physical Domain test for PATCH",
              "pool": ""
            }
          ]
        }
      ]
"""

RETURN = r"""
jsondata:
  description:
  - The complete parsed JSON response body, including individual results from HTTP 207 responses.
  - In check mode, this contains the supplied request content.
  returned: success
  type: raw
  sample:
    results:
    - status: success
      switchId: FDO123456AB
status:
  description:
  - The HTTP response status code. HTTP 207 indicates a Multi-Status response whose individual outcomes require caller validation.
  - In check mode, this may reflect a previous-state GET. It is null if no request was made.
  returned: success
  type: int
  sample: 207
"""

import json
import os

# Optional, only used for YAML validation
try:
    import yaml

    HAS_YAML = True
except Exception:
    HAS_YAML = False

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.nd import NDModule, nd_argument_spec, sanitize
from ansible_collections.cisco.nd.plugins.module_utils.constants import ND_REST_KEYS_TO_SANITIZE
from ansible.module_utils._text import to_text


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(
        path=dict(type="str", required=True, aliases=["uri"]),
        method=dict(
            type="str",
            default="get",
            choices=["delete", "get", "post", "put", "patch", "DELETE", "GET", "POST", "PUT", "PATCH"],
            aliases=["action"],
        ),
        content=dict(type="raw", aliases=["payload"]),
        file_path=dict(type="path", aliases=["config_file"]),
        file_key=dict(type="str", default="file", no_log=False),
        file_content_type=dict(type="str"),
        file_ext=dict(type="str"),
        suppress_previous=dict(type="bool", default=False, aliases=["no_previous", "ignore_previous"]),
    )

    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
    )

    content = module.params.get("content")
    path = module.params.get("path")
    file_path = module.params.get("file_path")
    file_key = module.params.get("file_key")
    file_content_type = module.params.get("file_content_type")
    file_ext = module.params.get("file_ext")
    suppress_previous = module.params.get("suppress_previous")

    nd = NDModule(module, accept_multistatus=True)

    # Report missing file
    if file_path and not os.path.isfile(file_path):
        module.fail_json(msg="Cannot find/access file '{0}'".format(file_path))

    if content and isinstance(content, str):
        try:
            if HAS_YAML:
                # Validate YAML/JSON string with PyYAML package
                content = yaml.safe_load(content)
            else:
                # Validate JSON string only with json Python package
                content = json.loads(content)
        except Exception as e:
            error_msg = (
                "Failed to parse provided YAML/JSON payload: {0}".format(to_text(e))
                if HAS_YAML
                else "Failed to parse provided JSON payload: {0}. If a YAML payload was provided, the PyYAML package is required to be installed.".format(
                    to_text(e)
                )
            )
            module.fail_json(msg=error_msg, payload=content)

    method = nd.params.get("method").upper()

    # Append previous state of the object
    # Purpose of suppress_previous:
    # The suppress_previous was introduced because querying existing objects via the GET method on the /api/config/routes endpoint is not supported.
    # To avoid the /api/config/routes GET call suppress_previous was introduced.
    # Additionally, POST and DELETE methods return None for the /api/config/routes.
    if method in ("PUT", "DELETE", "PATCH") and not suppress_previous:
        nd.existing = nd.previous = sanitize(nd.query_obj(path, ignore_not_found_error=True), ND_REST_KEYS_TO_SANITIZE)
    nd.result["previous"] = nd.previous

    # Perform request
    if module.check_mode:
        nd.result["jsondata"] = content
    else:
        upload_options = {}
        if file_content_type is not None:
            upload_options["file_content_type"] = file_content_type
        if file_ext is not None:
            upload_options["file_ext"] = file_ext
        nd.result["jsondata"] = nd.request(path, method=method, data=content, file=file_path, file_key=file_key, **upload_options)
        # Empty response bodies are valid for successful REST operations. Keep
        # current aligned with the response instead of returning the pre-write
        # object fetched above.
        nd.existing = sanitize(nd.result["jsondata"], ND_REST_KEYS_TO_SANITIZE)

    # Report changes for idempotency depending on methods
    nd.result["status"] = nd.status
    if method != "GET":
        response_body = sanitize(nd.result["jsondata"], ND_REST_KEYS_TO_SANITIZE)
        if response_body is None and not module.check_mode and 200 <= nd.status < 300:
            # A successful write can mutate ND without returning an object.
            nd.result["changed"] = True
        elif response_body != nd.previous:
            nd.result["changed"] = True

    # Report success
    nd.exit_json(**nd.result)


if __name__ == "__main__":
    main()
