#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2023, Alejandro de Alda (@adealdag) <adealdag@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_instant_assurance_analysis
version_added: "0.2.0"
short_description: Manage instant online assurance analysis jobs
description:
- Manage instant online assurance analysis jobs on Cisco Nexus Dashboard Insights (NDI).
author:
- Alejandro de Alda (@adealdag)
options:
  insights_group:
    description:
    - The name of the insights group.
    - This attribute should only be set for NDI versions prior to 6.3. Later versions require this attribute to be set to default.
    type: str
    default: default
    aliases: [ fab_name, ig_name ]
  fabric:
    description:
    - Name of the fabric.
    type: str
    required: true
    aliases: [ site, site_name, fabric_name ]
  id:
    description:
    - ID for the instant assurance job to query.
    - Optional. Ignored when state is C(present), only valid with C(query)
    type: str
    aliases: [ job_id ]
  state:
    description:
    - Use C(present) for triggering an instant (on-demand) assurance analysis job.
    - Use C(query) for listing the history of instant assurance analysis jobs that are running or completed.
    type: str
    choices: [ present, query ]
    default: query
extends_documentation_fragment: cisco.nd.modules
"""

EXAMPLES = r"""
- name: Trigger instant assurance analysis job
  cisco.nd.nd_instant_assurance_analysis:
    insights_group: exampleIG
    fabric: fabricName
    state: present

- name: Get history of instant assurance analysis
  cisco.nd.nd_instant_assurance_analysis:
    insights_group: exampleIG
    fabric: fabricName
    state: query
  register: query_results
"""

RETURN = r"""
"""

import time
from ansible_collections.cisco.nd.plugins.module_utils.ndi import NDI
from ansible_collections.cisco.nd.plugins.module_utils.nd import NDModule, nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.common.secret_module import SecretAwareAnsibleModule as AnsibleModule


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(
        insights_group=dict(type="str", default="default", aliases=["fab_name", "ig_name"]),
        fabric=dict(type="str", required=True, aliases=["site", "site_name", "fabric_name"]),
        id=dict(type="str", aliases=["job_id"]),
        state=dict(type="str", default="query", choices=["query", "present"]),
    )

    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=False,
    )

    nd = NDModule(module)
    ndi = NDI(nd)

    state = nd.params.get("state")
    insights_group = nd.params.get("insights_group")
    fabric = nd.params.get("fabric")
    job_id = nd.params.get("id")

    if state == "query":
        if job_id:
            analysis_history = ndi.query_instant_assurance_analysis(insights_group, fabric, job_id)
            if len(analysis_history) == 1:
                nd.existing = analysis_history[0]
                if nd.existing.get("operSt") == "COMPLETE":
                    nd.existing["epochInfo"] = ndi.get_epoch_by_jobid(insights_group, fabric, job_id)
                else:
                    nd.existing["epochInfo"] = {}
            else:
                nd.fail_json(msg="Instant Assurance Analysis job {0} not found".format(job_id))
        else:
            analysis_history = ndi.query_instant_assurance_analysis(insights_group, fabric)
            nd.existing = analysis_history

    elif state == "present":
        trigger_path = ndi.config_ig_path + "/" + ndi.run_analysis_ig_path.format(insights_group, fabric)
        resp = nd.request(trigger_path, method="POST", prefix=ndi.prefix)

        if resp["success"] is True:
            # Added a pause to give time to NDI to create the job before querying
            time.sleep(10)
            job_id = resp["value"]["data"]["configId"]
            analysis_history = ndi.query_instant_assurance_analysis(insights_group, fabric, job_id)
            if len(analysis_history) == 1:
                nd.existing = analysis_history[0]
            else:
                nd.fail_json(msg="Instant Assurance Analysis trigger failed. Job {0} not found after creation".format(job_id))
        else:
            nd.fail_json(msg="Instant Assurance Analysis trigger failed")

    nd.exit_json()


if __name__ == "__main__":
    main()
