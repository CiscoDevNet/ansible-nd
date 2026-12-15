# Copyright: (c) 2026, Cisco Systems, Inc.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

import json

import pytest
from ansible.module_utils import basic as ansible_basic
from ansible_collections.cisco.nd.plugins.modules import nd_rest, nd_setup


@pytest.mark.parametrize("fail", [False, True])
def test_rest_masks_registered_results_without_changing_request(monkeypatch, capsys, fail):
    content = {"password": "request-secret", "name": "leaf"}
    response = {"secret": "controller-secret", "name": "leaf"}
    requests = []

    class FakeND:
        def __init__(self, module, **kwargs):
            self.module = module
            self.params = module.params
            self.result = {}
            self.previous = None
            self.status = 200

        def request(self, path, method, data=None, file=None):
            requests.append(data)
            if fail:
                self.module.fail_json(msg="Request failed for request-secret", response=response)
            return response

        def exit_json(self, **kwargs):
            self.module.exit_json(**kwargs)

    args = {"path": "/test", "method": "post", "content": content}
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
    monkeypatch.setattr(nd_rest, "NDModule", FakeND)

    with pytest.raises(SystemExit):
        nd_rest.main()

    result = json.loads(capsys.readouterr().out)
    if fail:
        assert result["msg"] == "Request failed for ********"
        assert result["response"]["secret"] == "********"
    else:
        assert result["jsondata"] == {"secret": "********", "name": "leaf"}
    assert requests == [content]
    assert response["secret"] == "controller-secret"


def test_setup_query_masks_controller_ntp_key(monkeypatch, capsys):
    response = {"ntpConfig": {"keys": [{"id": 1, "key": "returned-ntp-secret"}]}, "name": "cluster"}

    class FakeND:
        def __init__(self, module):
            self.module = module
            self.params = module.params

        def request(self, path, method):
            return response

        def exit_json(self):
            self.module.exit_json(current=self.existing)

    monkeypatch.setattr(ansible_basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": {"state": "query"}}).encode())
    monkeypatch.setattr(nd_setup, "NDModule", FakeND)

    with pytest.raises(SystemExit):
        nd_setup.main()

    result = json.loads(capsys.readouterr().out)
    assert result["current"]["ntpConfig"]["keys"] == [{"id": 1, "key": "********"}]
    assert result["current"]["name"] == "cluster"
    assert response["ntpConfig"]["keys"][0]["key"] == "returned-ntp-secret"
