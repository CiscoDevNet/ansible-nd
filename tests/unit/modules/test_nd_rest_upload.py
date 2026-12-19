# -*- coding: utf-8 -*-
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from unittest.mock import MagicMock, patch

from ansible_collections.cisco.nd.plugins.modules import nd_rest


def test_nd_rest_forwards_custom_upload_field(tmp_path):
    upload = tmp_path / "metadata.tar.gz"
    upload.write_bytes(b"bundle")
    module = MagicMock()
    module.params = {
        "path": "/api/v1/infra/metadata/actions/upload",
        "method": "post",
        "content": None,
        "file_path": str(upload),
        "file_key": "inputFile",
        "suppress_previous": True,
    }
    module.check_mode = False
    nd = MagicMock()
    nd.params = module.params
    nd.result = {}
    nd.previous = None
    nd.status = 200
    nd.request.return_value = {"ok": True}
    with patch.object(nd_rest, "AnsibleModule", return_value=module), patch.object(nd_rest, "NDModule", return_value=nd):
        nd_rest.main()
    nd.request.assert_called_once_with(
        "/api/v1/infra/metadata/actions/upload",
        method="POST",
        data=None,
        file=str(upload),
        file_key="inputFile",
    )


def test_nd_rest_forwards_optional_upload_metadata(tmp_path):
    upload = tmp_path / "metadata.tar.gz"
    upload.write_bytes(b"bundle")
    module = MagicMock()
    module.params = {
        "path": "/upload",
        "method": "post",
        "content": None,
        "file_path": str(upload),
        "file_key": "inputFile",
        "file_content_type": "application/x-gzip",
        "file_ext": ".gz",
        "suppress_previous": True,
    }
    module.check_mode = False
    nd = MagicMock()
    nd.params = module.params
    nd.result = {}
    nd.previous = None
    nd.status = 200
    nd.request.return_value = {"ok": True}
    with patch.object(nd_rest, "AnsibleModule", return_value=module), patch.object(nd_rest, "NDModule", return_value=nd):
        nd_rest.main()
    nd.request.assert_called_once_with(
        "/upload",
        method="POST",
        data=None,
        file=str(upload),
        file_key="inputFile",
        file_content_type="application/x-gzip",
        file_ext=".gz",
    )
