# -*- coding: utf-8 -*-

# Copyright: (c) 2026, astawast <astawast@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Classify ``vrf_template_config`` keys as public or sensitive.

Kept free of pydantic so the module argument spec can use it before ``AnsibleModule`` is constructed.
"""

from __future__ import annotations

from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.rest.redaction import is_credential_key

# Parameter names of ND's VRF templates (Default_VRF_Universal and Default_VRF_Extension_Universal) whose values are not
# secrets: flat names, and the dotted names ND 4.3 uses. Any other key, including every key of a custom template and the
# VRF_LITE_CONN / MULTISITE_CONN connection blobs, is treated as sensitive.
PUBLIC_VRF_TEMPLATE_KEYS = frozenset(
    {
        "coreData.disableRtAuto",
        "coreData.evpnRouteTargetExport",
        "coreData.evpnRouteTargetImport",
        "coreData.ipv6LinkLocal",
        "coreData.maxBgpPaths",
        "coreData.maxIbgpPaths",
        "coreData.mtu",
        "coreData.routeDistinguisherId",
        "coreData.routeTargetExport",
        "coreData.routeTargetImport",
        "coreData.routingTag",
        "coreData.v6VrfRouteMap",
        "coreData.vrfDescription",
        "coreData.vrfInterfaceDescription",
        "coreData.vrfRouteMap",
        "coreData.vrfVlanName",
        "deviceSupportL3VniNoVlan",
        "dpuAffinity",
        "dsVni",
        "enableDpuSecurity",
        "fabricData.advertiseDefaultRoute",
        "fabricData.advertiseHostRoute",
        "fabricData.bgpAllowAsIn",
        "fabricData.bgpAllowAsInNum",
        "fabricData.bgpAsOverride",
        "fabricData.bgpBestPathRelax",
        "fabricData.bgpDisablePeerAsCheck",
        "fabricData.bgpLogNeighborChange",
        "fabricData.bgpPasswordKeyType",
        "fabricData.bgpSoftReconfigAlways",
        "fabricData.configureStaticDefaultRoute",
        "fabricData.enableVrfVpnRouteLeaking",
        "fabricData.l3VniWithoutVlan",
        "fabricData.netflow",
        "fabricData.netflowMonitor",
        "fabricData.trmData.ipv4Trm",
        "fabricData.trmData.ipv6Trm",
        "fabricData.trmData.l3VniMulticastGroup",
        "fabricData.trmData.loopbackNumber",
        "fabricData.trmData.mvpnInterAs",
        "fabricData.trmData.mvpnRouteTargetExport",
        "fabricData.trmData.mvpnRouteTargetImport",
        "fabricData.trmData.trmOnBgw",
        "fabricData.trmData.v4MulticastGroup",
        "fabricData.trmData.v4RpAbsent",
        "fabricData.trmData.v4RpAddress",
        "fabricData.trmData.v4RpExternal",
        "fabricData.trmData.v6MulticastGroup",
        "fabricData.trmData.v6RpAbsent",
        "fabricData.trmData.v6RpAddress",
        "fabricData.trmData.v6RpExternal",
        "instanceValues.enableVrfVpnRouteLeaking",
        "instanceValues.evpnRouteTargetExport",
        "instanceValues.evpnRouteTargetImport",
        "overlayMode",
        "platformType",
        "routingLoopbackId",
        "vrfRd",
        "ENABLE_NETFLOW",
        "L3VniMcastGroup",
        "NETFLOW_MONITOR",
        "advertiseDefaultRouteFlag",
        "advertiseHostRouteFlag",
        "asn",
        "bgpAllowAsIn",
        "bgpAllowAsInNum",
        "bgpAsOverride",
        "bgpDisablePeerAsCheck",
        "bgpLogNeighborChange",
        "bgpPasswordKeyType",
        "bgpSoftReconfigAlways",
        "configureStaticDefaultRouteFlag",
        "disableRtAuto",
        "enableBgpBestPathEcmp",
        "enableL3VniNoVlan",
        "enableVrfVpnRouteLeaking",
        "instanceValues.loopbackId",
        "instanceValues.loopbackIpv4Address",
        "instanceValues.loopbackIpv6Address",
        "instanceValues.routeTargetExport",
        "instanceValues.routeTargetImport",
        "ipv6LinkLocalFlag",
        "isRPAbsent",
        "isRPExternal",
        "isV6RPAbsent",
        "isV6RPExternal",
        "loopbackNumber",
        "maxBgpPaths",
        "maxIbgpPaths",
        "mtu",
        "multicastGroup",
        "mvpnInterAs",
        "nveId",
        "routeTargetExport",
        "routeTargetExportEvpn",
        "routeTargetExportMvpn",
        "routeTargetImport",
        "routeTargetImportEvpn",
        "routeTargetImportMvpn",
        "rpAddress",
        "tag",
        "trmBGWMSiteEnabled",
        "trmEnabled",
        "trmV6Enabled",
        "v6VrfRouteMap",
        "vlanId",
        "vrfDescription",
        "vrfId",
        "vrfIntfDescription",
        "vrfName",
        "vrfRouteMap",
        "vrfSegmentId",
        "vrfType",
        "vrfVlanId",
        "vrfVlanName",
    }
)


def is_sensitive_vrf_template_key(key: Any) -> bool:
    """True unless ``key`` is a known public VRF template parameter that does not name a credential."""
    return is_credential_key(key) or str(key) not in PUBLIC_VRF_TEMPLATE_KEYS
