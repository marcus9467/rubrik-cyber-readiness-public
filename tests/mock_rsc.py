"""Tiny fake RSC for parity-testing the Python and PowerShell collectors.

Usage: python3 tests/mock_rsc.py PORT   (writes service-account JSON to tests/.mock-sa.json)
Answers by substring match on the query text. Paginates `vSphereVmNewConnection` over two pages and denies
`effectivePermissions` when MOCK_DENY_PERMS=1, so both the happy path and the fallback path can be exercised.
MOCK_RSC_LOG=<path> appends one JSON line per GraphQL call (cursor and page sizes) so a test can check paging.
"""
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

PAGE = lambda nodes, more=False, cur=None: {"count": len(nodes), "nodes": nodes,
                                           "pageInfo": {"hasNextPage": more, "endCursor": cur}}

USERS = [
    {"id": "u-1", "email": "jane.doe@acme.example", "domain": "LOCAL", "status": "ACTIVE", "isAccountOwner": True,
     "lastLogin": "2026-10-01T12:30:45.123Z",
     "totpStatus": {"isEnabled": False, "isEnforced": False, "isEnforcedUserLevel": False, "isSupported": True,
                    "mfaStatus": "NONE"},
     "roles": [{"id": "r-2", "name": "Administrator", "isReadOnly": False, "isOrgAdmin": True}]},
    {"id": "u-2", "email": "bob@acme.example", "domain": "SSO", "status": "ACTIVE", "isAccountOwner": False,
     "lastLogin": None, "totpStatus": None,
     "roles": [{"id": "r-1", "name": "Acme Helpdesk", "isReadOnly": False, "isOrgAdmin": False}]},
]


# Archive targets: two RCV (one holds the bytes), two in the customer's own cloud, one READ_ONLY mount of another
# archive, one empty. Names are real-looking so the redaction test can prove none survive.
ARCHIVE_TARGETS = [
    {"id": "t-1", "name": "RCV-Backup-acme-philly", "targetType": "RCS_AZURE", "consumedBytes": 2_000_000_000_000,
     "status": "READ_WRITE"},
    {"id": "t-2", "name": "RCV-Archive-acme-philly", "targetType": "RCS_AZURE", "consumedBytes": 500_000_000_000,
     "status": "READ_WRITE"},
    {"id": "t-3", "name": "AWS:acme-s3-archive", "targetType": "AWS", "consumedBytes": 6_000_000_000_000,
     "status": "READ_WRITE"},
    {"id": "t-4", "name": "Azure:acme-blob-archive", "targetType": "AZURE", "consumedBytes": 1_500_000_000_000,
     "status": "READ_WRITE"},
    {"id": "t-5", "name": "AWS:acme-s3-readonly-mount", "targetType": "AWS", "consumedBytes": 900_000_000_000,
     "status": "READ_ONLY"},
    {"id": "t-6", "name": "GCP:acme-gcs-unused", "targetType": "GOOGLE", "consumedBytes": 0, "status": "READ_WRITE"},
]
ENTITLEMENTS = [
    {"usedCapacity": 2.0, "entitlement": {"capacity": 10, "tier": "BACKUP", "isReplaced": False,
                                           "expirationDate": "2030-01-12T00:00:00.000Z"}},
    {"usedCapacity": 0.5, "entitlement": {"capacity": 5, "tier": "ARCHIVE", "isReplaced": False,
                                           "expirationDate": "2030-01-01T00:00:00.000Z"}},
    {"usedCapacity": 9.0, "entitlement": {"capacity": 9, "tier": "BACKUP", "isReplaced": True,
                                           "expirationDate": "2025-01-01T00:00:00.000Z"}},
]


def vm(name, sla, folder="prod-folder", cluster="c-a", tags=None):
    return {"name": name, "isRelic": False, "templateType": "VM",
            "effectiveSlaDomain": {"id": sla, "name": "x"},
            "logicalPath": [{"name": "vc01.acme.example", "objectType": "VSphereVCenter"},
                            {"name": folder, "objectType": "VSphereFolder"}],
            "vsphereTagPath": [], "allTags": tags or [], "cluster": {"name": cluster}}


VMS_1 = [vm("web01", "00000000-0000-0000-0000-000000000002"), vm("app-test-02", "UNPROTECTED"),
         vm("db01", "UNPROTECTED", folder="UAT servers")]
VMS_2 = [vm("web01", "UNPROTECTED", cluster="c-b"), vm("web01", "00000000-0000-0000-0000-000000000002", cluster="c-b"),
         dict(vm("old", "UNPROTECTED"), isRelic=True), dict(vm("tmpl", "UNPROTECTED"), templateType="TEMPLATE"),
         vm("cache", "UNPROTECTED", tags=[{"key": "env", "value": "dev"}])]

SLA = lambda i, n, **k: {"id": i, "name": n, "isRetentionLockedSla": False, "retentionLockMode": "NONE",
                        "protectedObjectCount": 0, "objectTypes": ["VSPHERE_OBJECT_TYPE"], "isDefault": False,
                        "isArchived": False, "archivalSpecs": [], "replicationSpecsV2": [],
                        "baseFrequency": {"duration": 1, "unit": "DAYS"}, **k}
SLAS = [
    {"id": "UNPROTECTED", "name": "Unprotected"},
    SLA("s-1", "Gold", isRetentionLockedSla=True, retentionLockMode="COMPLIANCE", protectedObjectCount=40,
        archivalSpecs=[{"isComplianceImmutabilityEnabled": True, "threshold": 1, "thresholdUnit": "DAYS",
                        "archivalLocationToClusterMapping": [
                            {"cluster": {"id": "c-a"}, "location": {"name": "s3-a", "targetType": "AWS"}},
                            {"cluster": {"id": "c-a"}, "location": {"name": "rcv-az", "targetType": "RCS_AZURE"}}]}],
        replicationSpecsV2=[{"retentionDuration": {"duration": 30, "unit": "DAYS"}, "cluster": {"name": "c-b"},
                             "targetMapping": {"targetType": "CDM"}}]),
    SLA("s-2", "Bronze", protectedObjectCount=12),
    SLA("s-3", "Unused"),
    SLA("s-4", "Old", isArchived=True, protectedObjectCount=5),
]

CLUSTERS = [
    {"id": "c-a", "name": "philly-01", "version": "9.3.1", "type": "ONPREM", "productType": "CDM",
     "status": "Connected", "isHealthy": True, "encryptionEnabled": True, "isAirGapped": False, "isTprEnabled": None,
     "isClusterRemovalTprEnabled": False, "isTunnelEnabled": True, "eosStatus": "OK", "eosDate": None,
     "estimatedRunway": 400, "cyberEventLockdownMode": None, "lastConnectionTime": "2026-10-18T01:02:03.000Z"},
    {"id": "c-b", "name": "nyc-01", "version": "9.2.0", "type": "ONPREM", "productType": "CDM",
     "status": "Disconnected", "isHealthy": False, "encryptionEnabled": False, "isAirGapped": True,
     "isTprEnabled": True, "isClusterRemovalTprEnabled": None, "isTunnelEnabled": False, "eosStatus": "SOON",
     "eosDate": "2027-01-01", "estimatedRunway": None, "cyberEventLockdownMode": None, "lastConnectionTime": None},
]

HOOKS = [
    {"id": "h1", "name": "siem", "status": "ENABLED", "providerType": "CUSTOM",
     "lastFailedErrorInfo": {"statusCode": 0, "errorMessage": None},
     "subscriptionType": {"auditSubscription": {"isSubscribedToAllAudits": True, "auditTypes": []},
                          "eventSubscription": {"isSubscribedToAllEvents": False, "eventTypes": ["Anomaly"],
                                                "severities": ["SEVERITY_CRITICAL"],
                                                "templateInfo": {"templateId": "t1", "customTemplate": None}}}},
    {"id": "h2", "name": "pd", "status": "ENABLED", "providerType": "PAGERDUTY",
     "lastFailedErrorInfo": {"statusCode": 500, "errorMessage": "boom"},
     "subscriptionType": {"auditSubscription": None,
                          "eventSubscription": {"isSubscribedToAllEvents": True, "eventTypes": [],
                                                "severities": ["SEVERITY_CRITICAL", "SEVERITY_WARNING"],
                                                "templateInfo": {"templateId": "t2", "customTemplate": "has eventInfo"}}}},
    {"id": "h3", "name": "off", "status": "DISABLED", "providerType": "CUSTOM", "lastFailedErrorInfo": None,
     "subscriptionType": None},
]


ESTATE_PROT = [
    {"id": "p-1", "fid": "f-1", "name": "acme-dc01", "objectType": "VmwareVirtualMachine", "complianceStatus": "IN_COMPLIANCE",
     "lastSnapshot": "2026-11-10T01:00:00.000Z", "protectedOn": "2026-01-01T00:00:00.000Z",
     "slaDomain": {"name": "Gold"}, "cluster": {"name": "philly-01"}},
    {"id": "p-2", "fid": "f-2", "name": "acme-vcenter", "objectType": "VmwareVirtualMachine", "complianceStatus": "OUT_OF_COMPLIANCE",
     "lastSnapshot": "2026-11-01T01:00:00.000Z", "protectedOn": None,
     "slaDomain": {"name": "Bronze"}, "cluster": {"name": "philly-01"}},
    {"id": "p-3", "fid": "f-3", "name": "acme-fs01", "objectType": "WindowsFileset", "complianceStatus": "IN_COMPLIANCE",
     "lastSnapshot": None, "protectedOn": None, "slaDomain": None, "cluster": None},
]
ESTATE_TYPE_COUNTS = {"VmwareVirtualMachine": 40, "WindowsFileset": 7}
GOLD = {"id": "s-1", "name": "Gold"}
NOSLA = {"id": "UNPROTECTED", "name": "Unprotected"}


# Per-object placement. Gold archives to AWS plus RCV on c-a. acme-orphan sits on c-b, which no target maps to.
PLACEMENT = [
    {"id": "pl-1", "fid": "plf-1", "name": "acme-dc01", "objectType": "VmwareVirtualMachine", "location": "vc01/dc/prod",
     "lastSnapshot": "2026-11-10T01:00:00.000Z", "logicalBytes": 5000, "localSnapshots": 6, "localStorage": 4000,
     "replicaSnapshots": 0, "replicaStorage": 0, "archiveSnapshots": 3, "archiveStorage": 900,
     "latestArchivalSnapshot": "2026-11-09T01:00:00.000Z", "archivalComplianceStatus": "IN_COMPLIANCE",
     "slaDomain": {"id": "s-1", "name": "Gold"}, "cluster": {"id": "c-a", "name": "philly-01"}},
    {"id": "pl-2", "fid": "plf-2", "name": "acme-vcenter", "objectType": "VmwareVirtualMachine", "location": "vc01/dc/mgmt",
     "lastSnapshot": "2026-11-10T01:00:00.000Z", "logicalBytes": 2000, "localSnapshots": 4, "localStorage": 1500,
     "replicaSnapshots": 0, "replicaStorage": 0, "archiveSnapshots": 0, "archiveStorage": 0,
     "latestArchivalSnapshot": None, "archivalComplianceStatus": None,
     "slaDomain": {"id": "s-1", "name": "Gold"}, "cluster": {"id": "c-a", "name": "philly-01"}},
    {"id": "pl-3", "fid": "plf-3", "name": "acme-orphan", "objectType": "WindowsFileset", "location": "fs01",
     "lastSnapshot": None, "logicalBytes": 300, "localSnapshots": 2, "localStorage": 200,
     "replicaSnapshots": 2, "replicaStorage": 200, "archiveSnapshots": 0, "archiveStorage": None,
     "latestArchivalSnapshot": None, "archivalComplianceStatus": None,
     "slaDomain": {"id": "s-1", "name": "Gold"}, "cluster": {"id": "c-b", "name": "nyc-01"}},
    # One SLA target, nothing archived: archiveTargets has 1 entry, actual has 0.
    {"id": "pl-4", "fid": "plf-4", "name": "acme-one-target", "objectType": "VmwareVirtualMachine", "location": "vc01/dc/one",
     "lastSnapshot": None, "logicalBytes": 100, "localSnapshots": 1, "localStorage": 100,
     "replicaSnapshots": 0, "replicaStorage": 0, "archiveSnapshots": 0, "archiveStorage": 0,
     "latestArchivalSnapshot": None, "archivalComplianceStatus": None,
     "slaDomain": {"id": "s-rcv-only", "name": "RCV-only"}, "cluster": {"id": "c-a", "name": "philly-01"}},
    # No SLA target, one actual entry (cloud native): archiveTargets has 0 entries, actual has 1.
    {"id": "pl-5", "fid": "plf-5", "name": "acme-one-actual", "objectType": "AzureNativeVm", "location": "sub/rg/one",
     "lastSnapshot": None, "logicalBytes": 100, "localSnapshots": 1, "localStorage": 100,
     "replicaSnapshots": 0, "replicaStorage": 0, "archiveSnapshots": 2, "archiveStorage": 50,
     "latestArchivalSnapshot": None, "archivalComplianceStatus": None,
     "slaDomain": {"id": "s-none", "name": "NoArchive"}, "cluster": {"id": "c-a", "name": "philly-01"}},
]

# Where the data really landed. The per-target report leaves the location fields empty, as RSC does.
def _info(fid, **kw):
    return {"workloadFid": fid, "archivalLocationName": "", "locationType": "", "isRcv": False, "storageTier": "STANDARD",
            "storageUsage": 100, "numActiveSnapshots": 3, "latestArchivedSnapshotDate": "2026-11-09T00:00:00Z", **kw}


PLACEMENT_PER_TARGET = {"t-1": [_info("plf-1")], "t-3": [_info("plf-1")], "t-bad": "boom"}
PLACEMENT_CLOUD_NATIVE = [_info("plf-3", archivalLocationName="cnp-eastus", locationType="AZURE", storageTier="COOL"),
                          _info("plf-5", archivalLocationName="cnp-westus", locationType="AZURE", storageTier="HOT")]
PLACEMENT_NCD = [
    {"id": "ncd-1", "name": "acme-share-1", "exportPath": "/vol/acme1", "isRelic": False, "isArchived": False,
     "effectiveSlaDomain": {"id": "n-1", "name": "NCD-Gold"}, "cloudDirectNasSystem": {"name": "acme-ontap-1"},
     "targets": {"targets": [{"name": "acme-ncd-rcv", "provider": "rcvazs", "region": "eastus", "tier": "Cool",
                              "archivalLocationId": "x"}]}},
    {"id": "ncd-2", "name": "acme-share-2", "exportPath": "/vol/acme2", "isRelic": False, "isArchived": False,
     "effectiveSlaDomain": {"id": "n-1", "name": "NCD-Gold"}, "cloudDirectNasSystem": {"name": "acme-ontap-1"},
     "targets": {"targets": []}},
]

M365_COUNTS = {"O365Mailbox": (100, 90), "O365Site": (5, 5)}


def estate_answer(q, v):
    """Restart estate collectors (protected, directory, saas). Returns None when q is not one of theirs."""
    if "query PlacementSlas(" in q:
        extra = [{"id": "s-rcv-only", "archivalSpecs": [{"archivalLocationToClusterMapping": [
                      {"cluster": {"id": "c-a"}, "location": {"name": "rcv-az", "targetType": "RCS_AZURE"}}]}]},
                 {"id": "s-none", "archivalSpecs": []}]
        return {"slaDomains": PAGE([s for s in SLAS if s["id"] != "UNPROTECTED"] + extra)}
    if "query PlacementCloudNative(" in q:
        return {"allArchivalPerObjectInfo": PAGE(PLACEMENT_CLOUD_NATIVE)}
    if "query PlacementTargets(" in q:
        return {"targets": PAGE([{"id": "t-1", "name": "RCV-Backup-acme-philly", "targetType": "RCS_AZURE"},
                                 {"id": "t-3", "name": "AWS:acme-s3-archive", "targetType": "AWS"},
                                 {"id": "t-bad", "name": "acme-unreadable", "targetType": "RCS_AZURE"}])}
    if "query PlacementPerTarget(" in q:
        rows = PLACEMENT_PER_TARGET[v["input"]]
        if rows == "boom":
            raise PermissionError("An unexpected internal error occurred.")
        return {"archivalPerObjectInfo": PAGE(rows)}
    if "query PlacementNcd(" in q:
        return {"cloudDirectNasShares": PAGE(PLACEMENT_NCD)}
    # NAS Cloud Direct SLAs, as tenants showed: the type filter returns none, one share points at an NCD SLA RSC
    # resolves by id, and n-1 (NCD-Gold) is refused as not authorized even when asked by id.
    if "query NcdSlas(" in q:
        return {"slaDomains": PAGE([])}
    if "query NcdShareSlas(" in q:
        return {"cloudDirectNasShares": PAGE(
            [{"effectiveSlaDomain": s["effectiveSlaDomain"], "ncdPolicyName": "", "policyName": s["effectiveSlaDomain"]["name"]}
             for s in PLACEMENT_NCD]
            + [{"effectiveSlaDomain": {"id": "n-rsc", "name": "NCD-RSC-Daily"}, "ncdPolicyName": "", "policyName": "NCD-RSC-Daily"},
               {"effectiveSlaDomain": {"id": "UNPROTECTED", "name": "UNPROTECTED"}, "ncdPolicyName": "", "policyName": ""}])}
    if "query SlaById(" in q:
        if v.get("id") == "n-rsc":
            return {"slaDomain": {"id": "n-rsc", "name": "NCD-RSC-Daily", "isRetentionLockedSla": True,
                                  "retentionLockMode": "COMPLIANCE", "protectedObjectCount": 1,
                                  "objectTypes": ["NCD_OBJECT_TYPE"], "isDefault": False, "isArchived": False,
                                  "archivalSpecs": [], "replicationSpecsV2": [],
                                  "baseFrequency": {"duration": 1, "unit": "DAYS"}}}
        raise PermissionError("Objects are not authorized. Your RSC role doesn't include the 'View SLA Domain' "
                              "(VIEW_SLA) permission for the relevant objects.")
    if "query Placement(" in q:
        return {"snappableConnection": PAGE(PLACEMENT)}
    if "query Protected(" in q:
        if v.get("after") is None:
            return {"snappableConnection": {"count": 3, "nodes": ESTATE_PROT[:2],
                                            "pageInfo": {"hasNextPage": True, "endCursor": "p2"}}}
        return {"snappableConnection": PAGE(ESTATE_PROT[2:])}
    if "query OktaTenants(" in q:
        return {"snappableConnection": PAGE([{"id": "ok-1", "fid": "okf-1", "name": "acme.okta.example",
                                              "protectionStatus": "Protected", "lastSnapshot": "2026-11-09T00:00:00.000Z",
                                              "slaDomain": {"name": "Gold"}}])}
    if "activeDirectoryDomainControllers(" in q:
        return {"activeDirectoryDomainControllers": PAGE([
            {"id": "dc-1", "hostname": "dc01.acme.example", "isRelic": False, "effectiveSlaDomain": GOLD,
             "newestSnapshot": {"date": "2026-11-10T00:00:00.000Z"}},
            {"id": "dc-2", "hostname": "dc02.acme.example", "isRelic": False, "effectiveSlaDomain": NOSLA,
             "newestSnapshot": None},
            {"id": "dc-3", "hostname": "old.acme.example", "isRelic": True, "effectiveSlaDomain": NOSLA,
             "newestSnapshot": None}])}
    if "activeDirectoryDomains(" in q:
        return {"activeDirectoryDomains": PAGE([
            {"id": "d-1", "domainName": "corp.acme.example", "isArchived": False, "effectiveSlaDomain": GOLD}])}
    if "azureAdDirectories(" in q:
        return {"azureAdDirectories": PAGE([
            {"id": "e-1", "domainName": "acme.onmicrosoft.example", "isRelic": False, "isIntuneEnabled": True,
             "effectiveSlaDomain": NOSLA, "latestSnapshotTime": None}])}
    if "o365Orgs(" in q:
        if "workloadSummary" in q and "workloadTypes" not in q:
            raise RuntimeError("HTTP 400: [QueryAnalysisError] workloadSummary argument workloadTypes is required")
        return {"o365Orgs": PAGE([
            {"id": "org-1", "name": "Acme M365", "unprotectedUsersCount": 12, "effectiveSlaDomain": GOLD}])}
    if "m365Mvc(" in q:
        return {"m365Mvc": {"count": 2}}
    if "devOpsProtectedObjectCountSummary(" in q:
        if v["t"] == "AZURE_DEVOPS_REPOSITORY":
            raise PermissionError("Not entitled to access this resource")
        return {"devOpsProtectedObjectCountSummary": {"protectedCount": 8, "totalCount": 10}}
    return None


def answer(q, v):
    est = estate_answer(q, v)
    if est is not None:
        return est
    return _answer(q, v)


def _answer(q, v):
    if "mfaSetting" in q:
        return {"mfaSetting": {"isTotpEnforcedGlobal": False, "isTotpGlobalEnforceLocked": False,
                               "isTotpMandatory": False, "mandatoryTotpEnforcementDate": "2026-12-01T00:00:00.000Z",
                               "mfaRememberHours": 24, "totpReminderHours": 12}}
    if "emailConfig" in q:
        return {"usersInCurrentAndDescendantOrganization": PAGE(
            # emailConfig is a list on a real tenant (verified live): [] means no digest.
            [{"isEmailEnabled": True, "emailConfig": [{"digestId": "d"}]},
             {"isEmailEnabled": False, "emailConfig": []}, {"isEmailEnabled": None, "emailConfig": None}])}
    if "usersInCurrentAndDescendantOrganization" in q:
        return {"usersInCurrentAndDescendantOrganization": PAGE(USERS)}
    if "currentUser" in q:
        return {"currentUser": {"allOrgs": []}}
    if "customTprPolicies" in q:
        return {"customTprPolicies": PAGE([{"policyId": "p-1", "policyName": "Lock", "orgId": "org-1",
                                            "orgName": "global", "quorumRequirement": 1, "numberOfObjectTypes": 2,
                                            "numberOfProtectableObjects": 9}])}
    if "tprConfiguration" in q:
        return {"tprConfiguration": {"isTprEnabled": True, "staticQuorumRequirement": 2, "requestTimeoutHours": 24,
                                     "executionMaxTimeoutHours": 48, "reminderHours": 6}}
    if "dataProtectionCoverageSummary" in q:
        cov = lambda c, p, s: {"platformCategory": c, "protectedObjectsCount": p, "supportedObjectsCount": s,
                               "protectionPercentCoverage": 50.5, "violatedSensitiveObjects": 0}
        return {"dataProtectionCoverageSummary": {"overallProtectionCoverage": cov("ALL", 10, 20),
                                                  "platformCoverage": [cov("VMWARE", 6, 9), cov("CLOUD", 4, 11)]}}
    if "snappableConnection(first:1" in q:
        f = v["f"]
        if "objectType" in f:  # estate collectors: per-type counts (protected byType, Okta/GWS/ADO fallback)
            t = f["objectType"][0]
            n = ESTATE_TYPE_COUNTS.get(t, 4 if t.startswith("GOOGLE_WORKSPACE") else 0)
            if "protectionStatus" in f and t.startswith("GOOGLE_WORKSPACE"):
                n = n // 2
            if t in M365_COUNTS:  # (total, protected) for the M365 split
                n = M365_COUNTS[t][1 if "protectionStatus" in f else 0]
            return {"snappableConnection": {"count": n}}
        if "slaDomain" in f:  # per-SLA active, protected count (offsite collector)
            sid = f["slaDomain"]["id"][0]
            if sid == "s-bad":
                raise PermissionError("count denied")
            return {"snappableConnection": {"count": {"s-1": 25, "s-2": 12}.get(sid, 0)}}
        n = {("ACTIVE",): 100, ("RELIC",): 7, ("ARCHIVED",): 3}.get(tuple(f["objectState"]), 0)
        if "complianceStatus" in f:
            return {"snappableConnection": {"count": {"IN_COMPLIANCE": 70, "OUT_OF_COMPLIANCE": 6,
                                                      "NOT_AVAILABLE": 2, "EMPTY": 2}[f["complianceStatus"][0]]}}
        if "protectionStatus" in f:
            n = {"Protected": 80, "NoSla": 15, "DoNotProtect": 5}[f["protectionStatus"][0]]
        return {"snappableConnection": {"count": n}}
    if "snappableConnection" in q:
        rows = [{"id": "o-1", "name": "acme-epic-db01", "objectType": "VmwareVirtualMachine", "location": "vc01/dc/folder",
                 "protectionStatus": "NoSla", "complianceStatus": "NOT_APPLICABLE", "logicalBytes": 1000,
                 "cluster": {"id": "c-a", "name": "philly-01"}},
                {"id": "o-1", "name": "acme-epic-db01", "objectType": "VmwareVirtualMachine", "location": "vc01/dc/folder",
                 "protectionStatus": "NoSla", "complianceStatus": "NOT_APPLICABLE", "logicalBytes": 1000,
                 "cluster": {"id": "c-b", "name": "nyc-01"}},
                {"id": "o-2", "name": "qa-share", "objectType": "NAS_FILESET", "location": "/",
                 "protectionStatus": "DoNotProtect", "complianceStatus": "NOT_APPLICABLE", "logicalBytes": None,
                 "cluster": None}]
        return {"snappableConnection": PAGE(rows)}
    if "vSphereVmNewConnection" in q:
        if v.get("after") is None:
            return {"vSphereVmNewConnection": PAGE(VMS_1, True, "p2")}
        return {"vSphereVmNewConnection": PAGE(VMS_2)}
    if "allDhrcScores" in q:
        m = lambda n: {"metric": n, "value": 1.5, "maxValue": 2, "weight": 1, "impact": "HIGH", "version": "1"}
        return {"allDhrcScores": [
            {"category": "PROTECTION", "value": 71.26, "calculatedAt": "x", "date": "2026-10-10T00:00:00.000Z",
             "earliestMetric": None, "context": {"metrics": [m("a")]}},
            {"category": "PROTECTION", "value": 80.04, "calculatedAt": "x", "date": "2026-10-17T00:00:00.000Z",
             "earliestMetric": None, "context": {"metrics": [m("b"), m("c")]}},
            {"category": "SECURITY", "value": 55.0, "calculatedAt": "x", "date": "2026-10-17T00:00:00.000Z",
             "earliestMetric": None, "context": None}]}
    # --- R4b proof collectors: restores, licensing ---
    if "activitySeriesConnection" in q:
        return {"activitySeriesConnection": PAGE([
            {"fid": "fid-vm-1", "objectType": "VmwareVirtualMachine", "lastActivityType": "Recovery",
             "lastActivityStatus": "Success", "startTime": "2026-10-20T10:00:00.000Z",
             "lastUpdated": "2026-10-20T10:30:00.000Z"},
            {"fid": "fid-vm-1", "objectType": "VmwareVirtualMachine", "lastActivityType": "Recovery",
             "lastActivityStatus": "Failure", "startTime": "2026-10-25T10:00:00.000Z",
             "lastUpdated": "2026-10-25T10:30:00.000Z"}])}
    if "allRcvAccountEntitlements" in q:
        return {"allRcvAccountEntitlements": {"entitlements": [
            {"orderNumber": "o-1", "entitlement": {"tier": "BACKUP", "capacity": 10, "isReplaced": False,
                                                   "expirationDate": "2030-01-12T00:00:00.000Z"}},
            {"orderNumber": "o-2", "entitlement": {"tier": "RECOVERY", "capacity": 5, "isReplaced": False,
                                                   "expirationDate": "2030-01-01T00:00:00.000Z"}}]}}
    if "m365LicenseEntitlement" in q:
        return {"m365LicenseEntitlement": {"usersEntitled": 500, "capacityEntitledInBytes": 1000000000000}}
    if "allLicensedProducts" in q:
        return {"allLicensedProducts": {"clusterProducts": [
            {"product": "SCALE", "numClusters": 2, "purchasedCapacityBytes": 5e13, "registeredCapacityBytes": 4e13,
             "nextExpiringTime": "2030-01-01T00:00:00.000Z"}]}}
    if "rcvAccountEntitlement" in q:
        return {"rcvAccountEntitlement": {"entitlements": ENTITLEMENTS}}
    if "targets(" in q and "consumedBytes" in q:
        return {"targets": PAGE(ARCHIVE_TARGETS)}
    if "slaDomains" in q and "archivalLocationToClusterMapping" in q:
        return {"slaDomains": PAGE([s for s in SLAS])}
    if "slaDomains" in q:
        # The plain SLA query asks only for threshold and retentionDuration. Answering with the whole object would
        # put location and cluster names in the sla section, which a real tenant never does.
        def plain(s):
            if "archivalSpecs" not in s:
                return s
            return {**s,
                    "archivalSpecs": [{k: a[k] for k in ("isComplianceImmutabilityEnabled", "threshold", "thresholdUnit")
                                       if k in a} for a in s["archivalSpecs"]],
                    "replicationSpecsV2": [{"retentionDuration": r.get("retentionDuration")}
                                           for r in s["replicationSpecsV2"]]}
        return {"slaDomains": PAGE([plain(s) for s in SLAS])}
    if "ipWhitelist" in q:
        return {"ipWhitelist": {"enabled": True, "mode": "ALLOW", "ipCidrs": ["10.20.30.0/24", "203.0.113.7"]}}
    if "lockoutConfig" in q:
        return {"lockoutConfig": {"isBruteForceLockoutEnabled": True, "loginAttemptsLimit": 5,
                                  "isAutoUnlockFeatureEnabled": False, "accountAutoUnlockDurationInMins": None,
                                  "inactiveLockoutConfig": None}}
    if "userSessionManagementConfig" in q:
        return {"userSessionManagementConfig": {"config": {"isInactivityTimeoutEnabled": True,
                "inactivityTimeoutInSeconds": 900, "sessionTimeoutInSeconds": 3600,
                "isConcurrentSessionLimitationEnabled": False, "maxConcurrentSessions": 0,
                "isGlobalPolicyEnforced": True}}}
    if "passwordComplexityPolicy" in q:
        raise PermissionError("VIEW_SECURITY_POLICY denied for host vc01.acme.example")
    if "hasIdpConfigured" in q:
        return {"hasIdpConfigured": True}
    if "allCurrentOrgIdentityProviders" in q:
        raise PermissionError("Missing 'Manage LDAP and SSO' (MANAGE_AUTH_DOMAIN) permission")
    if "serviceAccounts" in q:
        return {"serviceAccounts": {"nodes": [{"name": "veeam-sync", "clientId": "client-abc", "lastLogin": None,
                                               "roles": [{"name": "Administrator"}]}]}}
    if "getAllRolesInOrgConnection" in q:
        if "effectivePermissions" in q and os.environ.get("MOCK_DENY_PERMS") == "1":
            raise PermissionError("VIEW_ROLE denied")
        roles = [{"id": "r-1", "name": "Acme Helpdesk", "description": "desk", "isReadOnly": False, "isOrgAdmin": False},
                 {"id": "r-2", "name": "Administrator", "description": None, "isReadOnly": True, "isOrgAdmin": True}]
        if "effectivePermissions" in q:
            roles[0]["effectivePermissions"] = [
                {"operation": "MANAGE_USER", "objectsForHierarchyTypes": [{"snappableType": "X", "objectIds": ["GlobalResource"]}]},
                {"operation": "VIEW_SLA", "objectsForHierarchyTypes": [{"snappableType": "X", "objectIds": ["abc"]}]},
                {"operation": "MANAGE_USER", "objectsForHierarchyTypes": None}]
            roles[1]["effectivePermissions"] = None
        return {"getAllRolesInOrgConnection": PAGE(roles)}
    if "groupsInCurrentAndDescendantOrganization" in q:
        return {"groupsInCurrentAndDescendantOrganization": PAGE([
            {"groupId": "g-1", "groupName": "acme-backup-admins", "domainName": "okta.acme.example",
             "roles": [{"id": "r-2", "name": "Administrator"}], "users": [{"id": "u-1", "domain": "SSO"}] * 4},
            {"groupId": "g-2", "groupName": "none", "domainName": "okta.acme.example", "roles": None, "users": None}])}
    if "clusterConnection" in q and "lambdaConfig" in q:
        cfg = {"isThreatMonitoringEnabled": True, "isThreatMonitoringEnabledForActiveDirectory": True,
               "isSmartScanningEnabled": False, "enableThreatMonitoringFullScan": False,
               "orionYaraRemoteProcessingEnabled": False}
        # nyc-01 is disconnected, so RSC returns no lambdaConfig for it.
        return {"clusterConnection": PAGE([
            {"id": c["id"], "name": c["name"], "status": c["status"], "isHealthy": c["isHealthy"],
             "productType": c["productType"], "lambdaConfig": cfg if c["status"] == "Connected" else None}
            for c in CLUSTERS])}
    if "clusterConnection" in q and "isHealthy" in q:
        return {"clusterConnection": PAGE(CLUSTERS)}
    if "clusterConnection" in q:
        return {"clusterConnection": PAGE([{k: c[k] for k in ("id", "productType", "status")} for c in CLUSTERS])}
    if "allEnablementItems" in q:
        t = v["type"]
        if t == "GCP_NATIVE_PROJECT":
            raise PermissionError("not licensed")
        items = {"AWS_NATIVE_ACCOUNT": [{"id": "123456789012", "name": "ACME Prod", "isHealthy": True,
                 "threatMonitoringEnabled": True, "dataThreatAnalyticsEnabled": False, "isYaraProcessingEnabled": False}]}
        return {"threatAnalyticsEnablement": {"allEnablementItems": items.get(t, [])}}
    if "ransomwareInvestigationEnablement" in q:
        return {"ransomwareInvestigationEnablement": {
            "awsAccounts": [{"enabled": True, "isHealthy": True}, {"enabled": True, "isHealthy": True}],
            "azureSubscriptions": [{"enabled": False, "isHealthy": True}],
            "gcpProjects": None,
            "microsoft365Subscriptions": [{"enabled": True}],
            "rubrikCloudVaultLocations": [], "cloudDirectClusters": [{"enabled": False}]}}
    if "dataDiscoveryObjectsCount" in q:
        return {"dataDiscoveryObjectsCount": {"dataDiscoveryAssignedCount": 30, "dataDiscoveryNotAssignedCount": 10,
                                               "dataDiscoveryNotSupportedCount": 0}}
    if "anomaliesObjects" in q:
        return {"anomalyDetectionObjectEnablementStats": {"enabledObjects": 100},
                "anomaliesObjects": {"objectsWithAnomalies": 5, "objectsWithResolvedAnomalies": 1,
                                     "objectsWithoutAnomalies": 24, "unscannedObjects": 70}}
    if "threatMonitoringObjects(" in q:
        return {"threatMonitoringObjects": {"objectsWithThreats": 2, "objectsWithoutThreats": 38,
                                            "unscannedObjects": 60}}
    if "threatMonitoringObjectEnablementStats" in q:
        return {"threatMonitoringObjectEnablementStats": {"enabledObjects": 5, "supportedObjects": 50}}
    if "lambdaSettings" in q:
        return {"lambdaSettings": {"anomalyThreshold": 3, "ransomwareThreshold": 5, "isAnomalyAlertEnabled": True}}
    if "threatHunts" in q:
        if "nodes" not in q:
            return {"threatHunts": {"count": 4}}
        if v.get("begin"):
            return {"threatHunts": {"count": 2, "nodes": [{"startTime": "2026-09-30T10:00:00.000Z"},
                                                          {"startTime": None},
                                                          {"startTime": "2026-10-05T08:00:00.000Z"}]}}
        return {"threatHunts": {"count": 4, "nodes": []}}
    if "allWebhookMessageTemplates" in q:
        return {"allWebhookMessageTemplates": [{"id": "t1", "msgType": "x", "templateData": "no payload here"}]}
    if "allWebhooksV2" in q:
        return {"allWebhooksV2": HOOKS}
    if "syslogExportRules" in q:
        return {"syslogExportRules": {"total": 0}}
    if "snmpConfigurations" in q:
        raise PermissionError("snmp denied")
    if "recoveryPlansBasicInfo" in q:
        return {"recoveryPlansBasicInfo": PAGE([
            {"id": "rp1", "name": "AD", "isArchived": False, "recoveryPlanStatus": "CONFIGURED",
             "recoveryPlanType": "CYBER_RECOVERY", "workloadType": "VM", "numChildren": 3,
             "latestRecovery": {"endTime": "2026-09-01T00:00:00.000Z", "recoveryOutcome": "FAILED",
                                "isAdhocRecovery": False, "recoveryType": "CYBER"},
             "recoverySchedule": {"nextRunTime": "2026-11-01T00:00:00.000Z"}},
            {"id": "rp2", "name": "web", "isArchived": False, "recoveryPlanStatus": "DRAFT",
             "recoveryPlanType": "TEST", "workloadType": "VM", "numChildren": 1, "latestRecovery": None,
             "recoverySchedule": None},
            {"id": "rp3", "name": "gone", "isArchived": True, "recoveryPlanStatus": "CONFIGURED",
             "recoveryPlanType": "TEST", "workloadType": "VM", "numChildren": 1, "latestRecovery": None,
             "recoverySchedule": None}])}
    raise KeyError("mock has no answer for: " + q[:120])


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path.endswith("/client_token"):
            return self._send(200, {"access_token": "tok", "expires_in": 3600})
        req = json.loads(raw)
        if LOG:  # one line per GraphQL call, so a test can check how a run paged
            with open(LOG, "a") as fh:
                fh.write(json.dumps({"after": (req.get("variables") or {}).get("after"),
                                     "firsts": re.findall(r"\bfirst:\s*(\d+)", req["query"]),
                                     "varFirst": (req.get("variables") or {}).get("first")}) + "\n")
        try:
            return self._send(200, {"data": answer(req["query"], req.get("variables") or {})})
        except PermissionError as e:
            return self._send(200, {"errors": [{"message": str(e)}], "data": None})
        except KeyError as e:
            return self._send(400, {"errors": [{"message": str(e)}]})


LOG = os.environ.get("MOCK_RSC_LOG")

if __name__ == "__main__":
    port = int(sys.argv[1])
    Path(__file__).with_name(".mock-sa.json").write_text(json.dumps({
        "client_id": "mock-id", "client_secret": "mock-secret",
        "access_token_uri": f"http://127.0.0.1:{port}/api/client_token"}))
    HTTPServer(("127.0.0.1", port), H).serve_forever()
