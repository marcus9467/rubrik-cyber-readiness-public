"""Per-object placement: which brik holds each object, and whether its archive goes to Rubrik Cloud Vault (RCV) or to
self-hosted storage.

One row per active, protected object per cluster that reports it. An object that replicates appears once for each
cluster listing it, so `localSnapshots` against `replicaSnapshots` shows which one is the source.

Intent comes from the SLA: the archive targets mapped to the object's own cluster, each classed `rcv`, `cloud` (the
customer's own cloud account) or `other` (NFS, tape, S3 compatible, anything new). Outcome comes from the object:
`archiveSnapshots`, `archiveStorage` and `latestArchivalSnapshot`. `archive` states both, so an SLA that points at
RCV but has archived nothing reads `configured, none archived`, not `rcv`.

`actual` is where the data really landed, read from RSC's per-object archive reports, because the SLA does not say:
NAS Cloud Direct and cloud-native SLAs carry no archive spec, and an object can sit on a target its SLA no longer names.
Each entry has the location name and type, storage tier, bytes and an RCV flag. Three sources feed it and fail
separately; a source that errors is listed in `actualErrors` and its objects read `unknown`, never "none".

RCV is recognised by targetType, never by name: names are pseudonymized in a redacted bundle. Rows are capped; the
server `count` is always reported next to `returned` and `truncated`.
"""
from ._estate_common import not_assessed, paginate_capped

DEFAULT_CAP = 50000
# Same sets as inventory_report.py. RSC reports RCV on Azure as RCS_AZURE.
RCV_TYPES = {"RCS_AZURE", "RCV_AWS", "RCV_GCP"}
CLOUD_TYPES = {"AWS", "AZURE", "GOOGLE", "GLACIER", "AWS_SECRET_REGION_DCA", "AWS_SECRET_REGION_LCK"}

SLA_Q = """
query PlacementSlas($after: String) {
  slaDomains(after: $after, first: 200) {
    count
    nodes {
      id
      ... on GlobalSlaReply {
        archivalSpecs {
          archivalLocationToClusterMapping { cluster { id } location { name targetType } }
        }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

OBJECT_Q = """
query Placement($after: String) {
  snappableConnection(
    after: $after
    first: 500
    filter: {protectionStatus: [Protected], objectState: [ACTIVE]}
  ) {
    count
    nodes {
      id fid name objectType location lastSnapshot logicalBytes
      localSnapshots localStorage replicaSnapshots replicaStorage
      archiveSnapshots archiveStorage latestArchivalSnapshot archivalComplianceStatus
      slaDomain { id name }
      cluster { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""


CLOUD_NATIVE_Q = """
query PlacementCloudNative($after: String) {
  allArchivalPerObjectInfo(after: $after, first: 500, useCase: CLOUD_NATIVE, activeOnly: true) {
    count
    nodes { workloadFid archivalLocationName locationType isRcv storageTier storageUsage numActiveSnapshots
            latestArchivedSnapshotDate }
    pageInfo { hasNextPage endCursor }
  }
}
"""

TARGETS_Q = """
query PlacementTargets($after: String) {
  targets(after: $after, first: 200) { count nodes { id name targetType } pageInfo { hasNextPage endCursor } }
}
"""

PER_TARGET_Q = """
query PlacementPerTarget($input: UUID!, $after: String) {
  archivalPerObjectInfo(input: $input, after: $after, first: 500) {
    count
    nodes { workloadFid archivalLocationName locationType isRcv storageTier storageUsage numActiveSnapshots
            latestArchivedSnapshotDate }
    pageInfo { hasNextPage endCursor }
  }
}
"""

NCD_Q = """
query PlacementNcd($after: String) {
  cloudDirectNasShares(after: $after, first: 200) {
    count
    nodes {
      id name exportPath isRelic isArchived
      effectiveSlaDomain { id name }
      cloudDirectNasSystem { name }
      targets { targets { name provider region tier archivalLocationId } }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

# Cloud Direct reports its own provider codes. rcvazs is Rubrik Cloud Vault on Azure; s3 and azs are the customer's
# own AWS and Azure accounts.
NCD_PROVIDERS = {"rcvazs": ("RCS_AZURE", True), "rcvs3": ("RCV_AWS", True), "s3": ("AWS", False), "azs": ("AZURE", False),
                 "gcs": ("GOOGLE", False)}


def target_class(target_type):
    if target_type in RCV_TYPES:
        return "rcv"
    return "cloud" if target_type in CLOUD_TYPES else "other"


def _sla_targets(slas):
    """{sla id: [{clusterId, name, type, class}]} from the SLA archival specs."""
    out = {}
    for s in slas:
        rows = []
        for a in s.get("archivalSpecs") or []:
            for m in a.get("archivalLocationToClusterMapping") or []:
                loc = m.get("location") or {}
                rows.append({"clusterId": (m.get("cluster") or {}).get("id"), "name": loc.get("name"),
                             "type": loc.get("targetType"), "class": target_class(loc.get("targetType"))})
        out[s.get("id")] = rows
    return out


def _destination(targets):
    """rcv, self-hosted, both, or none, from the targets that apply to this object's cluster."""
    classes = {t["class"] for t in targets}
    has_rcv, has_own = "rcv" in classes, bool(classes - {"rcv"})
    if has_rcv and has_own:
        return "both"
    return "rcv" if has_rcv else "self-hosted" if has_own else "none"


def _archive_state(destination, archived):
    if destination == "none":
        return "none configured, archived" if archived else "none configured"
    return destination if archived else "configured, none archived"


def _row(n, sla_targets):
    cluster, sla = n.get("cluster") or {}, n.get("slaDomain") or {}
    # Targets mapped to another cluster do not apply to this copy. An unmapped cluster id counts as applicable.
    targets = [t for t in sla_targets.get(sla.get("id"), []) if t["clusterId"] in (None, cluster.get("id"))]
    destination = _destination(targets)
    archived = (n.get("archiveSnapshots") or 0) > 0
    return {
        "fid": n.get("fid") or n.get("id"),
        "name": n.get("name"),
        "objectType": n.get("objectType"),
        "location": n.get("location"),
        "clusterName": cluster.get("name") or "unknown",
        "slaName": sla.get("name"),
        "localSnapshots": n.get("localSnapshots"),
        "localBytes": n.get("localStorage"),
        "replicaSnapshots": n.get("replicaSnapshots"),
        "replicaBytes": n.get("replicaStorage"),
        "archiveDestination": destination,
        "archiveTargets": [{"name": t["name"], "type": t["type"], "class": t["class"]} for t in targets],
        "archiveSnapshots": n.get("archiveSnapshots"),
        "archiveBytes": n.get("archiveStorage"),
        "latestArchivalSnapshot": n.get("latestArchivalSnapshot"),
        "archivalCompliance": n.get("archivalComplianceStatus"),
        "archive": _archive_state(destination, archived),
        "lastSnapshot": n.get("lastSnapshot"),
        "logicalBytes": n.get("logicalBytes"),
    }


def _summary(rows):
    """Counts and bytes by archive state, and by brik. Computed over the returned rows."""
    by_state, by_brik = {}, {}
    for r in rows:
        s = by_state.setdefault(r["archive"], {"key": r["archive"], "objects": 0, "archiveBytes": 0})
        s["objects"] += 1
        s["archiveBytes"] += r["archiveBytes"] or 0
        b = by_brik.setdefault(r["clusterName"], {"key": r["clusterName"], "objects": 0, "localBytes": 0})
        b["objects"] += 1
        b["localBytes"] += r["localBytes"] or 0
    key = lambda g: (-g["objects"], str(g["key"]))
    return sorted(by_state.values(), key=key), sorted(by_brik.values(), key=key)


class PartialSource(Exception):
    """A source that read some of what it should have. Carries what it could not read."""
    def __init__(self, failed):
        super().__init__("%d archive targets could not be read" % len(failed))
        self.failed = failed


def _entry(n, target=None):
    """One archive location for one object. archivalPerObjectInfo (per target) leaves the location fields empty, so the
    target being read supplies them; allArchivalPerObjectInfo fills them itself."""
    t = target or {}
    ltype = n.get("locationType") or t.get("targetType")
    return {"name": n.get("archivalLocationName") or t.get("name"), "type": ltype,
            "class": "rcv" if n.get("isRcv") or ltype in RCV_TYPES else target_class(ltype),
            "tier": n.get("storageTier"), "bytes": n.get("storageUsage"), "snapshots": n.get("numActiveSnapshots"),
            "latest": n.get("latestArchivedSnapshotDate")}


def _add(actual, fid, entry):
    if fid:
        actual.setdefault(fid, []).append(entry)


def _cloud_native(client, actual):
    for n in client.paginate(CLOUD_NATIVE_Q, "allArchivalPerObjectInfo"):
        _add(actual, n.get("workloadFid"), _entry(n))


def _per_target(client, actual):
    """Data-center (brik) objects, one query per archive target. A target RSC cannot count is recorded, not skipped."""
    failed = []
    for t in client.paginate(TARGETS_Q, "targets"):
        t = {"id": t.get("id"), "name": t.get("name"), "targetType": t.get("targetType")}
        try:
            for n in client.paginate(PER_TARGET_Q, "archivalPerObjectInfo", {"input": t["id"]}):
                _add(actual, n.get("workloadFid"), _entry(n, t))
        except Exception as e:
            failed.append({"name": t["name"], "type": t["targetType"], "error": str(e)[:120]})
    if failed:
        raise PartialSource(failed)


def _ncd_entry(t):
    code, rcv = NCD_PROVIDERS.get((t.get("provider") or "").lower(), (t.get("provider"), False))
    return {"name": t.get("name"), "type": code, "class": "rcv" if rcv else target_class(code), "tier": t.get("tier"),
            "bytes": None, "snapshots": None, "latest": None, "region": t.get("region")}


def _ncd(client, shares):
    """NAS Cloud Direct shares are not snappables, so they get their own rows. Their targets come from the share."""
    for n in client.paginate(NCD_Q, "cloudDirectNasShares"):
        if n.get("isRelic") or n.get("isArchived"):
            continue
        sla = n.get("effectiveSlaDomain") or {}
        shares.append({"fid": n.get("id"), "name": n.get("name"), "objectType": "NAS_CLOUD_DIRECT_SHARE",
                       "location": n.get("exportPath"),
                       "clusterName": (n.get("cloudDirectNasSystem") or {}).get("name"),
                       "slaName": sla.get("name"),
                       "actual": [_ncd_entry(t) for t in ((n.get("targets") or {}).get("targets") or [])]})


def _read_actual(client):
    actual, shares, errors = {}, [], {}
    for name, fn in (("cloudNative", _cloud_native), ("dataCenter", _per_target)):
        try:
            fn(client, actual)
        except PartialSource as e:
            errors[name] = {"partial": True, "unread": e.failed}
        except Exception as e:  # one source failing must not blank the others
            errors[name] = {"error": str(e)[:200]}
    try:
        _ncd(client, shares)
    except Exception as e:
        errors["nasCloudDirect"] = {"error": str(e)[:200]}
    return actual, shares, errors


def _apply_actual(row, entries, unreadable):
    """Set actual and reconcile it with what the SLA said. Where RSC reported where the data is, that wins."""
    row["actual"] = entries or []
    if entries:
        row["actualDestination"] = _destination(entries)
        row["archive"] = row["actualDestination"]
    elif unreadable:
        row["actualDestination"] = "unknown"
        row["archive"] = "unknown (archive report could not be read)"
    else:
        row["actualDestination"] = "none"
        row["archive"] = ("configured, none archived" if row["archiveDestination"] != "none"
                          else "none configured")


def collect(client, cap=DEFAULT_CAP):
    try:
        sla_targets = _sla_targets(client.paginate(SLA_Q, "slaDomains"))
        nodes, count, truncated = paginate_capped(client, OBJECT_Q, "snappableConnection", cap)
        rows = [_row(n, sla_targets) for n in nodes]
        actual, shares, errors = _read_actual(client)
        # An object with archived snapshots but no entry is unknown when a source failed, not unarchived.
        unreadable = bool(errors.get("cloudNative") or errors.get("dataCenter"))
        # A Cloud Direct export is both a snappable and a share. The share carries its targets, so it answers for the
        # snappable row, and is not listed a second time among the shares.
        by_share = {sh["fid"]: sh for sh in shares}
        for r in rows:
            share = by_share.get(r["fid"])
            if share is not None and share["actual"]:
                actual.setdefault(r["fid"], []).extend(share["actual"])
            _apply_actual(r, actual.get(r["fid"]), unreadable and (r["archiveSnapshots"] or 0) > 0)
        row_fids = {r["fid"] for r in rows}
        shares = [sh for sh in shares if sh["fid"] not in row_fids]
        for sh in shares:
            sh["archiveDestination"] = "none"
            _apply_actual(sh, sh["actual"], bool(errors.get("nasCloudDirect")))
        by_state, by_brik = _summary(rows)
        return {
            "count": count,
            "returned": len(rows),
            "truncated": truncated,
            "cap": cap,
            "rows": rows,
            "byArchive": by_state,
            "byBrik": by_brik,
            "ncdShares": shares,
            "actualErrors": errors,
            "note": "Summaries cover the returned snappable rows. One row per object per reporting cluster. ncdShares are NAS Cloud Direct shares, which are not snappables.",
        }
    except Exception as e:  # record and continue
        return not_assessed(e)
