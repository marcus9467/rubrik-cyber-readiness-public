"""Recovery readiness: do recovery plans exist, are they configured, and have they ever been run."""

PLANS_Q = """
query Plans($after: String) {
  recoveryPlansBasicInfo(after: $after, first: 100) {
    count
    nodes {
      id name isArchived recoveryPlanStatus recoveryPlanType workloadType numChildren
      latestRecovery { endTime recoveryOutcome isAdhocRecovery recoveryType }
      recoverySchedule { nextRunTime }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""


NOT_ENTITLED = "NOT_ENTITLED"

# G6 (verified): Recovery.recoveryType is RecoveryType = CYBER | FAILOVER | INPLACE | TEST_FAILOVER. TEST_FAILOVER and
# CYBER (an isolated, clean-room recovery) count as simulation evidence; FAILOVER and INPLACE are real recoveries. A plan
# with no latestRecovery, or an unrecognised value, is unknown.
# Plan coverage comes from fields already on RecoveryPlanBasicInfo: workloadType (one type per plan) and numChildren
# (non-archived children), so it costs no extra query.
TEST_KINDS = {"TEST_FAILOVER", "CYBER"}
REAL_KINDS = {"FAILOVER", "INPLACE"}


def run_kind(plan):
    t = (plan.get("latestRecovery") or {}).get("recoveryType")
    if t in TEST_KINDS:
        return "test"
    return "real" if t in REAL_KINDS else "unknown"


def coverage(plan):
    wt, n = plan.get("workloadType"), plan.get("numChildren")
    return [{"objectType": wt, "count": n}] if wt and isinstance(n, int) and n > 0 else []


def collect(client):
    try:
        nodes = client.paginate(PLANS_Q, "recoveryPlansBasicInfo")
    except Exception as e:
        # RSC answers "Not entitled to access this resource" when the account's role lacks recovery plan access. That
        # is a permission gap on the assessment account, not a finding about the customer, so name it as such.
        if "not entitled" in str(e).lower():
            raise RuntimeError(f"{NOT_ENTITLED}: the assessment account's role cannot read recovery plans. "
                               f"{str(e)[:200]}") from e
        raise
    plans = [{**p, "coverage": coverage(p), "runKind": run_kind(p)} for p in nodes if not p.get("isArchived")]
    ran = [p for p in plans if p.get("latestRecovery")]
    return {
        "total": len(plans),
        "configured": sum(p["recoveryPlanStatus"] == "CONFIGURED" for p in plans),
        "neverRun": sum(not p.get("latestRecovery") for p in plans),
        "lastRunFailed": sum(p["latestRecovery"]["recoveryOutcome"] == "FAILED" for p in ran),
        "scheduled": sum(bool((p.get("recoverySchedule") or {}).get("nextRunTime")) for p in plans),
        "cyberRecovery": sum(p["recoveryPlanType"] == "CYBER_RECOVERY" for p in plans),
        "plans": plans,
    }
