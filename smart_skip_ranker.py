"""
Smart-skip ranker (Option A) — the original contribution.

Authorised academic penetration-testing lab (UOWD, Assessment Task 3). Talks only
to the local LoanDesk target on 127.0.0.1:5000.

THE IDEA
    A workflow has several steps. An attacker can try calling a later step before
    the earlier ones (a "skip"). Existing tools try skips in whatever order they
    happen to discover them. This tool scores each possible skip by how dangerous
    it is, then tests the most dangerous ones first. In a time-boxed test, that
    surfaces the worst finding first.

THE SCORE
    danger = value of the state the skip reaches
           + the weight of each control step it bypasses
    Reaching FUNDED (money out) is worth more than reaching an earlier state, and
    bypassing the manager approval is weighted more heavily than the risk check.

WHAT IT PROVES
    Against the same target, it reports the critical "funds released" skip on its
    first attempt, where a plain discovery-order run reaches it later. It then
    re-checks the top skip against the fixed server to show the fix stops it.

Standard library only; nothing to install.
"""

import datetime
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:5000"
EVIDENCE = "evidence_smart_skip.txt"

WORKFLOW = ["APPLIED", "RISK_CHECKED", "APPROVED", "FUNDED"]
# step name -> (required prior status, resulting status)
STEP = {
    "risk-check": ("APPLIED", "RISK_CHECKED"),
    "approve": ("RISK_CHECKED", "APPROVED"),
    "release": ("APPROVED", "FUNDED"),
}
STATE_VALUE = {"RISK_CHECKED": 1, "APPROVED": 4, "FUNDED": 10}
CONTROL_WEIGHT = {"risk-check": 1, "approve": 3}  # approval is the money gate

_t = []
def log(x=""):
    print(x)
    _t.append(x)


def call(method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())
    except urllib.error.URLError:
        log("ERROR: cannot reach the target. Is app.py running on 127.0.0.1:5000?")
        raise SystemExit(1)


def login():
    _, d = call("POST", "/login", body={"username": "alice", "password": "alice-lab-pw"})
    return d["token"]


def set_mode(m):
    call("POST", "/mode", body={"mode": m})


def build_candidates():
    """Every out-of-order skip in this workflow, with its danger score."""
    cands = []
    for start_idx, start in enumerate(WORKFLOW[:-1]):
        for step, (prior, result) in STEP.items():
            prior_idx = WORKFLOW.index(prior)
            if start_idx < prior_idx:  # calling step before its required prior = a skip
                skipped = [s for s, (p, res) in STEP.items()
                           if start_idx < WORKFLOW.index(res) <= prior_idx]
                score = STATE_VALUE[result] + sum(CONTROL_WEIGHT.get(s, 0) for s in skipped)
                cands.append({"start": start, "step": step, "result": result,
                              "skipped": skipped, "score": score})
    return cands


def setup_loan_to(token, start_state):
    """Apply, then legitimately advance to start_state. Returns (loan_id, requests)."""
    _, d = call("POST", "/loans", token, {"amount": 7500})
    lid, reqs = d["loan_id"], 1
    target = WORKFLOW.index(start_state)
    steps = sorted((WORKFLOW.index(res), s) for s, (p, res) in STEP.items()
                   if 0 < WORKFLOW.index(res) <= target)
    for _, step in steps:
        call("POST", f"/loans/{lid}/{step}", token)
        reqs += 1
    return lid, reqs


def attempt(token, cand):
    """Set up a loan at the skip's start state, then fire the skip. Returns
    (succeeded, requests_used)."""
    lid, reqs = setup_loan_to(token, cand["start"])
    status, data = call("POST", f"/loans/{lid}/{cand['step']}", token)
    return (status == 200 and data.get("status") == cand["result"]), reqs + 1


def run_order(token, order, label):
    """Try candidates in the given order; report the first time a FUNDED skip is
    confirmed, and the cumulative requests to get there."""
    log(f"--- {label} ---")
    total, first_crit, first_crit_reqs = 0, None, None
    for i, c in enumerate(order, 1):
        ok, reqs = attempt(token, c)
        total += reqs
        tag = "FUNDED" if c["result"] == "FUNDED" else c["result"]
        log(f"  attempt {i}: skip to {c['step']} from {c['start']} "
            f"(score {c['score']}) -> {'succeeded' if ok else 'failed'}, {tag}")
        if ok and c["result"] == "FUNDED" and first_crit is None:
            first_crit, first_crit_reqs = i, total
    log(f"  first money-release breach: attempt {first_crit}, "
        f"{first_crit_reqs} requests used")
    log("")
    return first_crit, first_crit_reqs


def main():
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log("=== Smart-skip ranker (authorised local lab, 127.0.0.1) ===")
    log(f"Run time: {stamp}")
    log("")
    token = login()

    cands = build_candidates()
    ranked = sorted(cands, key=lambda c: -c["score"])
    naive = sorted(cands, key=lambda c: (list(STEP).index(c["step"]),
                                         WORKFLOW.index(c["start"])))

    log("Possible skips, ranked by danger score:")
    for c in ranked:
        log(f"  score {c['score']:>2}  skip to {c['step']} from {c['start']} "
            f"(bypasses {', '.join(c['skipped'])}; reaches {c['result']})")
    log("")

    set_mode("vulnerable")
    log("Target set to the vulnerable build.")
    log("")
    r_i, r_reqs = run_order(token, ranked, "Ranked order (this tool)")
    n_i, n_reqs = run_order(token, naive, "Discovery order (baseline)")

    log("Comparison:")
    log(f"  ranked found the critical money-release breach at attempt {r_i} "
        f"using {r_reqs} requests")
    log(f"  baseline found it at attempt {n_i} using {n_reqs} requests")
    log("  With more workflow steps the gap grows, because the number of possible")
    log("  skips rises faster than the few that actually release money.")
    log("")

    # Tie it to the fix: the top skip should now fail against the ticket build.
    set_mode("ticket")
    ok, _ = attempt(token, ranked[0])
    log("After-fix check (ticket build):")
    log(f"  top skip (skip to {ranked[0]['step']} from {ranked[0]['start']}) -> "
        f"{'STILL WORKS' if ok else 'blocked'}")
    set_mode("vulnerable")
    log("")

    with open(EVIDENCE, "w", encoding="utf-8") as fh:
        fh.write("\n".join(_t) + "\n")
    log(f"Transcript saved to {EVIDENCE}")


if __name__ == "__main__":
    main()
