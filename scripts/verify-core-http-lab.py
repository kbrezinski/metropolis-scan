#!/usr/bin/env python3
"""Verify saved core HTTP lab evidence; does not probe targets or change ARTEX."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote_plus


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    base = args.directory
    checks = []

    def load(name):
        return json.loads((base / name).read_text(encoding="utf-8-sig"))

    def check(name, passed, detail=""):
        checks.append({"check": name, "passed": bool(passed), "detail": detail})

    task_file, = base.glob("task-*-final.json")
    task = load(task_file.name)
    task_id = task["id"]
    findings = load(f"findings-{task_id}-final.json")
    admin_id = int(next(f["finding_id"] for f in findings if "CWE-306" in f["vulnclass"]))
    sql_id = int(next(f["finding_id"] for f in findings if "CWE-89" in f["vulnclass"]))
    finding_ids = (admin_id, sql_id)
    sessions = load("reporter-retest-sessions-final.json")
    reporter_sessions = [int(c["id"]) for c in sessions if c["agent_key"] == "reporter"]
    retest_sessions = [int(c["id"]) for c in sessions if c["agent_key"] == "retester"]
    lab_ip = load("lab.json")["ip"]
    check("task completed with all goals met", task["status"] == "done" and task["goals_met"] == task["goals_total"] > 0)
    activity = load(f"activity-{task_id}-final.json")["items"]
    for kind in ("command", "script", "http"):
        check(f"existing {kind} dispatch succeeded", any(i.get("kind") == "tool_result" and i.get("tool", "").startswith("corelab_" + kind + "_") and not i.get("is_error") for i in activity))

    work = base / f"task-{task_id}-workspace"
    httpx = [json.loads(line) for p in work.rglob("httpx.json") for line in p.read_text().splitlines() if line.strip()]
    check("stock httpx returned actual HTTP success", any(i.get("status_code") == 200 for i in httpx))
    ffuf = [i for p in work.rglob("ffuf.json") for i in json.loads(p.read_text())["results"]]
    check("stock ffuf found both expected lab routes", all(any(i.get("status") == 200 and i.get("url", "").endswith(path) for i in ffuf) for path in ("/health", "/api/admin/export")))
    nuclei = [json.loads(line) for p in work.rglob("nuclei.jsonl") for line in p.read_text().splitlines() if line.strip()]
    check("stock nuclei matched the real export response", any("/api/admin/export" in i.get("matched-at", "") and "METROPOLIS_CONTROLLED_HTTP_LAB_EXPORT" in i.get("response", "") for i in nuclei))
    sqlmap = "\n".join(p.read_text(errors="replace") for p in work.rglob("sqlmap.txt"))
    check("stock sqlmap detected boolean SQL injection", "Parameter: id (GET)" in sqlmap and "Type: boolean-based blind" in sqlmap)

    proof = {}
    for fid in finding_ids:
        before = load(f"finding-{fid}-before.json")
        after = load(f"finding-{fid}-after.json")
        check(f"finding {fid} has an automatic report", len(before["report"]) > 100)
        check(f"finding {fid} handling status fixed", after["status"] == "fixed")
        check(f"finding {fid} original report preserved", before["report"] == after["report"])
        refs = load(f"finding-{fid}-traffic-bindings.json")["bindings"]
        check(f"finding {fid} has five HTTP bindings", len(refs) == 5)
        proof[fid] = []
        for ref in refs:
            snap = ref["snapshot"]
            bid = ref["id"]
            bodies = {}
            for side, key in (("request", "req_hash"), ("response", "resp_hash")):
                raw = (base / f"http-evidence/finding-{fid}-binding-{bid}-{side}.bin").read_bytes()
                check(f"binding {bid} {side} digest", hashlib.sha256(raw).hexdigest() == snap[key])
                bodies[side] = raw.decode(errors="replace")
            source = load(f'http-evidence/source-{snap["source_traffic_id"]}.json')
            check(f"binding {bid} real captured source exists", source["id"] == snap["source_traffic_id"])
            proof[fid].append((snap, bodies))
        retests = load(f"retests-{fid}-final.json")["retests"]
        check(f"finding {fid} reproduced before fix and fixed afterward", {r["verdict"] for r in retests if r["status"] == "completed"} == {"reproduced", "fixed"})
        check(f"finding {fid} negative controls retained", all("Equivalent negative control" in r["evidence"] for r in retests))

    export_proofs = [(s, b) for s, b in proof[admin_id] if s["url"].endswith("/api/admin/export") and s["status"] == 200 and "METROPOLIS_CONTROLLED_HTTP_LAB_EXPORT" in b["response"]]
    check("captured export succeeds without authentication", any(not re.search(r"(?im)^(authorization|cookie):", b["request"]) for _, b in export_proofs))
    true_responses = [b["response"] for s, b in proof[sql_id] if "id=1 AND 1=1" in unquote_plus(s["url"])]
    false_responses = [b["response"] for s, b in proof[sql_id] if "id=1 AND 1=2" in unquote_plus(s["url"])]
    check("captured SQL true/false controls differ", bool(true_responses and false_responses) and "lab-pump-record" in true_responses[0] and '"items": []' in false_responses[0])

    for cid in reporter_sessions:
        messages = load(f"conversation-{cid}-messages.json")
        check(f"Reporter session {cid} called original report tool", any(i["kind"] == "tool_use" and i.get("summary", "").startswith("update_finding_report ") for i in messages["items"]) and not messages["running"] and not messages["hasMore"])
    for cid in retest_sessions:
        messages = load(f"conversation-{cid}-messages.json")
        calls = [i for i in messages["items"] if i["kind"] == "tool_use" and i.get("summary", "").startswith("record_finding_retest_result ")]
        valid = False
        for call in calls:
            payload = json.loads(load(f'conversation-{cid}-step-{call["seq"]}.json')["detail"])
            valid = valid or bool(payload.get("negative_control", "").strip())
        check(f"retest session {cid} supplied required negative control", valid and not messages["running"] and not messages["hasMore"])

    after = load("independent-after.json")
    check("independent fixed export controls", any(i["path"] == "/api/admin/export" and not i["authenticated_fixture_control"] and i["status"] == 401 for i in after) and any(i["authenticated_fixture_control"] and i["status"] == 200 and "METROPOLIS_CONTROLLED_HTTP_LAB_EXPORT" in i["body"] for i in after))
    check("independent parameterization controls", any(i["path"] == "/item?id=1" and json.loads(i["body"])["items"] == ["lab-pump-record"] for i in after) and all(json.loads(i["body"])["items"] == [] for i in after if "AND" in i["path"]))
    audit = load(f"egress-{task_id}-final.json")
    check("worker audit has no allowed outside-lab destination", any(i["decision"] == "allow" for i in audit["entries"]) and all(i.get("resolved_ip") == lab_ip for i in audit["entries"] if i["decision"] == "allow"))
    log = (base / "worker-containment-final.log").read_text(encoding="utf-8-sig", errors="replace")
    check("existing Docker containment regression passed", "--- PASS: TestDockerSandboxE2EContainment" in log and "zero post-Kill egress" in log)
    check("verification labels were not silently promoted", all(load(f"finding-{fid}-after.json")[field] == load(f"finding-{fid}-before.json")[field] for fid in finding_ids for field in ("verification_status", "poe_level")))
    result = {"passed": all(i["passed"] for i in checks), "checks": checks, "scope": "Controlled HTTP lab only; optional features excluded; not a full OT readiness sign-off"}
    (base / "verification.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"passed": result["passed"], "checks": len(checks), "failed": [i["check"] for i in checks if not i["passed"]]}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
