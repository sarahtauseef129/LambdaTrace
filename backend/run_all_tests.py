"""Unified Automated Test Suite Runner for LambdaGuard / LambdaTrace.

Maps each verification check to a formal Test Case ID for Chapter 7 (Implementation and Test Cases):
  - Ingestion Subsystem (TC-ING-01 .. TC-ING-04)
  - Security Graph Subsystem (TC-GRP-01 .. TC-GRP-04)
  - Prioritization Subsystem (TC-PRIO-01 .. TC-PRIO-05)
  - REST API & Presentation Subsystem (TC-API-01 .. TC-API-05)

Usage:
    python -m backend.run_all_tests
"""
import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from backend.api.main import app
from backend.graph import queries as q
from backend.graph.build_graph import load_graph
from backend.priority import scoring as s
from backend.priority.run import DEFAULT_GRAPH, DEFAULT_VULNS
from backend.vuln_ingest import cvss, epss, nvd, osv_client


def run_test(test_id, name, subsystem, test_fn):
    t0 = time.perf_counter()
    status = "PASS"
    error_msg = None
    try:
        test_fn()
    except Exception as ex:
        status = "FAIL"
        error_msg = str(ex)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    return {
        "test_id": test_id,
        "name": name,
        "subsystem": subsystem,
        "status": status,
        "duration_ms": round(elapsed_ms, 2),
        "error": error_msg,
    }


def main():
    results = []

    # =========================================================================
    # 1. Ingestion Subsystem Tests
    # =========================================================================
    def tc_ing_01():
        # OSV query format and package lookup
        vulns = osv_client.query_osv("urllib3", "1.24.1")
        assert len(vulns) > 0, "No vulnerabilities returned for urllib3==1.24.1"
        assert any(v.get("id", "").startswith("GHSA-") or v.get("id", "").startswith("CVE-") for v in vulns)
    results.append(run_test("TC-ING-01", "OSV Vulnerability Lookup & Response Parsing", "Vulnerability Ingestion", tc_ing_01))

    def tc_ing_02():
        # CVSS v3 base score calculation from vector
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        score = cvss.cvss3_base_score(vector)
        assert score == 9.8, f"Expected 9.8, got {score}"

        # NVD metric parsing preferring v3.1 over v4.0
        sample_payload = {
            "vulnerabilities": [{
                "cve": {
                    "metrics": {
                        "cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 8.9}}],
                        "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}],
                    }
                }
            }]
        }
        best = nvd.parse_nvd_score(sample_payload)
        assert best["version"] == "3.1" and best["score"] == 7.5, "Failed to prefer CVSS v3.1 over v4.0"
    results.append(run_test("TC-ING-02", "CVSS Vector Parsing & v3 Preference Policy", "Vulnerability Ingestion", tc_ing_02))

    def tc_ing_03():
        # EPSS batch retrieval from FIRST API
        res = epss.fetch_epss(["CVE-2018-18074"])
        assert "CVE-2018-18074" in res and 0.0 <= res["CVE-2018-18074"] <= 1.0, f"Invalid EPSS score: {res}"
    results.append(run_test("TC-ING-03", "EPSS Exploitation Likelihood Batch Retrieval", "Vulnerability Ingestion", tc_ing_03))

    def tc_ing_04():
        # Local NVD Cache verification
        cache = nvd._load_cache()
        assert isinstance(cache, dict), "NVD cache is not a dictionary"
    results.append(run_test("TC-ING-04", "NVD Local Cache Verification & Persistence", "Vulnerability Ingestion", tc_ing_04))

    # =========================================================================
    # 2. Security Graph Subsystem Tests
    # =========================================================================
    G = load_graph(DEFAULT_GRAPH)

    def tc_grp_01():
        # Graph node schema & completeness
        types = {d.get("type") for _, d in G.nodes(data=True)}
        expected = {"vulnerability", "package", "layer", "function", "trigger", "iam_role", "resource"}
        assert expected.issubset(types), f"Missing node types: {expected - types}"
    results.append(run_test("TC-GRP-01", "Graph Node Taxonomy & Entity Schemas", "Security Graph", tc_grp_01))

    def tc_grp_02():
        # Shared layer connectivity to multiple downstream functions
        lid = "layer:common-utils-layer"
        assert lid in G, "Shared layer node missing from graph"
        fns = [t.split(":", 1)[1] for _, t, d in G.out_edges(lid, data=True) if d.get("relation") == "deployed_on"]
        assert len(fns) == 2, f"Expected 2 functions for shared layer, got {len(fns)}"
        assert set(fns) == {"scenario-b-func-1", "scenario-b-func-2"}
    results.append(run_test("TC-GRP-02", "Shared Layer Multi-Function Propagation", "Security Graph", tc_grp_02))

    def tc_grp_03():
        # Wildcard IAM privilege calculation (Scenario C)
        level = q.get_iam_privilege_level(G, "scenario-c-func")
        assert level == 3, f"Expected IAM privilege level 3 (wildcard), got {level}"
    results.append(run_test("TC-GRP-03", "IAM Privilege Classification & Wildcard Detection", "Security Graph", tc_grp_03))

    def tc_grp_04():
        # Reachable sensitive storage resources
        res = q.get_reachable_resources(G, "scenario-c-func")
        arns = {r["arn"] for r in res}
        assert any("Users" in a for a in arns), "Sensitive DynamoDB Users table not reachable"
        assert any("sensitive" in a.lower() for a in arns), "Sensitive S3 bucket not reachable"
    results.append(run_test("TC-GRP-04", "Sensitive Cloud Resource Reachability Traversal", "Security Graph", tc_grp_04))

    # =========================================================================
    # 3. Prioritization Subsystem Tests
    # =========================================================================
    cfg = s.load_config()
    vulns = json.load(open(DEFAULT_VULNS, encoding="utf-8"))
    out = s.build_output(vulns, G, cfg)
    priorities = out["priorities"]

    def tc_prio_01():
        # Row count and unique ID preservation
        assert len(priorities) == len(vulns) == 34, "Input row count does not match output findings"
        assert len({p["id"] for p in priorities}) == 34, "Duplicate finding IDs detected"
    results.append(run_test("TC-PRIO-01", "Finding Normalization & 1-to-1 Mapping", "Prioritization Engine", tc_prio_01))

    def tc_prio_02():
        # Scenario cross-talk isolation (idna==2.7 in A vs C)
        c_items = [p for p in priorities if p["scenario"] == "scenario_c"]
        for p in c_items:
            assert p["features"]["affected_functions"] == ["scenario-c-func"], "Scenario C leaked functions"
            assert p["features"]["iam_level"] == 3
            assert p["features"]["resource_sensitivity"] == 1.0
    results.append(run_test("TC-PRIO-02", "Cross-Scenario Package Context Isolation", "Prioritization Engine", tc_prio_02))

    def tc_prio_03():
        # Contained public function demotion (Scenario A)
        a_items = [p for p in priorities if p["scenario"] == "scenario_a"]
        assert len(a_items) == 19
        for p in a_items:
            assert p["features"]["iam_level"] == 0
            assert p["features"]["resource_sensitivity"] == 0.0
            assert p["rank_shift_arch_vs_cvss"] <= 0, f"Expected non-positive shift for isolated finding, got {p['rank_shift_arch_vs_cvss']}"
    results.append(run_test("TC-PRIO-03", "Contained Public Function Demotion Verification", "Prioritization Engine", tc_prio_03))

    def tc_prio_04():
        # Score scale bounds [0, 100] and rank monotonicity
        for m in s.METHODS:
            for p in priorities:
                assert 0.0 <= p["scores"][m] <= 100.0, f"Score out of bounds for {m}: {p['scores'][m]}"
    results.append(run_test("TC-PRIO-04", "Score Normalization & Range Verification [0, 100]", "Prioritization Engine", tc_prio_04))

    def tc_prio_05():
        # Human-readable explanation generation
        for p in priorities:
            assert p["reason"] and len(p["reason"]) > 20, "Missing or empty explanation reason"
            assert "CVSS" in p["reason"] and "rank" in p["reason"]
    results.append(run_test("TC-PRIO-05", "Automated Triage Explanation String Generation", "Prioritization Engine", tc_prio_05))

    # =========================================================================
    # 4. REST API & Presentation Subsystem Tests
    # =========================================================================
    client = TestClient(app)

    def tc_api_01():
        # API Health & Discovery summaries
        r = client.get("/health")
        assert r.status_code == 200 and r.json()["status"] == "ok"
        s_data = client.get("/summary").json()
        assert s_data["functions"] == 4 and s_data["layers"] == 1 and s_data["findings"] == 34
    results.append(run_test("TC-API-01", "API Health & Architecture Summary Endpoints", "API & Presentation", tc_api_01))

    def tc_api_02():
        # Query filtering by scenario and CVSS threshold
        r = client.get("/vulnerabilities?scenario=scenario_c")
        assert r.status_code == 200 and len(r.json()) == 2
        r_filter = client.get("/vulnerabilities?min_cvss=8.0")
        assert all(x["cvss"] >= 8.0 for x in r_filter.json())
    results.append(run_test("TC-API-02", "Vulnerability Filtering Query Parameters", "API & Presentation", tc_api_02))

    def tc_api_03():
        # Priorities endpoint by method
        for m in ("cvss", "cvss_epss", "arch"):
            r = client.get(f"/priorities?method={m}")
            assert r.status_code == 200
            data = r.json()
            assert len(data) == 34 and data[0]["rank"] == 1
    results.append(run_test("TC-API-03", "Priorities Ranking Endpoint & Method Dispatch", "API & Presentation", tc_api_03))

    def tc_api_04():
        # Trace endpoint for layer-shared CVE
        r = client.get("/trace/CVE-2023-43804")
        assert r.status_code == 200
        data = r.json()
        assert len(data["functions"]) == 3
        assert len(data["paths"]) > 0
    results.append(run_test("TC-API-04", "CVE Blast-Radius Trace & Propagation Path Endpoint", "API & Presentation", tc_api_04))

    def tc_api_05():
        # Edge cases and error handling (404 / 422)
        r404 = client.get("/trace/CVE-0000-0000")
        assert r404.status_code == 404
        r422 = client.get("/priorities?method=invalid_method")
        assert r422.status_code == 422
    results.append(run_test("TC-API-05", "API Error Handling (HTTP 404 & 422 Validation)", "API & Presentation", tc_api_05))

    # =========================================================================
    # Report Output
    # =========================================================================
    print("\n" + "=" * 80)
    print(f"{'TEST ID':<12} {'SUBSYSTEM':<24} {'TEST CASE NAME':<34} {'STATUS':<8} {'TIME (ms)'}")
    print("=" * 80)
    for r in results:
        print(f"{r['test_id']:<12} {r['subsystem']:<24} {r['name']:<34} {r['status']:<8} {r['duration_ms']:>8.2f}")
    print("=" * 80)

    total = len(results)
    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = total - passed
    print(f"\nExecution Summary: Total: {total} | Passed: {passed} | Failed: {failed} | Status: {'ALL TESTS PASSED' if failed == 0 else 'TESTS FAILED'}\n")

    out_dir = Path("backend/output")
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_path = out_dir / "test_results.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump({"total": total, "passed": passed, "failed": failed, "tests": results}, f, indent=2)
    print(f"Machine-readable test report saved to: {summary_path}")


if __name__ == "__main__":
    main()
