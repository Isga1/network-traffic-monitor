from backend.retention import merge, participation, chart_evidence
from types import SimpleNamespace


def test_retention_intervals_are_independent_of_plot_and_filter_counts():
    def row(a, b, ready, raw):
        return dict(coverage_start=a, coverage_end=b, coverage_source="file_birthtime",
                    metadata_available=True, packet_index_status="ready" if ready else "unavailable",
                    raw_path=raw, raw_layer=raw, grains="60", raw_missing=not raw)
    scope = SimpleNamespace(low=(100, 1), high=(140, 0), requested=["exact-nanosecond", "end"],
                            segments=[row(130, 140, True, None), row(100, 110, True, "L0"),
                                      row(110, 120, False, "L1")])
    result = dict(interval_seconds=1,items=[
        {"bucket_start":"1970-01-01T00:01:41Z","state":"zero"},
        {"bucket_start":"1970-01-01T00:02:01Z","state":"gap"},
        {"bucket_start":"1970-01-01T00:02:02Z","state":"pending"},
    ])
    chart_evidence(scope, result)
    spans = result["retention"]
    assert spans["packets"] == [[100.000000001,110],[130,140]]
    assert spans["flows"] == [[100.000000001,120],[130,140]]
    assert spans["L1"] == [[110,120]] and spans["raw_missing"] == [[130,140]]
    assert spans["gap"] == [[121,122]] and spans["pending"] == [[122,123]]
    assert result["participation"]["ranges"] == [[101,102]]
    actual = participation(scope,"packets",lambda r:r["packet_index_status"]=="ready")
    assert actual["status"] == "partial" and actual["missing_count"] == 1
    scope.segments[0]["coverage_source"] = "unconfirmed"
    assert participation(scope,"packets",lambda r:True)["unknown_count"] == 1
    assert merge([(1, 2),(3, 4),(2, 3)]) == [[1,4]]
