from authzreview.diff import parse_diff
from authzreview.rules import review_rules
from evals.run_eval import load_cases


def test_dev_split_baseline():
    """The rules were written against the dev split, so they should pass it exactly."""
    for name, diff_text, meta in load_cases():
        if meta["split"] != "dev":
            continue
        findings = review_rules(parse_diff(diff_text))
        assert bool(findings) == meta["vulnerable"], name
        if meta["vulnerable"]:
            assert meta["category"] in {f.category for f in findings}, name


def test_untouched_route_is_not_reported():
    diff = """diff --git a/app/r.py b/app/r.py
--- a/app/r.py
+++ b/app/r.py
@@ -1,4 +1,5 @@
 @router.get("/items/{item_id}")
 def get_item(item_id: int, db=Depends(get_db)):
     return db.get(Item, item_id)
+# trailing comment
"""
    assert review_rules(parse_diff(diff)) == []
