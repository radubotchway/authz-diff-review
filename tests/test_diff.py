from authzreview.diff import parse_diff

DIFF = """diff --git a/app/x.py b/app/x.py
--- a/app/x.py
+++ b/app/x.py
@@ -10,3 +10,4 @@
 keep_one
-removed
+added_one
+added_two
 keep_two
\\ No newline at end of file
"""


def test_new_side_line_numbers():
    (change,) = parse_diff(DIFF)
    assert change.path == "app/x.py"
    assert [(ln.number, ln.text, ln.added) for ln in change.lines] == [
        (10, "keep_one", False),
        (11, "added_one", True),
        (12, "added_two", True),
        (13, "keep_two", False),
    ]


def test_deleted_file_is_skipped():
    diff = "diff --git a/old.py b/old.py\n--- a/old.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-gone\n"
    assert parse_diff(diff) == []
