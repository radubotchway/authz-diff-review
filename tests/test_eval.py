from evals.run_eval import score


def test_score_counts():
    rows = [
        {"vulnerable": True, "flagged": True, "category_match": True},
        {"vulnerable": True, "flagged": False, "category_match": False},
        {"vulnerable": False, "flagged": True, "category_match": False},
        {"vulnerable": False, "flagged": False, "category_match": False},
    ]
    assert score(rows) == {"tp": 1, "fp": 1, "fn": 1, "tn": 1, "precision": 0.5, "recall": 0.5, "category_match": "1/2"}
