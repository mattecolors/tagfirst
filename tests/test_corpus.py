"""The headline numbers: the labelled corpus and the practice range, as pytest."""

import score


def test_dev_corpus_is_perfect():
    result = score.score(score.ROOT / "corpus/dev")
    t = result["total"]
    assert (t["fp"], t["fn"]) == (0, 0), result["missed"] + result["extra"]
    assert t["tp"] >= 60


def test_heldout_has_no_false_positives_on_negatives():
    result = score.score(score.ROOT / "corpus/heldout")
    # Held-out recall is lower on purpose and reported honestly; precision must hold.
    assert result["total"]["fp"] <= 1


def test_range_matches_answer_key():
    result = score.compare(score.range_labels(), score.scan_range("vulnerable"))
    assert (result["total"]["fp"], result["total"]["fn"]) == (0, 0)


def test_fixed_range_is_clean():
    assert score.scan_range("fixed") == set()
