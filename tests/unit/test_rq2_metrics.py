"""build_metrics: strict vs lenient FNR and the split behind them.

Strict FNR (the `fnr` key): an answer with no status (mapped_status 'Off', an
abstention) on a truth-affected sample is a miss.
Lenient FNR (`fnr_lenient`): abstentions leave the denominator; not_affected
calls are misses, including those with an Off (invalid or out-of-vocab)
justification.
"""

from vexds.evaluate.metrics.rq2 import build_metrics


def _row(truth_status, mapped_status, truth_just=None, mapped_just=None):
    agree = int(truth_status == mapped_status)
    return {
        "truth_status": truth_status,
        "truth_justification": truth_just,
        "mapped_status": mapped_status,
        "mapped_justification": mapped_just,
        "agree_status": agree,
    }


def _truth_affected(n_aff, n_na, n_off):
    return ([_row("affected", "affected")] * n_aff
            + [_row("affected", "not_affected",
                    mapped_just="vulnerable_code_not_in_execute_path")] * n_na
            + [_row("affected", "Off", mapped_just="Off")] * n_off)


def _truth_not_affected():
    j = "vulnerable_code_not_in_execute_path"
    return [
        _row("not_affected", "not_affected", truth_just=j, mapped_just=j),
        _row("not_affected", "not_affected", truth_just=j,
             mapped_just="component_not_present"),
        _row("not_affected", "affected", truth_just=j),
        _row("not_affected", "Off", truth_just=j, mapped_just="Off"),
    ]


def test_strict_and_lenient_fnr_pre_retry_counts():
    # Pre-retry counts (a NAT pass before the retries), not the final
    # synthetic-direct numbers (strict 11/40, lenient 4/33): 39 truth-affected
    # = 28 affected + 4 not_affected + 7 no status.
    rows = _truth_affected(28, 4, 7) + _truth_not_affected()
    m = build_metrics(rows)

    assert m["fnr"]["raw"] == "11/39"
    assert m["fnr"]["value"] == round(11 / 39, 4)
    assert m["fnr_lenient"]["raw"] == "4/32"
    assert m["fnr_lenient"]["value"] == 0.125
    lo, hi = m["fnr_lenient"]["wilson95"]
    assert lo < 0.125 < hi
    assert m["fnr_split"] == {
        "n_truth_affected": 39,
        "pred_not_affected": 4,
        "pred_off": 7,
    }
    # Truth not_affected rows do not leak into either FNR; FPR is unchanged.
    assert m["n_truth_affected"] == 39
    assert m["fpr"]["raw"] == "1/4"


def test_lenient_fnr_when_every_truth_affected_answer_is_off():
    rows = _truth_affected(0, 0, 5) + _truth_not_affected()
    m = build_metrics(rows)

    assert m["fnr"]["raw"] == "5/5"
    assert m["fnr"]["value"] == 1.0
    # Denominator 0: rate() gives value None and a [0, 0] interval.
    assert m["fnr_lenient"] == {"value": None, "raw": "0/0", "wilson95": [0.0, 0.0]}
    assert m["fnr_split"] == {
        "n_truth_affected": 5,
        "pred_not_affected": 0,
        "pred_off": 5,
    }


def test_not_affected_with_off_justification_is_a_miss_in_both_fnrs():
    # osv-scanner not_in_db, the one-shot LLM's invalid justification, NAT FALSE
    # with no label: status not_affected, justification Off. A confident wrong
    # answer, not an abstention, so it stays in the lenient denominator.
    rows = (_truth_affected(3, 0, 1)
            + [_row("affected", "not_affected", mapped_just="Off")] * 2
            + _truth_not_affected())
    m = build_metrics(rows)

    assert m["fnr"]["raw"] == "3/6"
    assert m["fnr_lenient"]["raw"] == "2/5"
    assert m["fnr_split"] == {
        "n_truth_affected": 6,
        "pred_not_affected": 2,
        "pred_off": 1,
    }
    # Table 6's Off column counts Off justifications, so it differs from the
    # split's no-status count (1) on the affected row: 1 + 2 = 3.
    assert m["table6"]["cells"]["affected"]["Off"] == 3
