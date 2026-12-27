from __future__ import annotations

import numpy as np

from app.models import _make_url_classifier


def test_url_classifier_has_one_calibrated_classifier() -> None:
    model = _make_url_classifier()
    model.estimator.set_params(n_estimators=2, n_jobs=1)
    model.set_params(n_jobs=1)
    features = np.arange(40, dtype=float).reshape(20, 2)
    labels = np.tile([0, 1], 10)

    model.fit(features, labels)

    assert len(model.calibrated_classifiers_) == 1
