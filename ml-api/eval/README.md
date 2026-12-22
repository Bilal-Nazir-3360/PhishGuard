# Synthetic evaluation set

`eval_set.jsonl` contains 60 hand-written synthetic examples: English emails,
Roman Urdu SMS/WhatsApp-style messages, and URLs. The items are evaluation-only
and are never passed to model-training functions. Phishing examples use reserved
`.invalid` addresses or no links, and no real people or phone numbers are used.

The set is small and written by an LLM, so its metrics are only a lightweight
regression check—not a representative estimate of real-world performance. It
covers English and Roman Urdu only; Roman Urdu messages are evaluated with the
existing email predictor because the API has no separate SMS model.

From the `ml-api` directory, with saved URL and email model artifacts present,
run:

```powershell
python eval\run_eval.py
```

The script loads saved model artifacts directly and writes the baseline metrics
and misclassified samples to `eval/results_baseline.json`.
