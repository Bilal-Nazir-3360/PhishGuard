# Synthetic evaluation set

`eval_set.jsonl` contains 60 hand-written synthetic examples: English emails,
Roman Urdu SMS/WhatsApp-style messages, and URLs. `dev_set.jsonl` contains 40
additional synthetic examples with different email and SMS scenarios. Both sets
are evaluation-only and are never passed to model-training functions. Phishing
examples use reserved `.invalid` addresses or no links, and no real people or
phone numbers are used.

The set is small and written by an LLM, so its metrics are only a lightweight
regression check—not a representative estimate of real-world performance. It
covers English and Roman Urdu only; Roman Urdu messages are evaluated with the
existing email predictor because the API has no separate SMS model.

From the `ml-api` directory, with saved URL and email model artifacts present,
run the original evaluation set:

```powershell
python eval\run_eval.py
```

The default remains `eval_set.jsonl` and writes the baseline to
`eval/results_baseline.json`. Select the development set and a separate output
file with:

```powershell
python eval\run_eval.py --set dev_set.jsonl --out eval\results_dev.json
```

`--set` accepts `eval_set.jsonl` or `dev_set.jsonl`; `--out` accepts a results
JSON path. The script loads saved artifacts directly and does not train models.
To compare cleaned text with the saved email TF-IDF vocabulary across both sets,
run:

```powershell
python eval\vocab_coverage.py
```
