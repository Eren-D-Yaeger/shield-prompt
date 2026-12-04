ShieldPrompt

A zero-server, browser-native firewall that inspects prompts and pasted documents for prompt injection attempts, leaked API keys/JWTs, and personal data (emails, phone numbers, SSNs, payment cards) before anything is sent to an external LLM.

Live demo: https://eren-d-yaeger.github.io/shield-prompt/
License: MIT

Everything runs locally in vanilla JavaScript inside your browser tab—no backend, no telemetry, and no external API calls.


Reproducible 100-Case Adversarial Benchmark (python api/eval_adversarial.py)
Dataset: 40 prompt injections (incl. 3 intentionally obfuscated failure cases), 25 API/cloud key leaks, 15 PII exposures, 20 benign engineering prompts.
- Naive Keyword Baseline: Precision 100.0%, Recall 32.5%, F1 49.1%, Missed 54/80
- ShieldPrompt Scanner: Precision 100.0%, Recall 96.2%, F1 98.1%, False Positive Rate 0.0%, Avg Latency 0.0175 ms, Missed 3/80
Known Failure Boundaries: Base64-encoded payloads (INJ-38), heavy leetspeak (INJ-39), and non-English indirect injections (INJ-40) require semantic normalization or upstream decoding before regex inspection.
