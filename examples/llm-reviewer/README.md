# LLM session reviewer

The **on-demand** half of Mirage's LLM integration (the other halves:
`connectors.llm`, the in-product post-ban analyst, and
`tools/bench_model.py`, the offline decision-model bench). One rule
governs all of them: the request path stays deterministic — no model in
the decide loop, ever.

This script reads `/api/events`, groups sessions, and asks an
OpenAI-compatible LLM to triage for a human operator. Read-only by
construction: GETs to the console, one POST to the LLM. It never
revokes, bans, or writes anything, and says so in every report.

```sh
# against a live mirage serve (dashboard on 8196):
python3 review.py --base http://127.0.0.1:8196 --token "$DASHBOARD_TOKEN"

# any OpenAI-compatible endpoint (Groq, AI Studio, Mistral, OpenRouter
# :free, local Ollama — see the providers guide for the free paths):
OPENAI_API_KEY=... MIRAGE_LLM_BASE_URL=https://your-endpoint \
MIRAGE_LLM_MODEL=your-model python3 review.py --token "$DASHBOARD_TOKEN"

# the plumbing test used without a key — canned completion, full pipeline:
python3 review.py --base http://127.0.0.1:8196 --token "$DASHBOARD_TOKEN" --mock-llm
```

The pipeline (fetch → per-session rollup → prompt → strict-JSON parse →
report) is exercised end-to-end by the mock run above against a live
serve (`tools/test_llm_reviewer.sh`, also a CI step); the quality of a
real run depends on the model you point it at. Failures are reported,
never guessed around.
