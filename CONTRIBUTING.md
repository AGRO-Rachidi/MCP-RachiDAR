# Contributing

Bug reports, false positives and questions are all welcome, **in English or French**, from beginners
too. A false positive on real traffic is the most useful thing you can send us.

## Rules

1. **Never attach real traffic.** Captures hold personal data and passwords. Describe the case or
   rebuild it with made-up traffic. For a vulnerability, follow [SECURITY.md](SECURITY.md).
2. **No offensive code** outside `targets/`, and no test against a network you do not own.
3. **No invented figure.** A number in the documentation comes from a script in the repository. If
   you change a detection, give the score before (A) and after (B).
4. **Every fix has a test** that fails without it.
5. **No new dependency** without saying why that one, and what else you considered.
6. Code comments are in French and explain *why*. We can translate yours.
7. If an AI assistant helped you, say so. You remain responsible for what you submit.

## Run the checks

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-ci.lock
pytest -q
python3 scripts/evaluer_corpus.py
sigma check rules/sigma/*.yml
python3 scripts/controle_fuites.py
```

Contributions are accepted under the [Apache 2.0 license](LICENSE). By taking part you agree to the
[code of conduct](CODE_OF_CONDUCT.md).
