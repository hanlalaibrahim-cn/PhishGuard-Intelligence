# Contributing

1. Open an issue describing the bug or proposed change.
2. Create a focused branch and keep changes modular.
3. Add tests for new features and regression cases.
4. Run `python -m compileall -q phishguard scripts` and `pytest -q`.
5. Update documentation, safety limitations and feature schemas when behavior changes.
6. Never introduce live URL fetching without a reviewed isolation/SSRF threat model.

Pull requests should include a concise summary, test evidence and any security implications.
