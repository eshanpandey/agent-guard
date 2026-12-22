# Contributing

The most useful thing you can send is a real command that RogueStop judged wrongly. [Open an issue](https://github.com/eshanpandey/roguestop/issues/new/choose), with secrets removed. If it is a way to get past RogueStop on purpose, follow [SECURITY.md](SECURITY.md) instead.

## Change the code

You need Python 3.10 or newer.

```bash
git clone https://github.com/eshanpandey/roguestop
cd roguestop
python3 -m venv .venv            # Windows: python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
roguestop replay
```

To try a command without running it: `roguestop check "git push --force"`.

## Pull requests

- Keep each one to a single change.
- For a detection change, add two tests: the dangerous case is stopped, and a similar harmless command still goes through.
- Don't change the version number. Merging a new version to `main` publishes it.
- Don't add test data or rules copied from a project whose licence doesn't allow it.
- A new incident goes in `src/roguestop/scenarios/incidents.yaml`, with its public source link.

Contributions are under the project's [Apache 2.0 licence](LICENSE).
