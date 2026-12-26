# Contributing

Changes are welcome. Before you open a pull request:

```console
$ ruff check .
$ ruff format .
$ mypy
$ pytest
```

- No network calls at runtime, ever; the test suite blocks the network.
- Never execute, import, unpickle or extract what is inspected.
- Fixtures are synthetic and tiny, generated in the test. Never put a credential-shaped string in the repository.
- Every sample of output in the README comes from a real run of the demo.
