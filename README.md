# dockerfile-check

A dependency-free, advisory Dockerfile linter for a few high-signal hardening issues: mutable/unpinned base image tags, no non-root `USER`, secret-like `ARG`/`ENV` names, and local `ADD` where `COPY` is clearer.

## Install and run

Requires Python 3.10 or newer.

```sh
python -m pip install .
dockerfile-check Dockerfile
dockerfile-check Dockerfile --json
```

Exit codes: `0` no findings, `1` one or more findings, `2` file/read error. JSON/text output reports locations and rule identifiers; messages never include values assigned to suspected secret variables. A file-level missing-user finding uses line `0` in JSON. This is a deliberately small heuristic linter, not a full Dockerfile parser or substitute for image scanning, build policy, or secret management. Review findings in the context of your image and threat model.

## Development

```sh
python -m unittest discover -s tests -v
```

MIT License. See `LICENSE`.
