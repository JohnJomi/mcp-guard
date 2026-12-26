# Releasing

These steps are for the owner, on macOS with zsh and [uv](https://docs.astral.sh/uv/). They use
0.1.0; put in the new version for a later release. A version on PyPI can never be uploaded again
with other contents, so do the checks first.

## Before
1. The GitHub repository is called `mcp-tool-scan`, because the links on PyPI use that name.
2. The version is right in `pyproject.toml`, in the tests that name it, and in the README. After a
   change of the version, run `uv lock`.
3. You are on an up-to-date `main`, and `git status --short` prints nothing. If GitHub Actions can run, CI
   is green; if not, the checks below are the only ones.

## Check and build
```
make test lint typecheck
uv build --clear
tar -tzf dist/mcp_tool_scan-0.1.0.tar.gz
unzip -l dist/mcp_tool_scan-0.1.0-py3-none-any.whl
uvx twine check --strict dist/*
```

`dist/` must hold these two files, and they must hold only the code in `src/`, the README, the
licence, `pyproject.toml`, `.gitignore` and the metadata. Git ignores `dist/`.

## Upload
Make an API token at <https://pypi.org/manage/account/token/>. The first upload needs a token for
the whole account, because the project does not exist on PyPI yet.

Never commit the token, never write it in a file here, and never type it as part of a command
(`--token ...` or `UV_PUBLISH_TOKEN=...`): zsh saves commands in its history. Let zsh ask for it.
Run these lines one at a time, and paste the token when the first one asks. It is not shown.

```
read -rs "UV_PUBLISH_TOKEN?PyPI token: "
export UV_PUBLISH_TOKEN
uv publish
unset UV_PUBLISH_TOKEN
```

`uv publish` uploads what is in `dist/`. After the first upload, delete the account token on PyPI,
and make one that is only for `mcp-tool-scan` for the next release.

## Afterwards
1. Look at <https://pypi.org/project/mcp-tool-scan/>: the version, the text and the links.
2. Try the package from an empty folder outside the clone. PyPI may need a minute.

   ```
   cd "$(mktemp -d)"
   echo '{"tools": []}' > snapshot.json
   uvx --refresh mcp-tool-scan@0.1.0 check snapshot.json; echo "exit code $?"
   ```

   The report must say `"scanner_version": "0.1.0"`, and the exit code must be 0.
3. Go back to the clone, and tag the commit that you built from.

   ```
   git tag -a v0.1.0 -m "mcp-tool-scan 0.1.0"
   git push origin v0.1.0
   ```
