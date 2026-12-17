# setup-zig

Install an exact Zig release on a GitHub Actions runner and add it to
`PATH`. This action runs on Node 24 and has no package dependencies.

```yaml
steps:
  - uses: actions/checkout@v7
  - uses: OrchEngine/setup-zig@v1
    with:
      version: 0.17.1
  - run: zig build
```

## Inputs

| Input | Description |
| --- | --- |
| `version` | Exact release (`0.17.1`), the current nightly build addressed by its exact version string (`0.17.0-dev.1465+8b2d0ce21`), `master` for the latest nightly, or `latest` for the latest release. When empty, the version is read from `minimum_zig_version` in `build.zig.zon`, falling back to `latest`. Older nightly builds are not resolved, because only the current nightly appears in Zig's download index. |
| `mirror` | Base URL of one Zig mirror (https only; must not be ziglang.org). When set, the download index and the archive are fetched only from this mirror and ziglang.org is never contacted. |

## Outputs

| Output | Description |
| --- | --- |
| `version` | The installed Zig version |
| `zig-path` | The absolute path to the Zig executable |
| `cache-hit` | Whether Zig was reused from the runner tool cache |

## How it works

- The requested version is resolved against Zig's download index
  (`https://ziglang.org/download/index.json`, or `<mirror>/index.json` when
  `mirror` is set).
- Without `mirror`, the archive is downloaded from up to three shuffled
  community mirrors, falling back to ziglang.org. With `mirror`, it is
  downloaded from that mirror only. Each attempt is size-limited to the exact
  byte count published in the index.
- Before use, the archive must pass three checks: exact byte size,
  SHA-256 against the index, and Zig's minisign signature (including the
  signed archive filename in the trusted comment).
- Verified installs are kept in `$RUNNER_TOOL_CACHE/zig/<version>/<target>`
  behind a marker file. Concurrent jobs racing the same install are
  serialized with a heartbeat lock, and the installed compiler must report
  the expected `zig version` before it is published to `PATH`.
- Repeat jobs on a persistent (self-hosted) runner reuse the tool cache;
  no re-download happens while the cached install validates.

This action deliberately does not manage Zig's global/local cache
directories (`ZIG_GLOBAL_CACHE_DIR` / `ZIG_LOCAL_CACHE_DIR`). Set those in
your workflow if you want cross-run caching.

### Proxy runners

If the runner requires a proxy, the standard `HTTP_PROXY`, `HTTPS_PROXY`
and `NO_PROXY` variables are honored when the Node 24 runtime can enable
them dynamically. On older runtimes set `NODE_USE_ENV_PROXY: "1"` on the
step.

## Development

```sh
node --test main.test.mjs
```

The test suite covers version/target resolution, mirror candidate
selection, size-limited downloads against a local server, minisign
verification (valid, tampered, and malformed signatures), cache-marker
validation, and the install lock.

## License

MIT. See [LICENSE](LICENSE).
