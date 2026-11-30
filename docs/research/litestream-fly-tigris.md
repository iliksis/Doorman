# Litestream on Fly with Tigris

Research for issue #8. Researched 2026-11-30 against **Litestream v0.5.18** (latest release, 2026-11-03). Code references are pinned to the `v0.5.18` tag of `benbjohnson/litestream`.

Doorman setup assumed: one Fly Machine, one volume at `/data`, database at `/data/auth.db`, .NET 10 + EF Core + Microsoft.Data.Sqlite, WAL mode.

## TL;DR

- Run Litestream as the container entrypoint and let it start the app: `litestream replicate -exec "dotnet Doorman.dll"`. Litestream forwards SIGINT/SIGTERM to the child, waits for it, does a final sync, then exits. When the app exits on its own, Litestream shuts down too.
- Restore-on-start no longer needs a wrapper script. Since **v0.5.6**, `replicate` has `-restore-if-db-not-exists` (or `restore-if-db-not-exists: true` per DB in the config). It restores only when the db file is missing, treats "no backup yet" as success, and finishes **before** the `-exec` child starts. The classic two-step `litestream restore -if-db-not-exists -if-replica-exists /data/auth.db` still works.
- Tigris: `fly storage create` sets `BUCKET_NAME`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_ENDPOINT_URL_S3` as app secrets. Put the endpoint in `litestream.yml` (`endpoint: fly.storage.tigris.dev` or `t3.storage.dev`, `region: auto`), not via `AWS_ENDPOINT_URL_S3`. Since v0.5.4 Litestream auto-detects Tigris and applies the right S3 settings.
- Microsoft.Data.Sqlite does **not** set SQLite's native `busy_timeout`. It retries busy/locked errors itself (sleeping 150 ms) up to `CommandTimeout` (default 30 s). That covers Litestream's short checkpoint locks. Adding `PRAGMA busy_timeout = 5000` per Litestream's tips is optional extra safety. EF Core creates new databases in WAL mode already.
- Fly's default `kill_timeout` is **5 s**, but Litestream's shutdown can take up to 30 s (`shutdown-timeout`). Raise `kill_timeout` in `fly.toml` (e.g. 30) so the final sync isn't cut off.

## 1. `replicate -exec` as the parent process

Flags (`litestream replicate`, [reference](https://litestream.io/reference/replicate/)): `-config`, `-exec CMD`, `-once` (not allowed with `-exec`), `-log-level`, `-no-expand-env`, `-restore-if-db-not-exists`. Config-file equivalent: top-level `exec:` ([config reference](https://litestream.io/reference/config/)).

What the code does ([`cmd/litestream/replicate.go`](https://github.com/benbjohnson/litestream/blob/v0.5.18/cmd/litestream/replicate.go)):

- The exec string is split with shell-words rules, not run through a shell. The child inherits env, stdout, and stderr. No `sh -c`, so no `&&` or variable expansion inside `-exec` unless you wrap it yourself.
- Restore-if-missing runs inside `Run()` **before** the child starts, so the app always sees the restored db.
- Signals: Litestream listens for `SIGINT` and `SIGTERM` ([`main_notwindows.go`](https://github.com/benbjohnson/litestream/blob/v0.5.18/cmd/litestream/main_notwindows.go)). On a signal it sends the **same signal** to the child, waits for it to exit, then closes the store (final sync).
- Shutdown is bounded by `shutdown-timeout` (default **30 s**, [`main.go`](https://github.com/benbjohnson/litestream/blob/v0.5.18/cmd/litestream/main.go)). Past that, or on a second signal, it kills the child and exits with an error. The final-sync part has its own `shutdown-sync-timeout` (default 30 s) and `shutdown-sync-interval` (default 500 ms) (v0.5.6+, [config reference](https://litestream.io/reference/config/)).
- Child exits by itself: Litestream logs "subprocess exited, litestream shutting down", syncs, and exits. Exit code is **0 or 1**, not the child's exact code. Any child error makes Litestream exit 1 ([`main.go`](https://github.com/benbjohnson/litestream/blob/v0.5.18/cmd/litestream/main.go) `main()`).
- When the db file doesn't exist yet (first boot, no backup), Litestream skips init and waits until it appears ([`db.go` `init`](https://github.com/benbjohnson/litestream/blob/v0.5.18/db.go)). EF Core migrations can create it after start.

Litestream's Docker guide recommends `-exec` for single-container hosts like Fly and says only one Litestream instance should replicate a given database ([guide](https://litestream.io/guides/docker/)).

Fly side ([fly.toml reference](https://docs.fly.io/reference/configuration/)): Fly sends `kill_signal` (default **SIGINT**) and waits `kill_timeout` (default **5 s**, max 300 s) before forcing shutdown. The .NET generic host handles both SIGINT and SIGTERM gracefully. So:

```toml
kill_signal = "SIGTERM"   # optional; SIGINT works too
kill_timeout = 30

[mounts]
  source = "doorman_data"
  destination = "/data"
```

Getting the binary: the official Dockerfile builds to `/usr/local/bin/litestream` ([Dockerfile](https://github.com/benbjohnson/litestream/blob/v0.5.18/Dockerfile)). So `COPY --from=litestream/litestream:<version> /usr/local/bin/litestream /usr/local/bin/litestream` works. Not verified here: the exact Docker Hub tag format. Downloading the release tarball from GitHub releases also works.

Sketch:

```dockerfile
COPY --from=litestream/litestream:0.5.18 /usr/local/bin/litestream /usr/local/bin/litestream
COPY litestream.yml /etc/litestream.yml
ENTRYPOINT ["litestream", "replicate", "-exec", "dotnet /app/Doorman.dll"]
```

## 2. Restore-on-start flags

**Option A (v0.5.6+, recommended): built into `replicate`.**

```yaml
dbs:
  - path: /data/auth.db
    restore-if-db-not-exists: true
    replica: ...
```

or `litestream replicate -restore-if-db-not-exists -exec "..."`. Behaviour (`restoreIfNeeded` in [`replicate.go`](https://github.com/benbjohnson/litestream/blob/v0.5.18/cmd/litestream/replicate.go)):

- `os.Stat(path)` finds the file: log "database exists, skipping restore".
- No backup in the replica (`ErrTxNotAvailable`): log "no backup found, starting fresh" and continue. That's the first-deploy case.
- Any other restore error is fatal: Litestream won't start and the app won't run. Good, because it avoids silently starting with an empty auth db.
- Only checks the **main db file**. A leftover `auth.db-wal` or `-shm` without `auth.db` is not cleaned up. See the deletion caveat in section 4.
- Uses the first replica if several are configured.

Version check: the flag is absent at tags v0.5.0, v0.5.3, and v0.5.5 and present from v0.5.6 (checked in source).

**Option B (any version): separate restore command, then exec replicate.**

```sh
litestream restore -if-db-not-exists -if-replica-exists /data/auth.db
exec litestream replicate -exec "dotnet /app/Doorman.dll"
```

From the [restore reference](https://litestream.io/reference/restore/): `-if-db-not-exists` exits 0 if the db already exists. `-if-replica-exists` exits 0 if no backups are found. Other errors still exit non-zero. Also new and relevant: `-integrity-check none|quick|full` (v0.5.10), `-dry-run`, `-force`, `-json` (v0.5.12). `-force` is now required to overwrite an existing non-empty db. v0.5.18 deprecated `-parallelism` as ineffective ([v0.5.18 release](https://github.com/benbjohnson/litestream/releases/tag/v0.5.18), #1588).

## 3. Tigris as the S3 replica

Fly ([docs.fly.io/tigris](https://docs.fly.io/tigris)): `fly storage create` (in the app dir or with `-a <app>`) creates a bucket and sets these app secrets: `BUCKET_NAME`, `AWS_ENDPOINT_URL_S3`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`. The keys can't be retrieved later. Use region `auto`. The created endpoint is `https://fly.storage.tigris.dev`. Tigris now calls `https://t3.storage.dev` canonical (same buckets).

Litestream ([Tigris guide](https://litestream.io/guides/tigris/)):

```yaml
dbs:
  - path: /data/auth.db
    restore-if-db-not-exists: true
    replica:
      type: s3
      bucket: ${BUCKET_NAME}
      path: auth.db
      endpoint: fly.storage.tigris.dev   # or t3.storage.dev
      region: auto
```

or the URL form `url: s3://${BUCKET_NAME}/auth.db?endpoint=fly.storage.tigris.dev&region=auto`.

- Credentials come from `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (Fly sets these). `LITESTREAM_ACCESS_KEY_ID` / `LITESTREAM_SECRET_ACCESS_KEY` also work and are copied to the AWS names if those are unset ([`main.go`](https://github.com/benbjohnson/litestream/blob/v0.5.18/cmd/litestream/main.go)).
- The config file expands `$VAR` / `${VAR}` by default. Unset vars become empty strings ([config reference](https://litestream.io/reference/config/)).
- The guide says **don't** rely on `AWS_ENDPOINT_URL_S3` for the endpoint, because it skips Tigris auto-detection. Set `endpoint:` explicitly. Fly sets that secret anyway; with an explicit `endpoint:` in the config it is not what Litestream uses for detection.
- Auto-detection (v0.5.4+) matches the hosts `fly.storage.tigris.dev` and `t3.storage.dev` ([`replica_url.go` `IsTigrisEndpoint`](https://github.com/benbjohnson/litestream/blob/v0.5.18/replica_url.go)). It turns on payload signing and turns off Content-MD5. v0.5.17 tuned Tigris multipart defaults (#1482). An explicit endpoint also defaults to path-style addressing.
- Don't point two apps or machines at the same bucket+path. Litestream's tips warn this can make restores impossible ([tips](https://litestream.io/tips/)). Use a distinct `path:` per environment (e.g. staging vs prod).

## 4. Microsoft.Data.Sqlite / EF Core caveats

**How Litestream touches the db** ([`db.go`](https://github.com/benbjohnson/litestream/blob/v0.5.18/db.go), [tips](https://litestream.io/tips/)):

- WAL mode is required. Litestream enables it if the app hasn't. EF Core's `SqliteDatabaseCreator` already runs `PRAGMA journal_mode = 'wal'` when creating a database ([source](https://github.com/dotnet/efcore/blob/main/src/EFCore.Sqlite.Core/Storage/Internal/SqliteDatabaseCreator.cs)). A db created by `Migrate()` / `EnsureCreated()` is WAL already. Verify if the db is created any other way.
- Litestream opens its own connection with `busy_timeout` (config `busy-timeout`, default 1 s) and `wal_autocheckpoint(0)`. It also creates two tables in your db: `_litestream_seq` and `_litestream_lock`. EF ignores tables that aren't in the model. Don't drop them in a migration.
- Litestream holds a read lock to stop others checkpointing behind its back. It runs its own checkpoints:
  - PASSIVE at 1000 WAL pages (`min-checkpoint-page-count`) or every 1 min (`checkpoint-interval`).
  - Emergency TRUNCATE at ~500 MB (`truncate-page-n`), which blocks readers and writers. Since v0.5.15 Litestream tries PASSIVE first.
  - RESTART mode was removed from the checkpoint path.

  Checkpoints take brief write locks, which is why the app needs a busy timeout.
- The app's own auto-checkpoint (SQLite default 1000 pages) is fine at Doorman's write volume. Litestream recommends `PRAGMA wal_autocheckpoint = 0` in the app only under high write load, where it would otherwise see missed frames and take full snapshots.
- `PRAGMA synchronous = NORMAL` is recommended as safe in WAL mode.

**Busy handling in Microsoft.Data.Sqlite** ([docs](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/database-errors), source):

- It does **not** call `sqlite3_busy_timeout`. Instead, on `SQLITE_BUSY` / `SQLITE_LOCKED` during prepare or step it retries itself with `Thread.Sleep(150)` until `CommandTimeout` is reached. Code: `SqliteCommand.cs` / `SqliteDataReader.cs` in `dotnet/efcore` `src/Microsoft.Data.Sqlite.Core`.
- `CommandTimeout` defaults to **30 s**, set via the connection-string key `Default Timeout` (alias `Command Timeout`) or `SqliteConnection.DefaultTimeout` ([connection strings](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/connection-strings)). Implicit commands such as `BeginTransaction` use `DefaultTimeout`.
- So Litestream's "set a busy timeout" advice ([tips](https://litestream.io/tips/), which suggests 5 s) is effectively met out of the box. The cost is up to 150 ms of extra latency per busy hit, and a blocked thread even on async paths.
- Optional improvement: run `PRAGMA busy_timeout = 5000;` (and `synchronous = NORMAL`) on each opened connection. Use an EF Core `DbConnectionInterceptor.ConnectionOpened` for this, so SQLite's native handler waits first.
- Don't use `Cache=Shared` with WAL (Microsoft advises against it).

**Deleting or replacing the db** ([tips](https://litestream.io/tips/)):

- Delete `auth.db`, `auth.db-wal`, and `auth.db-shm` together. Then run `litestream reset` or remove the `.auth.db-litestream` metadata dir, and restart.
- With connection pooling (default on), call `SqliteConnection.ClearAllPools()` before touching the file from inside the app.

## 5. What changed in 0.5.x that matters here

| Version | Change | Impact |
|---|---|---|
| 0.5.0 | New LTX-based replica format, replacing 0.3.x WAL segments. Age encryption dropped. | Fresh setup, so no migration needed. Don't mix 0.3.x guides' config/encryption advice. |
| 0.5.3 | `truncate-page-n` emergency TRUNCATE checkpoint | Caps WAL growth. Blocking, but only at ~500 MB. |
| 0.5.4 | Tigris endpoint auto-detection | Use ≥0.5.4 with Tigris. |
| 0.5.6 | `replicate -restore-if-db-not-exists` / `restore-if-db-not-exists:`; `shutdown-sync-timeout` / `-interval` | Single-process restore+replicate+exec. |
| 0.5.7 | `restore` auto-detects 0.3.x vs LTX backups | Not relevant for a fresh bucket. |
| 0.5.8 | Second Ctrl+C interrupts shutdown sync retry (#998) | Matches the signal-handling notes above. |
| 0.5.9 | `restore -f` follow mode; `LITESTREAM_S3_ENDPOINT` env var for URL-based restore | Not needed. |
| 0.5.10 | `restore -integrity-check` | Useful for manual restores / restore drills. |
| 0.5.12 | `restore -dry-run`, `-force` (guards overwrites), `-json` | Manual restore over an existing file now needs `-force`. |
| 0.5.15 | Truncate threshold tries PASSIVE first | Fewer blocking checkpoints. |
| 0.5.17 | Tigris multipart upload defaults tuned (#1482) | Transparent. |
| 0.5.18 | `restore -parallelism` deprecated; restore robustness fixes (bounded stream reads, replanning) | Transparent. |

Sources: [GitHub releases](https://github.com/benbjohnson/litestream/releases), [restore reference](https://litestream.io/reference/restore/), [config reference](https://litestream.io/reference/config/), [Tigris guide](https://litestream.io/guides/tigris/).

## Not verified

- The exact Docker Hub tag naming for `litestream/litestream` (e.g. `0.5.18` vs `v0.5.18`).
- PID-1 behaviour on Fly Machines: Fly runs its own init in front of the image entrypoint, but this wasn't confirmed in Fly docs for this note.
- End-to-end behaviour on a real Fly machine. Everything above comes from docs and source.
