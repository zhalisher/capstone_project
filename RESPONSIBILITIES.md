# VaultBackup responsibilities

The work is split by layers, so each of us can work without waiting for the
other. The two parts meet only at the shared contract.

| | Part | Main packages |
|---|---|---|
| **Person 1, Alisher Zhanibek** | Backup core and AI | `internal/dedup`, `internal/storage`, `internal/recovery`, `internal/anomaly`, `internal/scenarios`, `internal/client`, `cmd/vbtool`, `ml/`, `benchmarks/` |
| **Person 2, Daryn Musseyev** | Application | `internal/config`, `internal/db`, `internal/auth`, `internal/backup`, `internal/api`, `internal/web`, `internal/app`, `cmd/server`, `test/e2e`, Docker, CI, README |
| **Both** | Shared contract and documents | `internal/model`, the interfaces in `dedup/chunker.go`, `dedup/index.go`, `storage/provider.go`, `anomaly/detector.go`, `internal/apitypes`, `internal/fakes`, `docs/AI_USE.md`, this file |

## Rules

* The contract changes only when both agree. Everything else goes through it:
  the backup core never imports `internal/db` or `internal/api`, and the
  application uses the core only through `dedup.Engine`, `storage.Provider`,
  `recovery.Restorer` and `anomaly.Detector`.
* Until the other part exists, use `internal/fakes`: Alisher tests with
  `MemIndex` and `MemStorage` instead of PostgreSQL, Daryn uses
  `StaticDetector` instead of the model.
* Tests live next to the code. Database tests run when
  `VB_TEST_DATABASE_URL` is set.
* `main` changes only through a pull request reviewed by the other person, with
  green CI (`gofmt`, `go vet`, `go test -race ./...`).
* Each of us must be able to explain the whole system at a basic level and his
  own part in detail.

## Person 1, Alisher: backup core and AI

| Task | Files |
|---|---|
| Fixed-size 1 MiB chunker, streaming reads | `internal/dedup/fixedsize.go` |
| Engine: bounded chunk queue (16), one worker per core, SHA-256, reuse, entropy only for new chunks | `internal/dedup/engine.go`, `entropy.go` |
| Local chunk store `<repository_id>/<sha256>`, temp file, fsync, link, never overwrite | `internal/storage/local.go` |
| Restore with chunk and whole-file SHA-256 checks | `internal/recovery/recovery.go` |
| 10 backup features, header check, plain reasons | `internal/anomaly/features.go`, `explain.go` |
| Baseline rules (entropy, deduplication ratio) | `internal/anomaly/threshold.go` |
| Random Forest from JSON, checksum check | `internal/anomaly/forest.go` |
| Normal edits, AES ransomware simulator, labelled data set | `internal/scenarios/` |
| vbtool commands and API client | `cmd/vbtool/main.go`, `internal/client/client.go` |
| Corpus, training, export, model v1, metrics, golden predictions | `ml/` |
| Storage experiment RQ1 | `benchmarks/rq1_test.go` |
| Tests T01–T03, T05, T06, T10–T12, T17–T19, T22–T24 | `*_test.go` in the packages above |

## Person 2, Daryn: application

| Task | Files |
|---|---|
| Settings from environment variables | `internal/config/config.go` |
| PostgreSQL schema (12 tables) and migrations | `internal/db/migrations/0001_init.sql`, `internal/db/db.go` |
| Queries: accounts, sessions, API tokens, repositories, versions, file lists, chunk index, risk, admin overview | `internal/db/accounts.go`, `backups.go`, `risk.go` |
| Argon2id passwords, sessions, API tokens, access checks, cross-site check | `internal/auth/` |
| Safe ZIP upload (zip slip, zip bombs, code page 866 names) | `internal/backup/zipupload.go` |
| Backup Manager: PENDING, commit, FAILED, scoring after commit, restore, recovery at start | `internal/backup/service.go` |
| JSON REST API | `internal/api/api.go` |
| Web pages with htmx | `internal/web/` |
| Wiring and server command, `create-admin` | `internal/app/app.go`, `cmd/server/main.go` |
| Docker Compose, Dockerfile, CI | `docker-compose.yml`, `Dockerfile`, `.github/workflows/ci.yml` |
| Tests T04, T07, T08, T13–T16, T20, T25–T27, end-to-end | `internal/db`, `internal/backup`, `test/e2e` |
| README and API reference | `README.md`, `docs/API.md` |
