# VaultBackup

VaultBackup is a self-hosted backup system for small offices. It cuts every
file into 1 MiB chunks, stores each unique chunk once per repository, restores
any version with SHA-256 checks, and warns when a backup looks encrypted by
ransomware.

Team: Alisher Zhanibek (backup core and AI) and Daryn Musseyev (application),
group SE-2429.

## What it does

* Back up a folder as a ZIP on the web page (choose a file, press Start backup)
  or with the `vbtool` command, which Windows Task Scheduler or cron can run
  every evening with a personal API token.
* Store equal chunks once per repository. The second backup of an unchanged
  folder stores 0 new chunks.
* Keep every version. A version becomes visible only after all its chunks are
  on disk and its file list is committed in one transaction, so a crash never
  leaves a half-written backup marked as finished.
* Restore any file of any finished version. Every chunk and the whole file are
  checked with SHA-256 first, and a damaged file is never sent.
* Score every new backup with a Random Forest on 10 backup-level features. A
  suspicious backup gets plain reasons with numbers and a link to the last
  clean version. The detector only warns and never deletes anything.
* Two roles. Users see only their own repositories. Administrators see
  statistics and alerts, can block and unblock accounts, and cannot open files.

## Architecture

One Go application (modular monolith) with PostgreSQL and a chunk store on
disk, deployed with Docker Compose on the office server.

```
Web UI (HTML + htmx) ──┐
                       ├─ HTTPS ─> API and access control ─> Backup Manager ─> Chunker
vbtool (Go CLI) ───────┘                    │                    │  chunk queue (16)
                                            │                    v
                                            │                Workers ─> Storage provider ─> chunk store
                                            │                    │                          <repo>/<sha256>
                                            v                    v
                                      Metadata store ─────> PostgreSQL (12 tables)
                                            ^
                                      Restore, Detector (Random Forest from JSON, model cache)
```

| Component (A3, Figure 5) | Package |
|---|---|
| API and access control | `internal/api`, `internal/auth` |
| Web UI pages | `internal/web` |
| Backup Manager | `internal/backup` |
| Chunker (ChunkingStrategy) | `internal/dedup/chunker.go`, `fixedsize.go` |
| Chunk queue and Workers | `internal/dedup/engine.go` |
| Storage provider | `internal/storage` |
| Metadata store and chunk index | `internal/db` |
| Restore | `internal/recovery` |
| Detector and model cache | `internal/anomaly` |
| vbtool | `cmd/vbtool`, `internal/client`, `internal/scenarios` |

## Quick start with Docker Compose

```sh
cp .env.example .env            # change POSTGRES_PASSWORD
docker compose up -d --build
# create the first administrator (the password comes from the environment)
docker compose run --rm -e VB_ADMIN_PASSWORD='a-long-password' app create-admin -email admin@office.kz
```

Open http://localhost:8080, create an account, a repository and upload a ZIP.
Put the server behind HTTPS (for example Caddy or nginx) before real use and
set `VB_COOKIE_SECURE=true`. Turn on full disk encryption on the server
(BitLocker or LUKS), because chunks are stored unencrypted in the MVP.

## Run locally without Docker

Requirements: Go 1.24 or newer, PostgreSQL 13 or newer.

```sh
createdb vaultbackup
export VB_DATABASE_URL='postgres://USER:PASSWORD@localhost:5432/vaultbackup?sslmode=disable'
go run ./cmd/server            # migrations run automatically at start
```

## vbtool

Create a token on the **API tokens** page, then:

```sh
export VB_SERVER=http://backup.office.local:8080
export VB_TOKEN=vb_...
vbtool repos create Accounting          # prints the repository ID
vbtool backup -repo REPO_ID C:\Office\Docs
vbtool history -repo REPO_ID
vbtool show -snapshot SNAPSHOT_ID       # files and risk result
vbtool restore -file FILE_ID -out report.docx
```

`vbtool backup` exits with code 3 when the backup is SUSPICIOUS, so a
scheduled task can notice it. Example Windows Task Scheduler action:

```
Program: C:\Tools\vbtool.exe
Arguments: backup -server http://backup.office.local:8080 -token vb_... -repo REPO_ID "C:\Office\Docs"
```

## Detector and research data

The detector compares a new backup with the previous finished version of the
same repository. The 10 features are the share of reused chunks, the mean
entropy of new chunks, the share of high-entropy new chunks, the shares of
changed, new and deleted files, the share of changed files whose first bytes no
longer match their type, the size change, the share of new bytes and the share
of files with a new extension.

```sh
# 1. test files: a NapierOne subset, or the synthetic stand-in
python ml/make_corpus.py corpus
# 2. labelled backups built with the real dedup engine (normal days and attacks)
go run ./cmd/vbtool dataset -src corpus -out features.csv -runs 40 -steps 8
# 3. train, evaluate against both baseline rules, export for Go
pip install -r ml/requirements.txt
python ml/train.py features.csv --out ml/models
```

`ml/models/model-v1.json` is trained on the synthetic corpus in
`ml/data/features-synthetic.csv`. Its metrics in `ml/models/metrics.json` show
that the pipeline works; they are not research results, because synthetic data
is easy to separate. The evaluation for the report must use a NapierOne subset
with the same commands. Simulated attacks use AES-256-CTR on copies only, and
`vbtool scenario encrypt` refuses to run in any folder that it did not create.

Baselines: `VB_DETECTOR=entropy` (entropy threshold) and `VB_DETECTOR=dedup`
(deduplication ratio threshold).

## Tests

```sh
go test ./...                        # unit tests; database tests skip
export VB_TEST_DATABASE_URL='postgres://USER:PASSWORD@localhost:5432/vaultbackup_test?sslmode=disable'
go test -race ./...                  # everything, including end-to-end tests
VB_RQ1_OUT=results/rq1.csv go test ./benchmarks -run RQ1 -v   # storage experiment (RQ1), writes benchmarks/results/rq1.csv
```

| Test | Where |
|---|---|
| T01, T11 chunk boundaries, empty file | `internal/dedup/fixedsize_test.go` |
| T02, T03, T10, T12, T13, T24 dedup, one changed chunk, large file memory, concurrency, disk errors, races | `internal/dedup`, `internal/storage` |
| T04, T07, T08, T16, T20 versions, owner filter, crash, statistics, last clean | `internal/db/db_test.go`, `internal/backup/service_test.go` |
| T05, T06 restore and damaged chunks | `internal/recovery`, `internal/backup` |
| T15 zip slip, zip bombs | `internal/backup/zipupload_test.go` |
| T17, T18, T19 attack scenarios | `internal/scenarios`, `test/e2e` |
| T22 model not loaded | `internal/anomaly/forest_test.go`, `internal/backup` |
| T23 Go and Python give the same predictions | `internal/anomaly/golden_test.go` |
| T25, T26, T27 roles, admin cannot restore, blocking | `test/e2e/e2e_test.go` |

## REST API

All endpoints except `/healthz` need a session cookie or
`Authorization: Bearer <token>`. See `docs/API.md`.

## Limits of the MVP

* One server and one disk. A second copy on another machine is future work.
* Fixed 1 MiB chunks. Inserting bytes at the start of a file makes most chunks
  new (see the RQ1 experiment). Content defined chunking fits behind the
  `ChunkingStrategy` interface later.
* Chunks are not encrypted by the application. Use disk encryption.
* The model is trained on simulated encryption and may miss new attack styles.
* No retention policy yet, so old versions are kept forever.

## Project structure and owners

See `RESPONSIBILITIES.md`.
