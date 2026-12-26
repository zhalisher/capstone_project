# REST API

Base URL: `http://SERVER:8080`. Send `Authorization: Bearer vb_...` (an API
token from the API tokens page) or use the browser session. Errors come as
`{"error": "message"}`. Another user's IDs always give `404`, so nobody learns
which IDs exist.

| Method and path | What it does | Answer |
|---|---|---|
| `GET /healthz` | uptime check, no sign in | `200 {"status":"ok"}` or `503` |
| `GET /api/me` | the signed in account | `Me` |
| `GET /api/repos` | your repositories with statistics | `[Repo]` |
| `POST /api/repos` | create, body `{"name":"Accounting"}` | `201 Repo` |
| `GET /api/repos/{id}/snapshots` | versions, newest first | `[Snapshot]` |
| `POST /api/repos/{id}/snapshots` | upload a ZIP as `multipart/form-data` field `file`, or a raw `application/zip` body | `201 UploadResult` |
| `GET /api/snapshots/{id}` | one version with files and risk | `SnapshotDetail` |
| `POST /api/snapshots/{id}/feedback` | `{"mark":"false_alarm"}` or `{"mark":"confirmed"}` | `204` |
| `GET /api/files/{id}/content` | restore one file after all SHA-256 checks | file bytes, header `X-Content-SHA256`; `409` if a check fails |
| `GET /api/admin/overview` | administrators only: totals, accounts, alerts, no file names | `Overview` |
| `POST /api/admin/users/{id}/block` | administrators only | `204` |
| `POST /api/admin/users/{id}/unblock` | administrators only | `204` |

Status codes: `400` bad input or unsafe ZIP, `401` not signed in, `403` wrong
role or cross-site request, `404` not found or not yours, `413` upload above
`VB_MAX_UPLOAD`, `429` too many uploads at once.

Example:

```sh
curl -H "Authorization: Bearer $VB_TOKEN" -F file=@docs.zip \
     http://localhost:8080/api/repos/$REPO/snapshots
```

```json
{
  "snapshot": {"id": "…", "number": 4, "status": "COMPLETED", "source": "VBTOOL", "files": 43,
    "logical_bytes": 13740212, "physical_bytes": 13740212,
    "risk": {"label": "SUSPICIOUS", "score": 0.94, "model": "model-v1",
      "reasons": [{"feature": "changed_files", "value": 1, "text": "100% of files changed since the last version"},
                  {"feature": "reuse_ratio", "value": 0, "text": "only 0% of the data could be reused from earlier versions"}],
      "last_clean_snapshot_id": "…", "last_clean_number": 3}},
  "new_chunks": 46, "reused_chunks": 0, "saving_percent": 0, "duration_ms": 541
}
```

The JSON types are defined once in `internal/apitypes`.
