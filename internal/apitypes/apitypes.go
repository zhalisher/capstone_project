// Package apitypes holds the JSON shapes of the REST API. The server
// (Daryn, internal/api) writes them and vbtool (Alisher, internal/client)
// reads them, so both sides agree on one definition.
package apitypes

import "time"

type Error struct {
	Error string `json:"error"`
}

type Me struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	FullName string `json:"full_name"`
	Role     string `json:"role"`
}

type CreateRepoRequest struct {
	Name string `json:"name"`
}

type Repo struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	CreatedAt     time.Time `json:"created_at"`
	Snapshots     int       `json:"snapshots"`
	LogicalBytes  int64     `json:"logical_bytes"`
	PhysicalBytes int64     `json:"physical_bytes"`
	SavingPercent float64   `json:"saving_percent"`
}

type RiskReason struct {
	Feature string  `json:"feature"`
	Value   float64 `json:"value"`
	Text    string  `json:"text"`
}

type Risk struct {
	Label               string       `json:"label"`
	Score               float64      `json:"score"`
	Model               string       `json:"model,omitempty"`
	Note                string       `json:"note,omitempty"`
	Reasons             []RiskReason `json:"reasons,omitempty"`
	LastCleanSnapshotID string       `json:"last_clean_snapshot_id,omitempty"`
	LastCleanNumber     int          `json:"last_clean_number,omitempty"`
	Feedback            string       `json:"feedback,omitempty"`
}

type Snapshot struct {
	ID            string     `json:"id"`
	RepositoryID  string     `json:"repository_id"`
	Number        int        `json:"number"`
	Status        string     `json:"status"`
	Source        string     `json:"source"`
	ReceivedAt    time.Time  `json:"received_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	Files         int        `json:"files"`
	ZipBytes      int64      `json:"zip_bytes"`
	LogicalBytes  int64      `json:"logical_bytes"`
	PhysicalBytes int64      `json:"physical_bytes"`
	Risk          *Risk      `json:"risk,omitempty"`
}

type File struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type SnapshotDetail struct {
	Snapshot
	FileList []File `json:"file_list"`
}

type UploadResult struct {
	Snapshot      Snapshot `json:"snapshot"`
	NewChunks     int      `json:"new_chunks"`
	ReusedChunks  int      `json:"reused_chunks"`
	SavingPercent float64  `json:"saving_percent"`
	DurationMS    int64    `json:"duration_ms"`
}

type FeedbackRequest struct {
	// Mark is "false_alarm" or "confirmed".
	Mark string `json:"mark"`
}
