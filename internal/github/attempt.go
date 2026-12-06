package github

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	attemptRunNamePrefix = "pts-attempt-"
	dispatchEvent        = "workflow_dispatch"
	workflowDir          = ".github/workflows/"
	runLookupTimeout     = 12 * time.Second
)

var (
	attemptIDPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	opaqueJobIDPattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ErrAmbiguousAttempt = errors.New("GitHub returned multiple runs for one attempt")
)

// NewAttemptID creates a random UUID independent of the job or source data.
func NewAttemptID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	id := hex.EncodeToString(raw[:])
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:], nil
}

// ValidAttemptID accepts only canonical version 4 UUIDs.
func ValidAttemptID(id string) bool { return attemptIDPattern.MatchString(id) }

// DispatchAttempt makes one request with only opaque IDs. A transport error
// may still have created a run; reconcile the same attempt before retrying.
func (c *Client) DispatchAttempt(ctx context.Context, owner, repo, workflow, branch, id, attemptID string) error {
	if !opaqueJobIDPattern.MatchString(id) || !ValidAttemptID(attemptID) {
		return errors.New("invalid workflow dispatch identifiers")
	}
	return c.requestDispatch(ctx, owner, repo, workflow, branch, map[string]string{
		"job_id": id, "attempt_id": attemptID,
	})
}

// MatchesAttempt identifies one dispatch by its exact run title and scope.
func (r *Run) MatchesAttempt(owner, repo, workflow, branch, attemptID string) bool {
	if r == nil || r.ID <= 0 || !ValidAttemptID(attemptID) ||
		r.DisplayTitle != attemptRunNamePrefix+attemptID || r.Event != dispatchEvent ||
		r.HeadBranch != branch || !strings.EqualFold(r.Repository.FullName, owner+"/"+repo) {
		return false
	}
	path := workflowDir + workflow
	return r.Path == path || r.Path == path+"@"+branch || r.Path == path+"@refs/heads/"+branch
}

// FindAttempt looks for the exact run for a dispatch intent. A nil result
// means GitHub does not list the run yet; it does not prove dispatch failed.
func (c *Client) FindAttempt(ctx context.Context, owner, repo, workflow, branch, attemptID string, since time.Time) (*Run, error) {
	if !ValidAttemptID(attemptID) {
		return nil, errors.New("invalid workflow attempt identifier")
	}
	ctx, cancel := context.WithTimeout(ctx, runLookupTimeout)
	defer cancel()
	query := url.Values{"event": {dispatchEvent}, "branch": {branch}}
	if !since.IsZero() {
		query.Set("created", ">="+since.UTC().Format(time.RFC3339))
	}
	var match *Run
	path := actionsPath(owner, repo) + "/workflows/" + url.PathEscape(workflow) + "/runs"
	err := c.walkRuns(ctx, path, query, func(run Run) error {
		if !run.MatchesAttempt(owner, repo, workflow, branch, attemptID) {
			return nil
		}
		if match != nil && match.ID != run.ID {
			return ErrAmbiguousAttempt
		}
		match = &run
		return nil
	})
	if err != nil {
		return nil, err
	}
	return match, nil
}

// CancelRun requests cancellation of a previously identified run. Acceptance
// is asynchronous, so the control plane still has to reconcile its status.
func (c *Client) CancelRun(ctx context.Context, owner, repo string, id int64) error {
	if id <= 0 {
		return errors.New("invalid GitHub run ID")
	}
	client := c.withoutRedirects()
	status, err := client.do(ctx, http.MethodPost, actionsPath(owner, repo)+"/runs/"+fmt.Sprint(id)+"/cancel", nil, nil)
	if err != nil {
		return fmt.Errorf("cancel workflow run: %w", err)
	}
	if status != http.StatusAccepted {
		return fmt.Errorf("cancel workflow run: unexpected status %d", status)
	}
	return nil
}

// ActiveRuns returns distinct IDs observed in all active statuses across the
// repository, including workflows other than the media pipeline.
func (c *Client) ActiveRuns(ctx context.Context, owner, repo string) ([]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, runLookupTimeout)
	defer cancel()
	seen := make(map[int64]struct{})
	path := actionsPath(owner, repo) + "/runs"
	for _, status := range []string{"requested", "queued", "pending", "waiting", "in_progress"} {
		err := c.walkRuns(ctx, path, url.Values{"status": {status}}, func(run Run) error {
			if run.ID <= 0 {
				return errors.New("GitHub returned an invalid active run ID")
			}
			seen[run.ID] = struct{}{}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	ids := make([]int64, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

func (c *Client) walkRuns(ctx context.Context, path string, query url.Values, visit func(Run) error) error {
	const pageSize, maxResults = 50, 1000 // GitHub caps filtered workflow searches.
	client := c.withoutRedirects()
	query.Set("per_page", strconv.Itoa(pageSize))
	for page := 1; page <= maxResults/pageSize; page++ {
		query.Set("page", strconv.Itoa(page))
		var payload struct {
			Total *int  `json:"total_count"`
			Runs  []Run `json:"workflow_runs"`
		}
		status, err := client.do(ctx, http.MethodGet, path+"?"+query.Encode(), nil, &payload)
		if err != nil {
			return err
		}
		if status != http.StatusOK || payload.Total == nil || *payload.Total < 0 ||
			payload.Runs == nil || len(payload.Runs) > pageSize {
			return errors.New("GitHub returned an invalid workflow run list")
		}
		if *payload.Total >= maxResults {
			break
		}
		for _, run := range payload.Runs {
			if err := visit(run); err != nil {
				return err
			}
		}
		if (page-1)*pageSize+len(payload.Runs) >= *payload.Total {
			return nil
		}
		if len(payload.Runs) < pageSize {
			return errors.New("GitHub returned an incomplete workflow run list")
		}
	}
	return errors.New("GitHub workflow run search reached the result limit")
}

func actionsPath(owner, repo string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/actions"
}

func (c *Client) withoutRedirects() Client {
	httpClient := *c.http
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := *c
	client.http = &httpClient
	return client
}
