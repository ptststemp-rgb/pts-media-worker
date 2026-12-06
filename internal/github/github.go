// Package github manages the project-owned public repositories that run media
// work. Management tokens stay in the control plane.
package github

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const (
	apiBase     = "https://api.github.com"
	maxResponse = 1 << 20
)

// Client is bound to one GitHub account token.
type Client struct {
	http  *http.Client
	token string
	base  string
}

// New returns a client with a bounded HTTP timeout.
func New(token string, client *http.Client) *Client {
	if client == nil {
		client = &http.Client{Timeout: 25 * time.Second}
	}
	return &Client{http: client, token: token, base: apiBase}
}

// NewForTest points the client at a stub server.
func NewForTest(token, base string, client *http.Client) *Client {
	return &Client{http: client, token: token, base: strings.TrimSuffix(base, "/")}
}

type apiError struct {
	status int
	msg    string
}

func (e apiError) Error() string { return e.msg }

func (c *Client) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var payload []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		payload = encoded
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, errors.New("GitHub is unreachable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return response.StatusCode, errors.New("GitHub response exceeded the limit")
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		switch response.StatusCode {
		case http.StatusUnauthorized:
			return response.StatusCode, apiError{response.StatusCode, "GitHub rejected the account token"}
		case http.StatusForbidden:
			return response.StatusCode, apiError{response.StatusCode, "GitHub denied the operation (check token scopes)"}
		case http.StatusTooManyRequests:
			return response.StatusCode, apiError{response.StatusCode, "GitHub is rate limiting the account"}
		case http.StatusNotFound:
			return response.StatusCode, apiError{response.StatusCode, "GitHub resource was not found"}
		}
		return response.StatusCode, apiError{response.StatusCode, fmt.Sprintf("GitHub returned status %d", response.StatusCode)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return response.StatusCode, errors.New("GitHub returned an unexpected response")
		}
	}
	return response.StatusCode, nil
}

// Repo describes the subset of a repository the control plane uses.
type Repo struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

// RepoAccess reads a repository without creating or modifying it. A missing
// repository returns (nil, nil) when the token can list the owner.
func (c *Client) RepoAccess(ctx context.Context, owner, name string) (*Repo, error) {
	var repo Repo
	status, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(name), nil, &repo)
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &repo, nil
}

// CommitExists checks that a public commit can be fetched by a runner.
func (c *Client) CommitExists(ctx context.Context, owner, repo, sha string) (bool, error) {
	if len(sha) != 40 {
		return false, errors.New("invalid commit")
	}
	status, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+
		"/commits/"+url.PathEscape(sha), nil, nil)
	if status == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// EnsureRepo creates a public repository when it is missing. An existing
// private repository is never exposed; the operator must resolve it first.
func (c *Client) EnsureRepo(ctx context.Context, owner, name string) (*Repo, error) {
	var repo Repo
	status, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(name), nil, &repo)
	if err == nil {
		if repo.Private {
			return nil, errors.New("the managed pipeline repository already exists but is private")
		}
		return &repo, nil
	}
	if status != http.StatusNotFound {
		return nil, err
	}
	created := struct {
		Name          string `json:"name"`
		Private       bool   `json:"private"`
		AutoInit      bool   `json:"auto_init"`
		HasIssues     bool   `json:"has_issues"`
		HasWiki       bool   `json:"has_wiki"`
		HasProjects   bool   `json:"has_projects"`
		Description   string `json:"description"`
		DefaultBranch string `json:"default_branch"`
	}{Name: name, Private: false, AutoInit: true, Description: "PTS Library media worker (managed)"}
	if _, err := c.do(ctx, http.MethodPost, "/user/repos", created, &repo); err != nil {
		return nil, fmt.Errorf("create repository: %w", err)
	}
	if repo.DefaultBranch == "" {
		repo.DefaultBranch = "main"
	}
	return &repo, nil
}

type fileResponse struct {
	SHA     string `json:"sha"`
	Content string `json:"content"`
}

// PutWorkflow writes the generic workflow, updating it only when content
// differs. It never stores a secret in the file.
func (c *Client) PutWorkflow(ctx context.Context, owner, repo, branch, path string, content []byte) error {
	escaped := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/contents/" + escapePath(path)
	var existing fileResponse
	status, err := c.do(ctx, http.MethodGet, escaped+"?ref="+url.QueryEscape(branch), nil, &existing)
	if err != nil && status != http.StatusNotFound {
		return err
	}
	if err == nil {
		current, decodeErr := base64.StdEncoding.DecodeString(strings.ReplaceAll(existing.Content, "\n", ""))
		if decodeErr == nil && bytes.Equal(current, content) {
			return nil
		}
	}
	body := map[string]any{
		"message": "Update PTS Library worker workflow",
		"content": base64.StdEncoding.EncodeToString(content),
		"branch":  branch,
	}
	if existing.SHA != "" {
		body["sha"] = existing.SHA
	}
	_, err = c.do(ctx, http.MethodPut, escaped, body, nil)
	return err
}

func escapePath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

// SetSecret encrypts a secret with the repository public key and stores it.
func (c *Client) SetSecret(ctx context.Context, owner, repo, name string, value []byte) error {
	var key struct {
		KeyID string `json:"key_id"`
		Key   string `json:"key"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+
		"/actions/secrets/public-key", nil, &key); err != nil {
		return fmt.Errorf("fetch Actions public key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(key.Key)
	if err != nil || len(raw) != 32 {
		return errors.New("GitHub returned an invalid Actions public key")
	}
	var publicKey [32]byte
	copy(publicKey[:], raw)
	sealed, err := box.SealAnonymous(nil, value, &publicKey, rand.Reader)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPut, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+
		"/actions/secrets/"+url.PathEscape(name), map[string]string{
		"encrypted_value": base64.StdEncoding.EncodeToString(sealed),
		"key_id":          key.KeyID,
	}, nil)
	return err
}

// SetVariable stores a plain repository Actions variable, replacing it.
func (c *Client) SetVariable(ctx context.Context, owner, repo, name, value string) error {
	base := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/actions/variables"
	body := map[string]string{"name": name, "value": value}
	status, err := c.do(ctx, http.MethodPost, base, body, nil)
	if status == http.StatusCreated {
		return nil
	}
	if status != http.StatusConflict {
		return err
	}
	_, err = c.do(ctx, http.MethodPatch, base+"/"+url.PathEscape(name), map[string]string{"value": value}, nil)
	return err
}

// Dispatch starts the workflow with only a job ID in its inputs. It returns
// the newly created run ID when GitHub exposes it within the poll window.
func (c *Client) Dispatch(ctx context.Context, owner, repo, workflow, branch, jobID string) (int64, error) {
	beforeRuns, _ := c.recentRuns(ctx, owner, repo)
	before := make(map[int64]bool, len(beforeRuns))
	for _, run := range beforeRuns {
		before[run.ID] = true
	}
	if err := c.RequestDispatch(ctx, owner, repo, workflow, branch, jobID); err != nil {
		return 0, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		runs, err := c.recentRuns(ctx, owner, repo)
		if err == nil {
			for _, run := range runs {
				if !before[run.ID] {
					return run.ID, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return 0, nil
}

// RequestDispatch submits a single workflow dispatch. Acceptance does not
// identify a run, and an error may leave the outcome unknown.
func (c *Client) RequestDispatch(ctx context.Context, owner, repo, workflow, branch, jobID string) error {
	return c.requestDispatch(ctx, owner, repo, workflow, branch, map[string]string{"job_id": jobID})
}

func (c *Client) requestDispatch(ctx context.Context, owner, repo, workflow, branch string, inputs map[string]string) error {
	body := map[string]any{
		"ref":    branch,
		"inputs": inputs,
	}
	// A redirect must not turn a single dispatch intent into multiple POSTs.
	client := c.withoutRedirects()
	status, err := client.do(ctx, http.MethodPost, actionsPath(owner, repo)+
		"/workflows/"+url.PathEscape(workflow)+"/dispatches", body, nil)
	if err != nil {
		return fmt.Errorf("dispatch workflow: %w", err)
	}
	if status != http.StatusNoContent && status != http.StatusOK && status != http.StatusCreated {
		return fmt.Errorf("dispatch workflow: unexpected status %d", status)
	}
	return nil
}

// DispatchErrorStatus returns the status of a confirmed error response, or
// zero if no definitive response was received.
func DispatchErrorStatus(err error) int {
	var response apiError
	if errors.As(err, &response) {
		return response.status
	}
	return 0
}

func (c *Client) recentRuns(ctx context.Context, owner, repo string) ([]Run, error) {
	var payload struct {
		WorkflowRuns []Run `json:"workflow_runs"`
	}
	_, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+
		"/actions/runs?event=workflow_dispatch&per_page=10", nil, &payload)
	return payload.WorkflowRuns, err
}

// Run is a workflow run summary.
type Run struct {
	ID           int64  `json:"id"`
	Attempt      int64  `json:"run_attempt"`
	DisplayTitle string `json:"display_title"`
	HeadBranch   string `json:"head_branch"`
	HeadSHA      string `json:"head_sha"`
	Event        string `json:"event"`
	Path         string `json:"path"`
	Status       string `json:"status"`
	Conclusion   string `json:"conclusion"`
	HTMLURL      string `json:"html_url"`
	Repository   Repo   `json:"repository"`
}

// GetRun reads one workflow run.
func (c *Client) GetRun(ctx context.Context, owner, repo string, id int64) (*Run, error) {
	if id <= 0 {
		return nil, errors.New("invalid GitHub run ID")
	}
	var run Run
	client := c.withoutRedirects()
	status, err := client.do(ctx, http.MethodGet, actionsPath(owner, repo)+"/runs/"+fmt.Sprint(id), nil, &run)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || run.ID != id {
		return nil, errors.New("GitHub did not return the requested run")
	}
	return &run, nil
}

// Profile is the authenticated GitHub identity and the scopes GitHub reports
// for classic tokens. Fine-grained tokens may omit the scope header; callers
// must still verify repository access through real API calls.
type Profile struct {
	Login  string
	ID     int64
	Scopes []string
}

// Profile reads the token identity and OAuth scopes.
func (c *Client) Profile(ctx context.Context) (*Profile, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/user", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	response, err := c.http.Do(request)
	if err != nil {
		return nil, errors.New("GitHub is unreachable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, errors.New("GitHub response exceeded the limit")
	}
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusUnauthorized {
			return nil, errors.New("GitHub rejected the account token")
		}
		return nil, fmt.Errorf("GitHub returned status %d", response.StatusCode)
	}
	var profile Profile
	if err := json.Unmarshal(data, &profile); err != nil {
		return nil, errors.New("GitHub returned an unexpected profile")
	}
	if header := response.Header.Get("X-OAuth-Scopes"); header != "" {
		for _, scope := range strings.Split(header, ",") {
			if scope = strings.TrimSpace(scope); scope != "" {
				profile.Scopes = append(profile.Scopes, scope)
			}
		}
	}
	return &profile, nil
}

// GetVariable reads one Actions variable, returning an empty string when it
// does not exist.
func (c *Client) GetVariable(ctx context.Context, owner, repo, name string) (string, error) {
	var variable struct {
		Value string `json:"value"`
	}
	status, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+
		"/actions/variables/"+url.PathEscape(name), nil, &variable)
	if status == http.StatusNotFound {
		return "", nil
	}
	return variable.Value, err
}

// WorkflowInstalled reports whether the managed workflow file exists.
func (c *Client) WorkflowInstalled(ctx context.Context, owner, repo, branch string) (bool, error) {
	_, err := c.do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+
		"/contents/"+escapePath(WorkflowPath)+"?ref="+url.QueryEscape(branch), nil, nil)
	if status, ok := err.(apiError); ok && status.status == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}
