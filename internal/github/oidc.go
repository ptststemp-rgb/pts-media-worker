package github

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	OIDCIssuer       = "https://token.actions.githubusercontent.com"
	OIDCAudience     = "pts-library-worker"
	MaxOIDCTokenSize = 16 << 10
)

var (
	ErrInvalidOIDCToken    = errors.New("invalid GitHub Actions identity token")
	ErrOIDCKeysUnavailable = errors.New("GitHub Actions signing keys are unavailable")
)

// ExecutionClaims are identity fields from a verified GitHub Actions token.
// The control plane must match them to its persisted dispatch and the REST run
// before issuing a grant. Token verification does not consume an attempt.
type ExecutionClaims struct {
	Repository     string `json:"repository"`
	RepositoryID   int64  `json:"repository_id,string"`
	Ref            string `json:"ref"`
	WorkflowRef    string `json:"workflow_ref"`
	WorkflowSHA    string `json:"workflow_sha"`
	JobWorkflowRef string `json:"job_workflow_ref"`
	JobWorkflowSHA string `json:"job_workflow_sha"`
	RunID          int64  `json:"run_id,string"`
	RunAttempt     int64  `json:"run_attempt,string"`
	ExpiresAt      int64  `json:"exp"` // Unix seconds.
}

// MatchesRun binds a verified execution to the exact managed dispatch on its
// first GitHub run attempt. PTS retries each receive a new UUID and run ID.
func (c ExecutionClaims) MatchesRun(owner, repo, workflow, branch, attemptID string, run *Run) bool {
	if !run.MatchesAttempt(owner, repo, workflow, branch, attemptID) || run.Status != "in_progress" ||
		run.ID != c.RunID || c.RunAttempt != 1 || run.Attempt != c.RunAttempt ||
		c.RepositoryID <= 0 || run.Repository.ID != c.RepositoryID || run.HeadSHA != c.WorkflowSHA {
		return false
	}
	repository := owner + "/" + repo
	ref := "refs/heads/" + branch
	return strings.EqualFold(c.Repository, repository) && c.Ref == ref &&
		matchesWorkflowRef(c.WorkflowRef, repository, workflow, ref) &&
		(c.JobWorkflowRef == "" || matchesWorkflowRef(c.JobWorkflowRef, repository, workflow, ref)) &&
		(c.JobWorkflowSHA == "" || c.JobWorkflowSHA == c.WorkflowSHA)
}

func matchesWorkflowRef(value, repository, workflow, ref string) bool {
	scope, rest, ok := strings.Cut(value, "/"+workflowDir)
	return ok && strings.EqualFold(scope, repository) && rest == workflow+"@"+ref
}

// Verifier validates Actions tokens using only the signing keys served by the
// fixed GitHub issuer. Reuse an instance to share the bounded key cache.
type Verifier struct {
	http *http.Client

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	expires     time.Time
	nextRefresh time.Time
}

// NewOIDCVerifier uses the supplied trusted transport or the default HTTPS transport.
func NewOIDCVerifier(client *http.Client) *Verifier {
	if client == nil {
		client = http.DefaultClient
	}
	copy := *client
	copy.Jar = nil
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Verifier{http: &copy}
}

type oidcPayload struct {
	ExecutionClaims
	Issuer            string          `json:"iss"`
	Audience          json.RawMessage `json:"aud"`
	IssuedAt          int64           `json:"iat"`
	NotBefore         int64           `json:"nbf"`
	Event             string          `json:"event_name"`
	RunnerEnvironment string          `json:"runner_environment"`
}

// Verify authenticates the token and checks its validity window and execution
// type. Use MatchesRun with the expected dispatch and actual GitHub run.
func (v *Verifier) Verify(ctx context.Context, jwt string) (ExecutionClaims, error) {
	if len(jwt) > MaxOIDCTokenSize || strings.ContainsAny(jwt, " \r\n\t") {
		return ExecutionClaims{}, ErrInvalidOIDCToken
	}
	parts := strings.SplitN(jwt, ".", 4)
	if len(parts) != 3 {
		return ExecutionClaims{}, ErrInvalidOIDCToken
	}
	var header struct {
		Algorithm string          `json:"alg"`
		KID       string          `json:"kid"`
		Critical  json.RawMessage `json:"crit"`
		B64       json.RawMessage `json:"b64"`
	}
	if !decodeJWTJSON(parts[0], &header) || header.Algorithm != "RS256" ||
		len(header.KID) == 0 || len(header.KID) > 256 || len(header.Critical) != 0 || len(header.B64) != 0 {
		return ExecutionClaims{}, ErrInvalidOIDCToken
	}
	var claims oidcPayload
	if !decodeJWTJSON(parts[1], &claims) || !claims.valid(time.Now()) {
		return ExecutionClaims{}, ErrInvalidOIDCToken
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(signature) < 256 || len(signature) > 512 {
		return ExecutionClaims{}, ErrInvalidOIDCToken
	}
	key, err := v.signingKey(ctx, header.KID)
	if err != nil {
		return ExecutionClaims{}, err
	}
	digest := sha256.Sum256([]byte(jwt[:len(parts[0])+len(parts[1])+1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil || time.Now().Unix() >= claims.ExpiresAt {
		return ExecutionClaims{}, ErrInvalidOIDCToken
	}
	return claims.ExecutionClaims, nil
}

func decodeJWTJSON(raw string, target any) bool {
	data, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return err == nil && json.Unmarshal(data, target) == nil
}

func (p oidcPayload) valid(now time.Time) bool {
	if p.Issuer != OIDCIssuer || !validOIDCAudience(p.Audience) ||
		p.Event != dispatchEvent || p.RunnerEnvironment != "github-hosted" ||
		p.Repository == "" || p.RepositoryID <= 0 || p.RunID <= 0 || p.RunAttempt <= 0 ||
		!strings.HasPrefix(p.Ref, "refs/heads/") || p.WorkflowRef == "" || len(p.WorkflowSHA) != 40 {
		return false
	}
	if _, err := hex.DecodeString(p.WorkflowSHA); err != nil {
		return false
	}
	const clockSkew, maxTokenAge = 30, 600 // Seconds.
	return p.IssuedAt > 0 && p.IssuedAt <= now.Unix()+clockSkew &&
		p.NotBefore > 0 && p.NotBefore <= now.Unix()+clockSkew && p.NotBefore < p.ExpiresAt &&
		p.ExpiresAt > now.Unix() && p.ExpiresAt > p.IssuedAt && p.ExpiresAt-p.IssuedAt <= maxTokenAge
}

func validOIDCAudience(raw json.RawMessage) bool {
	var audience string
	if json.Unmarshal(raw, &audience) == nil {
		return audience == OIDCAudience
	}
	var audiences []string
	return json.Unmarshal(raw, &audiences) == nil && len(audiences) == 1 && audiences[0] == OIDCAudience
}
