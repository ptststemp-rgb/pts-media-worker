package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"ptslibrary/internal/github"
)

// claimWorkerGrant trades the runner's GitHub identity for a scoped bearer.
// The control plane owns run lookup, replay protection and grant expiry.
func claimWorkerGrant(ctx context.Context, client *http.Client, base, id, attemptID string) (string, error) {
	if len(id) != 32 || !isHex(id) || !github.ValidAttemptID(attemptID) {
		return "", errors.New("invalid worker dispatch identifiers")
	}
	callback, err := url.Parse(base)
	if err != nil || callback.Scheme != "https" || callback.Hostname() == "" || callback.User != nil ||
		callback.RawQuery != "" || callback.ForceQuery || callback.Fragment != "" {
		return "", errors.New("invalid control plane HTTPS URL")
	}
	claimClient := *client
	claimClient.Jar = nil
	claimClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	token, err := requestActionsIdentity(ctx, &claimClient)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(struct {
		ID        string `json:"id"`
		AttemptID string `json:"attemptId"`
	}{ID: id, AttemptID: attemptID})
	if err != nil {
		return "", errors.New("could not encode the worker claim")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, callback.JoinPath("api/worker/claim").String(), bytes.NewReader(body))
	if err != nil {
		return "", errors.New("could not create the worker claim")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := claimClient.Do(request)
	if err != nil {
		return "", errors.New("control plane claim is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("control plane claim returned status %d", response.StatusCode)
	}
	var grant struct {
		Token string `json:"token"`
	}
	if !decodeClaimResponse(response.Body, 4<<10, &grant) ||
		len(grant.Token) < 24 || len(grant.Token) > 128 || strings.ContainsAny(grant.Token, "\r\n\t ") {
		return "", errors.New("control plane returned an invalid worker grant")
	}
	return grant.Token, nil
}

func requestActionsIdentity(ctx context.Context, client *http.Client) (string, error) {
	target, err := url.Parse(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
	if err != nil || target.Scheme != "https" || target.User != nil || target.Fragment != "" ||
		!strings.HasSuffix(strings.ToLower(target.Hostname()), ".actions.githubusercontent.com") ||
		(target.Port() != "" && target.Port() != "443") {
		return "", errors.New("invalid GitHub Actions identity endpoint")
	}
	bearer := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if bearer == "" || len(bearer) > github.MaxOIDCTokenSize || strings.ContainsAny(bearer, "\r\n\t ") {
		return "", errors.New("GitHub Actions identity request token is missing or invalid")
	}
	query, err := url.ParseQuery(target.RawQuery)
	if err != nil {
		return "", errors.New("invalid GitHub Actions identity endpoint query")
	}
	query.Set("audience", github.OIDCAudience)
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return "", errors.New("could not create the GitHub Actions identity request")
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", errors.New("GitHub Actions identity provider is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub Actions identity provider returned status %d", response.StatusCode)
	}
	var identity struct {
		Value string `json:"value"`
	}
	if !decodeClaimResponse(response.Body, github.MaxOIDCTokenSize+1024, &identity) ||
		len(identity.Value) == 0 || len(identity.Value) > github.MaxOIDCTokenSize || strings.ContainsAny(identity.Value, "\r\n\t ") {
		return "", errors.New("GitHub Actions returned an invalid identity token")
	}
	return identity.Value, nil
}

func decodeClaimResponse(body io.Reader, limit int64, target any) bool {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	return err == nil && int64(len(data)) <= limit && json.Unmarshal(data, target) == nil
}
