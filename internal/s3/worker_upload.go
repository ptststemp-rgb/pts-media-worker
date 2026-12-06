package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
)

// UploadRequest authorizes one conditional PUT to an exact object key, size,
// and SHA-256. It does not disclose the bucket's signing key.
type UploadRequest struct {
	URL     string      `json:"url"`
	Headers http.Header `json:"headers"`
}

func (c *Client) SignArchiveUpload(ctx context.Context, key string, size int64, checksum []byte) (UploadRequest, error) {
	if size <= 0 || size > SinglePutLimit || len(checksum) != sha256.Size {
		return UploadRequest{}, errors.New("invalid worker archive length or SHA-256")
	}
	headers := make(http.Header)
	headers.Set("Content-Type", "video/mp4")
	// Blomp rejects conditional PUTs (501 NotImplemented). The key is unique
	// to one job generation, reserveArchiveTask permits one signed upload,
	// and confirmWorkerArchive verifies the object SHA-256 afterwards.
	headers.Set("Content-Length", strconv.FormatInt(size, 10))
	request, err := c.objectRequest(ctx, http.MethodPut, key, nil, headers, nil, size, hex.EncodeToString(checksum))
	if err != nil {
		return UploadRequest{}, err
	}
	return UploadRequest{URL: request.URL.String(), Headers: request.Header}, nil
}
