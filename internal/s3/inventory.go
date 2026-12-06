package s3

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
)

const inventoryPageLimit = 100

// InventoryBytes returns listed bytes for one bucket only after every page
// succeeds. The S3 listing does not establish an account quota.
func (c *Client) InventoryBytes(ctx context.Context) (int64, error) {
	return c.InventoryBytesExcluding(ctx, nil)
}

// InventoryBytesExcluding subtracts up to the reserved size for each known
// key. A listed part of a pending archive is accounted for by its reservation.
func (c *Client) InventoryBytesExcluding(ctx context.Context, reserved map[string]int64) (int64, error) {
	var used int64
	tokens := make(map[string]struct{})
	keys := make(map[[sha256.Size]byte]struct{})
	token := ""
	for page := 0; page < inventoryPageLimit; page++ {
		result, err := c.List(ctx, "", token, 1000)
		if err != nil {
			return 0, err
		}
		for _, object := range result.Objects {
			key := sha256.Sum256([]byte(object.Key))
			bytes := object.Size - min(max(reserved[object.Key], 0), object.Size)
			if _, seen := keys[key]; seen || bytes > math.MaxInt64-used {
				return 0, errors.New("storage inventory is inconsistent")
			}
			keys[key] = struct{}{}
			used += bytes
		}
		if !result.Truncated {
			return used, nil
		}
		if _, seen := tokens[result.Next]; seen {
			return 0, errors.New("storage inventory repeated a continuation token")
		}
		tokens[result.Next] = struct{}{}
		token = result.Next
	}
	return 0, errors.New("storage listing exceeded the inspection limit")
}
