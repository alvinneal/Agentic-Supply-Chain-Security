//go:build !unix

package dialog

import "errors"

// OnlyWritableBy is not done here, so approvals cannot be protected.
func OnlyWritableBy(string, int) (string, error) {
	return "", errors.New("keys for approvals are not supported on this system")
}
