//go:build unix

package dialog

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// OnlyWritableBy looks at a file and all folders above it, and returns the first
// that somebody other than root and the owner can change. The path must not
// contain links.
func OnlyWritableBy(file string, owner int) (string, error) {
	for p := file; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != 0 && int(s.Uid) != owner || st.Mode().Perm()&0o022 != 0 && st.Mode()&fs.ModeSticky == 0 {
			return p, nil
		}
		if p == filepath.Dir(p) {
			return "", nil
		}
	}
}
