package sbom

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// FS is the read-only view of a machine the scanner works on. It has the
// same methods as Thrianta's fsview.FS, so Thrianta can pass its own.
type FS interface {
	Stat(p string) (fs.FileInfo, error)
	Lstat(p string) (fs.FileInfo, error)
	ReadDir(p string) ([]fs.DirEntry, error)
	Open(p string) (io.ReadCloser, error)
	EvalSymlinks(p string) (string, error)
}

var errNotRegular = errors.New("not a regular file")

type hostFS struct{}

// Host returns the real file system.
func Host() FS { return hostFS{} }

func (hostFS) Stat(p string) (fs.FileInfo, error)      { return os.Stat(p) }
func (hostFS) Lstat(p string) (fs.FileInfo, error)     { return os.Lstat(p) }
func (hostFS) ReadDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(p) }
func (hostFS) EvalSymlinks(p string) (string, error)   { return filepath.EvalSymlinks(p) }

// Open refuses anything but a regular file and never blocks: a package can
// contain a named pipe, and opening one normally would hang the scan. The
// check is on the open file, so swapping the path in between does not help.
func (hostFS) Open(p string) (io.ReadCloser, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = &fs.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func readFile(f FS, p string, max int64) ([]byte, error) {
	rc, err := f.Open(p)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("larger than %d bytes", max)
	}
	return b, err
}
