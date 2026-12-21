package backup

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
)

const (
	lockName   = ".backup.lock"
	blobsDir   = "blobs"
	usersDir   = "users"
	fileMode   = 0o600
	dirModeAll = 0o700
)

// ErrLocked means another backup run holds (or died holding) the lock file.
var ErrLocked = errors.New("backup directory is locked")

// tree is a validated backup directory opened as an os.Root, so every write
// goes through it and a symlink planted inside the tree cannot lead outside.
type tree struct {
	root *os.Root
	dir  string
}

// openTree opens a validated directory and makes sure the blobs and users
// entries are real directories. The opened directory must be the one that
// was validated: a path swapped (for a symlink or another directory) between
// validation and open is refused, so the os.Root never anchors somewhere
// that was not judged.
func openTree(v validatedDir, create bool) (*tree, error) {
	dir := v.path
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening backup directory: %w", err)
	}
	opened, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("checking backup directory: %w", err)
	}
	if v.info == nil || !os.SameFile(opened, v.info) {
		_ = root.Close()
		return nil, invalidDir("%s changed between validation and open", dir)
	}
	t := &tree{root: root, dir: dir}
	for _, sub := range []string{blobsDir, usersDir} {
		if err := t.ensureDir(sub, create); err != nil {
			_ = root.Close()
			return nil, err
		}
	}
	return t, nil
}

func (t *tree) Close() error { return t.root.Close() }

// ensureDir makes sure name is a directory (never a symlink or a file),
// creating it with mode 0700 (the umask can only narrow that). With create
// false a missing entry is an error.
func (t *tree) ensureDir(name string, create bool) error {
	info, err := t.root.Lstat(name)
	switch {
	case err == nil:
		if !info.IsDir() {
			return invalidDir("%s in %s is not a directory", name, t.dir)
		}
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("checking %s: %w", name, err)
	case !create:
		return invalidDir("%s has no %s directory", t.dir, name)
	}
	err = t.root.Mkdir(name, dirModeAll)
	if errors.Is(err, fs.ErrExist) {
		// Created between the Lstat and the Mkdir: check it as an
		// existing entry.
		return t.ensureDir(name, false)
	}
	if err != nil {
		return fmt.Errorf("creating %s: %w", name, err)
	}
	return nil
}

// lock takes the directory lock; the returned func releases it.
func (t *tree) lock() (func(), error) {
	f, err := t.root.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%w: %s exists in %s; if no backup is running, remove it", ErrLocked, lockName, t.dir)
		}
		return nil, fmt.Errorf("taking backup lock: %w", err)
	}
	_ = f.Close()
	return func() { _ = t.root.Remove(lockName) }, nil
}

// syncDir fsyncs a directory so a rename in it is durable.
func (t *tree) syncDir(name string) error {
	d, err := t.root.Open(name)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// staged is a file being written under a temporary name. Commit makes it
// durable and gives it its final name; Abort removes it.
type staged struct {
	t     *tree
	f     *os.File
	tmp   string
	final string
}

// tmpSuffix returns the random part of a temporary file name. A variable so
// a test can make it predictable and plant a file at the name.
var tmpSuffix = func() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// stage starts a file that will be named final once committed. The
// temporary name has a random suffix and is opened with O_EXCL, so a file or
// symlink planted at a guessed name is never written through or truncated.
func (t *tree) stage(final string) (*staged, error) {
	dir := path.Dir(final)
	sfx, err := tmpSuffix()
	if err != nil {
		return nil, fmt.Errorf("naming temporary file: %w", err)
	}
	tmp := path.Join(dir, ".tmp-"+path.Base(final)+"-"+sfx)
	f, err := t.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return nil, fmt.Errorf("creating %s: %w", final, err)
	}
	return &staged{t: t, f: f, tmp: tmp, final: final}, nil
}

func (s *staged) Write(p []byte) (int, error) { return s.f.Write(p) }

// Abort closes and removes the temporary file.
func (s *staged) Abort() {
	_ = s.f.Close()
	_ = s.t.root.Remove(s.tmp)
}

// Commit fsyncs, renames to the final name and fsyncs the directory. The
// file ends with mode 0600.
func (s *staged) Commit() error {
	if err := s.f.Sync(); err != nil {
		s.Abort()
		return fmt.Errorf("syncing %s: %w", s.final, err)
	}
	if err := s.f.Close(); err != nil {
		_ = s.t.root.Remove(s.tmp)
		return fmt.Errorf("closing %s: %w", s.final, err)
	}
	if err := s.t.root.Chmod(s.tmp, fileMode); err != nil {
		_ = s.t.root.Remove(s.tmp)
		return err
	}
	if err := s.t.root.Rename(s.tmp, s.final); err != nil {
		_ = s.t.root.Remove(s.tmp)
		return fmt.Errorf("renaming %s: %w", s.final, err)
	}
	return s.t.syncDir(path.Dir(s.final))
}

// writeAtomic writes via write to a staged file and commits it.
func (t *tree) writeAtomic(final string, write func(w io.Writer) error) error {
	st, err := t.stage(final)
	if err != nil {
		return err
	}
	if err := write(st); err != nil {
		st.Abort()
		return err
	}
	return st.Commit()
}
