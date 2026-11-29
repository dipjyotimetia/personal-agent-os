package sandbox

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// ErrTemplateDigest is returned when a template tree does not match its
// pinned digest (tampered or drifted template: the profile must not run).
var ErrTemplateDigest = errors.New("sandbox: template digest mismatch")

// TreeDigest returns the canonical SHA-256 of a template rootfs: for every
// entry in lexical walk order a record of relative path, type, permission
// bits and (regular file) content SHA-256 or (symlink) target. Symlinks
// are recorded, never followed. Devices, sockets, FIFOs and setuid/setgid
// files are rejected: templates contain only regular files, directories
// and symlinks, with no privilege-escalation binaries.
func TreeDigest(root string) ([32]byte, error) {
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		var kind, extra string
		switch {
		case mode.IsDir():
			kind = "d"
		case mode&fs.ModeSymlink != 0:
			kind = "l"
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			extra = t
		case mode.IsRegular():
			kind = "f"
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			fh := sha256.New()
			_, cerr := io.Copy(fh, f)
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
			extra = fmt.Sprintf("%x", fh.Sum(nil))
		default:
			return fmt.Errorf("sandbox: template contains unsupported file type at %s", rel)
		}
		if mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
			// No privilege escalation path inside a template.
			return fmt.Errorf("sandbox: template contains setuid/setgid file at %s", rel)
		}
		perm := mode.Perm() | (mode & fs.ModeSticky)
		rec := strconv.Quote(filepath.ToSlash(rel)) + " " + kind + " " + strconv.FormatUint(uint64(perm), 8) + " " + strconv.Quote(extra) + "\n"
		_, _ = io.WriteString(h, rec)
		return nil
	})
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}
