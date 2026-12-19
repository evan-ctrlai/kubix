package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type stagedFile interface {
	Name() string
	Write([]byte) (int, error)
	Close() error
	Chmod(os.FileMode) error
}

type filePublisher struct {
	createTemp func(dir, pattern string) (stagedFile, error)
	rename     func(oldpath, newpath string) error
	remove     func(name string) error
	beforePub  func()
}

var defaultPublisher = filePublisher{
	createTemp: func(dir, pattern string) (stagedFile, error) {
		return os.CreateTemp(dir, pattern)
	},
	rename: os.Rename,
	remove: os.Remove,
}

func (p filePublisher) publish(ctx context.Context, path string, data []byte) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	dir := filepath.Dir(path)
	tmp, err := p.createTemp(dir, ".kubix-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	committed := false
	closed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !committed {
			_ = p.remove(tmpPath)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0600); err != nil {
			return err
		}
	}

	written := 0
	for written < len(data) {
		n, werr := tmp.Write(data[written:])
		written += n
		if werr != nil {
			return werr
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}

	closed = true
	if err := tmp.Close(); err != nil {
		return err
	}

	if p.beforePub != nil {
		p.beforePub()
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	// Replace destination directly without deleting the existing destination first.
	// On POSIX this is an atomic rename(2) replacing the target inode with the
	// newly staged 0600 file. On Windows os.Rename invokes MoveFileExW with
	// MOVEFILE_REPLACE_EXISTING (file ACLs inherit from the destination directory).
	if err := p.rename(tmpPath, path); err != nil {
		return err
	}
	committed = true
	return nil
}

func writeCLIOutputCtx(ctx context.Context, path string, data []byte, stdout io.Writer) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		_, err := stdout.Write(data)
		return err
	}
	return defaultPublisher.publish(ctx, trimmed, data)
}

func writeCLIOutput(path string, data []byte, stdout io.Writer) error {
	return writeCLIOutputCtx(context.Background(), path, data, stdout)
}
