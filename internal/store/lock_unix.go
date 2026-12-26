//go:build !windows

package store

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes an exclusive lock that is released when f is closed (also by a crash).
func tryLock(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrInUse
	}
	return err
}
