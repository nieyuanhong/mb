//go:build windows

package preset

import (
	"os"
)

type fileLock struct {
	path string
	f    *os.File
}

func acquireLock(path string) (*fileLock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		if os.IsExist(err) {
			return nil, codeError(ErrCodeBusy, "preset is already running")
		}
		return nil, err
	}
	return &fileLock{path: path, f: f}, nil
}

func (l *fileLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = l.f.Close()
	_ = os.Remove(l.path)
	l.f = nil
}
