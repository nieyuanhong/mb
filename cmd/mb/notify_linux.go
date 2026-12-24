//go:build linux

package main

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

const inotifyWatchMask = syscall.IN_CLOSE_WRITE |
	syscall.IN_MOVED_TO |
	syscall.IN_CREATE |
	syscall.IN_MODIFY |
	syscall.IN_DELETE_SELF |
	syscall.IN_MOVE_SELF

type dirNotifier struct {
	fd   int
	file *os.File

	mu        sync.Mutex
	dirToWd   map[string]int
	wdToDir   map[int]string
	closed    bool
	closeOnce sync.Once

	events chan dirNotifyEvent
}

func newDirNotifier() (*dirNotifier, bool) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, false
	}
	f := os.NewFile(uintptr(fd), "mb-inotify")
	if f == nil {
		_ = syscall.Close(fd)
		return nil, false
	}
	dn := &dirNotifier{
		fd:      fd,
		file:    f,
		dirToWd: make(map[string]int),
		wdToDir: make(map[int]string),
		events:  make(chan dirNotifyEvent, 64),
	}
	go dn.readLoop()
	return dn, true
}

func (dn *dirNotifier) Events() <-chan dirNotifyEvent {
	if dn == nil {
		return nil
	}
	return dn.events
}

func (dn *dirNotifier) SyncDirs(dirs []string) {
	if dn == nil {
		return
	}
	desired := make(map[string]struct{}, len(dirs))
	for _, d := range dirs {
		if d == "" {
			continue
		}
		clean := filepath.Clean(d)
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			desired[clean] = struct{}{}
		} else {
			// Watch parent directory (e.g. tests/) so creating tests/local/ wakes immediately.
			parent := filepath.Dir(clean)
			if pst, pErr := os.Stat(parent); pErr == nil && pst.IsDir() {
				desired[parent] = struct{}{}
			}
		}
	}

	dn.mu.Lock()
	defer dn.mu.Unlock()
	if dn.closed {
		return
	}
	for dir, wd := range dn.dirToWd {
		if _, ok := desired[dir]; !ok {
			_, _ = syscall.InotifyRmWatch(dn.fd, uint32(wd))
			delete(dn.dirToWd, dir)
			delete(dn.wdToDir, wd)
		}
	}
	for dir := range desired {
		if _, ok := dn.dirToWd[dir]; ok {
			continue
		}
		wd, err := syscall.InotifyAddWatch(dn.fd, dir, inotifyWatchMask)
		if err != nil {
			continue
		}
		// If a kernel wd was recycled/reused for another path, clear old mapping.
		if oldDir, exists := dn.wdToDir[wd]; exists && oldDir != dir {
			delete(dn.dirToWd, oldDir)
		}
		dn.dirToWd[dir] = wd
		dn.wdToDir[wd] = dir
	}
}

func (dn *dirNotifier) Close() {
	if dn == nil {
		return
	}
	dn.closeOnce.Do(func() {
		dn.mu.Lock()
		dn.closed = true
		dn.mu.Unlock()
		_ = dn.file.Close()
	})
}

func (dn *dirNotifier) readLoop() {
	buf := make([]byte, 16384)
	for {
		n, err := dn.file.Read(buf)
		if err != nil || n <= 0 {
			dn.mu.Lock()
			closed := dn.closed
			dn.mu.Unlock()
			if closed {
				return
			}
			if err != nil {
				return
			}
			continue
		}

		offset := 0
		for offset+syscall.SizeofInotifyEvent <= n {
			raw := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[offset]))
			step := syscall.SizeofInotifyEvent + int(raw.Len)
			if step <= 0 || offset+step > n {
				break
			}
			offset += step

			var dir string
			if raw.Mask&syscall.IN_Q_OVERFLOW == 0 {
				dn.mu.Lock()
				dir = dn.wdToDir[int(raw.Wd)]
				if raw.Mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_IGNORED) != 0 {
					if dir != "" {
						delete(dn.dirToWd, dir)
					}
					delete(dn.wdToDir, int(raw.Wd))
				}
				dn.mu.Unlock()
			}
			immediate := raw.Mask&(syscall.IN_CLOSE_WRITE|syscall.IN_MOVED_TO) != 0
			select {
			case dn.events <- dirNotifyEvent{Dir: dir, Immediate: immediate}:
			default:
			}
		}
	}
}
