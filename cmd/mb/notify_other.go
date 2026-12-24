//go:build !linux

package main

type dirNotifier struct{}

func newDirNotifier() (*dirNotifier, bool)     { return nil, false }
func (dn *dirNotifier) Events() <-chan dirNotifyEvent { return nil }
func (dn *dirNotifier) SyncDirs(dirs []string) {}
func (dn *dirNotifier) Close()                 {}
