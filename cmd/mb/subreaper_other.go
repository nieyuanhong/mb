//go:build !linux

package main

func enableChildSubreaper() error {
	return nil
}

func reapOrphanZombies(isManaged func(int) bool) int {
	return 0
}
