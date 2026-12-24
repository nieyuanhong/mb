//go:build !linux

package main

func enableChildSubreaper() error {
	return nil
}

func reapOrphanZombies(isManaged func(int) bool) int {
	return 0
}

func scanAndReapZombies(isManaged func(int) bool) (reaped int, totalZombies int, ppid1Zombies int) {
	return 0, 0, 0
}

func countZombiesSnapshot() (totalZombies int, ppid1Zombies int) {
	return 0, 0
}
