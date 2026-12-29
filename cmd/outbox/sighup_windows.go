//go:build windows

package main

import "os"

func notifyReload(ch chan<- os.Signal) {
	// SIGHUP is not supported on Windows.
}
