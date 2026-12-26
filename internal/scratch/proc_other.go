//go:build !unix

package scratch

import (
	"os/exec"
	"strconv"
)

func group(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		// Windows ends only the process itself; taskkill also ends what it started.
		exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return cmd.Process.Kill()
	}
}

// killGroup can't find what a finished process left behind here.
func killGroup(*exec.Cmd) error { return nil }
