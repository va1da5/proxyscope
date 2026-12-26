//go:build unix

package scratch

import (
	"os/exec"
	"syscall"
)

// group puts cmd and everything it starts into a process group, so that all of it can be stopped.
func group(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd) }
}

func killGroup(cmd *exec.Cmd) error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
