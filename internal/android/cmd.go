package android

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	DefaultAndroidShellPath = "/system/bin/sh"
	DefaultCmdTimeout       = 15 * time.Second
)

// CmdResult captures standard output, error output, and process exit code.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// CmdExec abstracts command and shell invocation so production uses Android binaries
// and unit/mock tests can inject deterministic fakes.
type CmdExec interface {
	Run(ctx context.Context, name string, args ...string) (CmdResult, error)
	RunShell(ctx context.Context, script string) (CmdResult, error)
}

// ShellRunner implements CmdExec via os/exec, defaulting to /system/bin/sh.
type ShellRunner struct {
	ShellPath      string
	DefaultTimeout time.Duration
	Env            []string
}

// NewShellRunner creates a ShellRunner targeting /system/bin/sh with a 15s default timeout.
func NewShellRunner() *ShellRunner {
	return &ShellRunner{
		ShellPath:      DefaultAndroidShellPath,
		DefaultTimeout: DefaultCmdTimeout,
	}
}

func (r *ShellRunner) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	timeout := r.DefaultTimeout
	if timeout <= 0 {
		timeout = DefaultCmdTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

// Run executes name with args and captures stdout, stderr, and exit code.
func (r *ShellRunner) Run(ctx context.Context, name string, args ...string) (CmdResult, error) {
	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	if len(r.Env) > 0 {
		cmd.Env = append([]string(nil), r.Env...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := CmdResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: 0,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, fmt.Errorf("exec %s: %w (stderr=%q)", name, err, strings.TrimSpace(res.Stderr))
	}
	return res, nil
}

// RunShell executes script via ShellPath (-c script).
func (r *ShellRunner) RunShell(ctx context.Context, script string) (CmdResult, error) {
	sh := strings.TrimSpace(r.ShellPath)
	if sh == "" {
		sh = DefaultAndroidShellPath
	}
	return r.Run(ctx, sh, "-c", script)
}

// GetProp invokes Android getprop <key> via exec and returns its trimmed value.
func GetProp(ctx context.Context, execer CmdExec, key string) (string, error) {
	if execer == nil {
		return "", fmt.Errorf("nil CmdExec")
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return "", fmt.Errorf("empty property key")
	}
	res, err := execer.Run(ctx, "getprop", key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(res.Stdout), nil
}
