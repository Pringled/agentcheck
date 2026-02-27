// Package scanner defines the Scanner interface and BaseScanner helper used by all scanners.
package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
)

// DefaultTimeout is the default command execution timeout, matching the Python implementation.
const DefaultTimeout = 10 * time.Second

// Scanner is the interface that every AgentGuard scanner must implement.
type Scanner interface {
	Scan() models.ScanResult
}

// Base provides shared helpers for running subprocesses and checking tool availability.
// Embed this in concrete scanner structs.
type Base struct {
	Timeout time.Duration
}

// NewBase returns a Base with the default command timeout.
func NewBase() Base {
	return Base{Timeout: DefaultTimeout}
}

// RunCommand executes cmd and returns (stdout, stderr, returncode).
//
// Return code semantics:
//   - constants.RCNotFound (-1): binary not found in PATH
//   - constants.RCTimeout  (-2): command exceeded timeout
//   - any other value: the actual process exit code
func (b Base) RunCommand(cmd []string) (stdout, stderr string, rc int) {
	if len(cmd) == 0 {
		return "", "empty command", constants.RCNotFound
	}

	timeout := b.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	//nolint:gosec // cmd is constructed internally by scanners, not from user input
	c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	c.Stdin = nil // equivalent to stdin=subprocess.DEVNULL

	var outBuf, errBuf bytes.Buffer
	c.Stdout = &outBuf
	c.Stderr = &errBuf

	err := c.Run()

	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Sprintf("Command timed out after %s", timeout), constants.RCTimeout
	}

	if err != nil {
		// Check if the binary was not found
		if isNotFound(err) {
			return "", fmt.Sprintf("Command not found: %s", cmd[0]), constants.RCNotFound
		}
		// Non-zero exit code — return the actual exit code
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode()
		}
		// Other error (e.g. permission denied)
		return "", err.Error(), 1
	}

	return outBuf.String(), errBuf.String(), 0
}

// ToolAvailable reports whether name is available in PATH.
func (b Base) ToolAvailable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// isNotFound returns true when the error indicates the executable was not found.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	var execErr *exec.Error
	return errors.As(err, &execErr) && execErr.Err == exec.ErrNotFound
}
