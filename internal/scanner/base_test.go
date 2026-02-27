package scanner_test

import (
	"testing"
	"time"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/scanner"
)

func newBase() scanner.Base {
	return scanner.NewBase()
}

// TestRunCommand_Success verifies a working command returns rc=0 and stdout.
func TestRunCommand_Success(t *testing.T) {
	b := newBase()
	stdout, _, rc := b.RunCommand([]string{"echo", "hello"})
	if rc != 0 {
		t.Errorf("expected rc=0, got %d", rc)
	}
	if stdout != "hello\n" {
		t.Errorf("expected stdout 'hello\\n', got %q", stdout)
	}
}

// TestRunCommand_NonZeroExit verifies a failing command returns a non-zero rc.
func TestRunCommand_NonZeroExit(t *testing.T) {
	b := newBase()
	_, _, rc := b.RunCommand([]string{"false"})
	if rc == 0 {
		t.Error("expected non-zero rc from 'false'")
	}
}

// TestRunCommand_NotFound verifies RC_NOT_FOUND is returned when binary is missing.
func TestRunCommand_NotFound(t *testing.T) {
	b := newBase()
	_, stderr, rc := b.RunCommand([]string{"__nonexistent_binary_agentguard__"})
	if rc != constants.RCNotFound {
		t.Errorf("expected RCNotFound (%d), got %d", constants.RCNotFound, rc)
	}
	if stderr == "" {
		t.Error("expected non-empty stderr for missing binary")
	}
}

// TestRunCommand_Timeout verifies RC_TIMEOUT is returned when a command takes too long.
func TestRunCommand_Timeout(t *testing.T) {
	b := scanner.Base{Timeout: 50 * time.Millisecond}
	_, stderr, rc := b.RunCommand([]string{"sleep", "10"})
	if rc != constants.RCTimeout {
		t.Errorf("expected RCTimeout (%d), got %d", constants.RCTimeout, rc)
	}
	if stderr == "" {
		t.Error("expected non-empty stderr for timed-out command")
	}
}

// TestRunCommand_EmptyCommand returns RCNotFound for an empty command slice.
func TestRunCommand_EmptyCommand(t *testing.T) {
	b := newBase()
	_, _, rc := b.RunCommand([]string{})
	if rc != constants.RCNotFound {
		t.Errorf("expected RCNotFound for empty command, got %d", rc)
	}
}

// TestRunCommand_ReturnsTriple verifies the return signature is always (stdout, stderr, rc).
func TestRunCommand_ReturnsTriple(t *testing.T) {
	b := newBase()
	stdout, stderr, rc := b.RunCommand([]string{"echo", "test"})
	_ = stdout
	_ = stderr
	_ = rc
	// Just ensure the call compiles and returns three values — type system guarantees the rest
}

// TestToolAvailable_Found verifies echo (always present on Unix) is found.
func TestToolAvailable_Found(t *testing.T) {
	b := newBase()
	if !b.ToolAvailable("echo") {
		t.Error("expected 'echo' to be available")
	}
}

// TestToolAvailable_NotFound verifies a missing binary returns false.
func TestToolAvailable_NotFound(t *testing.T) {
	b := newBase()
	if b.ToolAvailable("__nonexistent_binary_agentguard__") {
		t.Error("expected ToolAvailable to return false for missing binary")
	}
}

// TestDefaultTimeout verifies NewBase sets the expected default timeout.
func TestDefaultTimeout(t *testing.T) {
	b := scanner.NewBase()
	if b.Timeout != scanner.DefaultTimeout {
		t.Errorf("expected default timeout %v, got %v", scanner.DefaultTimeout, b.Timeout)
	}
	if scanner.DefaultTimeout != 10*time.Second {
		t.Errorf("DefaultTimeout should be 10s, got %v", scanner.DefaultTimeout)
	}
}
