package guard

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestForgedProcessSentinelInvocationsFallThroughToCLI(t *testing.T) {
	t.Run("missing-fds", func(t *testing.T) {
		runInvalidSentinelCLI(t, nil, nil)
	})
	t.Run("extra-argv", func(t *testing.T) {
		command := exec.Command(securityGuardBinary, processSentinelArg, "extra")
		command.Env = sentinelTestEnvironment()
		var stdout, stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		err := command.Run()
		assertInvalidSentinelExit(t, err, &stdout, &stderr)
	})
	t.Run("requested-format", func(t *testing.T) {
		command := exec.Command(securityGuardBinary, processSentinelArg, "--format", "sarif")
		command.Env = sentinelTestEnvironment()
		var stdout, stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		err := command.Run()
		assertInvalidSentinelExit(t, err, &stdout, &stderr)
		if !strings.Contains(stdout.String(), `"$schema":"`+sarifSchemaURI+`"`) {
			t.Fatalf("forged sentinel did not retain requested SARIF format: %s", stdout.String())
		}
	})
	t.Run("wrong-fd-types", func(t *testing.T) {
		first, err := os.CreateTemp(t.TempDir(), "sentinel-read-")
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		second, err := os.CreateTemp(t.TempDir(), "sentinel-write-")
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		runInvalidSentinelCLI(t, []*os.File{first, second}, nil)
	})
	t.Run("reversed-pipe-directions", func(t *testing.T) {
		holdRead, holdWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		readyRead, readyWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		runInvalidSentinelCLI(t, []*os.File{holdWrite, readyRead}, func(*exec.Cmd) {
			_ = holdRead.Close()
			_ = holdWrite.Close()
			_ = readyRead.Close()
			_ = readyWrite.Close()
		})
	})
	t.Run("challenge-eof", func(t *testing.T) {
		holdRead, holdWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		readyRead, readyWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if !sentinelPipe(holdRead, syscall.O_RDONLY) || !sentinelPipe(readyWrite, syscall.O_WRONLY) {
			t.Fatal("parent pipe descriptors did not satisfy sentinel requirements")
		}
		defer readyRead.Close()
		runInvalidSentinelCLI(t, []*os.File{holdRead, readyWrite}, func(*exec.Cmd) {
			_ = holdRead.Close()
			_ = readyWrite.Close()
			_ = holdWrite.Close()
		})
	})
	t.Run("acknowledgement-mismatch", func(t *testing.T) {
		holdRead, holdWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		readyRead, readyWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer holdWrite.Close()
		defer readyRead.Close()
		runInvalidSentinelCLI(t, []*os.File{holdRead, readyWrite}, func(*exec.Cmd) {
			_ = holdRead.Close()
			_ = readyWrite.Close()
			deadline := time.Now().Add(sentinelHandshakeWindow)
			if err := holdWrite.SetWriteDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := readyRead.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			nonce := bytes.Repeat([]byte{0x5a}, sentinelNonceBytes)
			if err := writeFull(holdWrite, append([]byte(sentinelChallengeMagic), nonce...)); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, sha256.Size)
			if _, err := io.ReadFull(readyRead, response); err != nil {
				t.Fatal(err)
			}
			expected := sentinelDigest(sentinelResponseDomain, nonce)
			if subtle.ConstantTimeCompare(response, expected[:]) != 1 {
				t.Fatal("sentinel response did not bind the challenge")
			}
			wrong := bytes.Repeat([]byte{0xa5}, sha256.Size)
			if err := writeFull(holdWrite, wrong); err != nil {
				t.Fatal(err)
			}
			_ = holdWrite.Close()
		})
	})
	t.Run("handshake-timeout", func(t *testing.T) {
		holdRead, holdWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		readyRead, readyWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer holdWrite.Close()
		defer readyRead.Close()
		runInvalidSentinelCLI(t, []*os.File{holdRead, readyWrite}, func(*exec.Cmd) {
			_ = holdRead.Close()
			_ = readyWrite.Close()
		})
	})
	t.Run("valid-handshake-then-eof", func(t *testing.T) {
		runValidSentinelHandshakeThenEOF(t)
	})
}

func TestValidProcessSentinelParentHandshakeAndCleanup(t *testing.T) {
	groupID, holdWrite, wait, err := startProcessSentinel()
	if err != nil {
		t.Fatalf("valid parent handshake failed: %v", err)
	}
	select {
	case err := <-wait:
		t.Fatalf("sentinel exited before cleanup: %v", err)
	default:
	}
	if err := cleanupOriginalProcessGroup(groupID, 10*time.Millisecond, holdWrite, wait); err != nil {
		t.Fatalf("valid sentinel cleanup failed: %v", err)
	}
	if err := syscall.Kill(-groupID, 0); err != syscall.ESRCH {
		t.Fatalf("sentinel process group survived cleanup: %v", err)
	}
}

func TestPublicCLIHelpAndInvalidCommandSubprocesses(t *testing.T) {
	help := exec.Command(securityGuardBinary, "--help")
	help.Env = []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC"}
	helpOutput, err := help.CombinedOutput()
	if err != nil || !strings.HasPrefix(string(helpOutput), "usage: security-guard ") {
		t.Fatalf("public help failed: err=%v output=%q", err, helpOutput)
	}
	invalid := exec.Command(securityGuardBinary, "invalid-command")
	invalid.Env = []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC"}
	var stdout, stderr bytes.Buffer
	invalid.Stdout = &stdout
	invalid.Stderr = &stderr
	err = invalid.Run()
	assertInvalidSentinelExit(t, err, &stdout, &stderr)
}

func runInvalidSentinelCLI(t *testing.T, extraFiles []*os.File, afterStart func(*exec.Cmd)) {
	t.Helper()
	command := exec.Command(securityGuardBinary, processSentinelArg)
	command.Env = sentinelTestEnvironment()
	command.ExtraFiles = extraFiles
	if len(extraFiles) == 2 {
		deadline := time.Now().Add(sentinelHandshakeWindow)
		_ = extraFiles[0].SetReadDeadline(deadline)
		_ = extraFiles[1].SetWriteDeadline(deadline)
	}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if afterStart != nil {
		afterStart(command)
	}
	err := command.Wait()
	assertInvalidSentinelExit(t, err, &stdout, &stderr)
}

func runValidSentinelHandshakeThenEOF(t *testing.T) {
	t.Helper()
	holdRead, holdWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(securityGuardBinary, processSentinelArg)
	command.Env = sentinelTestEnvironment()
	command.ExtraFiles = []*os.File{holdRead, readyWrite}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	_ = holdRead.Close()
	_ = readyWrite.Close()
	deadline := time.Now().Add(sentinelHandshakeWindow)
	if err := holdWrite.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := readyRead.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x3c}, sentinelNonceBytes)
	if err := writeFull(holdWrite, append([]byte(sentinelChallengeMagic), nonce...)); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, sha256.Size)
	if _, err := io.ReadFull(readyRead, response); err != nil {
		t.Fatal(err)
	}
	expectedResponse := sentinelDigest(sentinelResponseDomain, nonce)
	if subtle.ConstantTimeCompare(response, expectedResponse[:]) != 1 {
		t.Fatal("sentinel response did not bind the valid challenge")
	}
	acknowledgement := sentinelDigest(sentinelAcknowledgementDomain, nonce)
	if err := writeFull(holdWrite, acknowledgement[:]); err != nil {
		t.Fatal(err)
	}
	final := make([]byte, sha256.Size)
	if _, err := io.ReadFull(readyRead, final); err != nil {
		t.Fatal(err)
	}
	expectedFinal := sentinelDigest(sentinelReadyDomain, nonce)
	if subtle.ConstantTimeCompare(final, expectedFinal[:]) != 1 {
		t.Fatal("sentinel ready response did not bind the valid challenge")
	}
	_ = readyRead.Close()
	_ = holdWrite.Close()
	err = command.Wait()
	assertInvalidSentinelExit(t, err, &stdout, &stderr)
	if strings.Contains(stdout.String(), hex.EncodeToString(nonce)) {
		t.Fatalf("sentinel nonce leaked: %s", stdout.String())
	}
}

func sentinelTestEnvironment() []string {
	return []string{
		processSentinelEnv,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TZ=UTC",
	}
}

func assertInvalidSentinelExit(t *testing.T, err error, stdout, stderr *bytes.Buffer) {
	t.Helper()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 2 {
		t.Fatalf("forged sentinel invocation exit=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 || !strings.Contains(stdout.String(), "unsupported-command") ||
		strings.Contains(stdout.String(), "sentinel") {
		t.Fatalf("forged sentinel exposed internal behavior: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	value, err := ParseJSONStrict(stdout.Bytes())
	if err != nil {
		t.Fatalf("forged sentinel did not use a typed JSON format: %v", err)
	}
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("forged sentinel output was not an object: %#v", value)
	}
	if object["kind"] == "security-guard/error" {
		var envelope ErrorEnvelope
		if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
			t.Fatalf("forged sentinel did not use the safe default error envelope: %v", err)
		}
		if envelope.Version != 1 || envelope.Command != "unknown" ||
			len(envelope.Errors) != 1 || envelope.Errors[0].Code != "unsupported-command" ||
			envelope.Decision.Outcome != "error" || envelope.Decision.Authority != "unavailable" {
			t.Fatalf("forged sentinel did not use the typed unresolved envelope: %#v", envelope)
		}
		return
	}
	if err := ValidateSARIF(object); err != nil {
		t.Fatalf("forged sentinel SARIF failed conformance: %v", err)
	}
	run := object["runs"].([]any)[0].(map[string]any)
	properties := run["properties"].(map[string]any)
	codes, ok := stringSlice(properties["errorCodes"])
	if !ok || len(codes) != 1 || codes[0] != "unsupported-command" ||
		properties["decision"] != "error" || properties["authority"] != "unavailable" {
		t.Fatalf("forged sentinel SARIF did not preserve the typed error: %#v", properties)
	}
}
