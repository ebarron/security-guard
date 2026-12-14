package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const privateTempRoot = "/tmp"

type ProcessLimits struct {
	TerminationGrace    time.Duration
	MaxOutputBytes      int
	MaxTempBytes        int64
	MaxTempEntries      int
	MaxArgBytes         int
	ExtraEnv            []string
	TempParent          string
	AggregateRoot       string
	MaxAggregateBytes   int64
	MaxAggregateEntries int
}

const (
	processSentinelArg      = "__security_guard_process_sentinel_v1"
	processSentinelEnv      = "SECURITY_GUARD_INTERNAL_PROCESS_SENTINEL=1"
	sentinelNonceBytes      = 32
	sentinelHandshakeWindow = 5 * time.Second
)

func init() {
	if len(os.Args) == 2 && os.Args[1] == processSentinelArg &&
		os.Getenv("SECURITY_GUARD_INTERNAL_PROCESS_SENTINEL") == "1" {
		runProcessSentinel()
	}
}

func runProcessSentinel() {
	if !sentinelDescriptor(3, syscall.O_RDONLY) || !sentinelDescriptor(4, syscall.O_WRONLY) ||
		syscall.SetNonblock(3, true) != nil || syscall.SetNonblock(4, true) != nil {
		return
	}
	hold := os.NewFile(uintptr(3), "security-guard-sentinel-hold")
	ready := os.NewFile(uintptr(4), "security-guard-sentinel-ready")
	if hold == nil || ready == nil {
		return
	}
	defer hold.Close()
	defer ready.Close()
	handshake := make(chan bool, 1)
	go func() { handshake <- performSentinelHandshake(hold, ready) }()
	timer := time.NewTimer(sentinelHandshakeWindow)
	defer timer.Stop()
	select {
	case accepted := <-handshake:
		if !accepted {
			return
		}
	case <-timer.C:
		_ = hold.Close()
		_ = ready.Close()
		<-handshake
		return
	}
	_ = ready.Close()
	_, _ = io.Copy(io.Discard, hold)
}

func performSentinelHandshake(hold, ready *os.File) bool {
	challenge := make([]byte, len(sentinelChallengeMagic)+sentinelNonceBytes)
	if _, err := io.ReadFull(hold, challenge); err != nil ||
		subtle.ConstantTimeCompare(challenge[:len(sentinelChallengeMagic)], []byte(sentinelChallengeMagic)) != 1 {
		return false
	}
	nonce := challenge[len(sentinelChallengeMagic):]
	response := sentinelDigest(sentinelResponseDomain, nonce)
	if err := writeFull(ready, response[:]); err != nil {
		return false
	}
	acknowledgement := make([]byte, sha256.Size)
	expectedAcknowledgement := sentinelDigest(sentinelAcknowledgementDomain, nonce)
	if _, err := io.ReadFull(hold, acknowledgement); err != nil ||
		subtle.ConstantTimeCompare(acknowledgement, expectedAcknowledgement[:]) != 1 {
		return false
	}
	signal.Ignore(syscall.SIGTERM)
	final := sentinelDigest(sentinelReadyDomain, nonce)
	return writeFull(ready, final[:]) == nil
}

const (
	sentinelChallengeMagic        = "security-guard/sentinel/challenge/v1\x00"
	sentinelResponseDomain        = "security-guard/sentinel/response/v1\x00"
	sentinelAcknowledgementDomain = "security-guard/sentinel/acknowledgement/v1\x00"
	sentinelReadyDomain           = "security-guard/sentinel/ready/v1\x00"
)

func sentinelPipe(file *os.File, expectedMode int) bool {
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return false
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), uintptr(syscall.F_GETFL), 0)
	return errno == 0 && int(flags)&syscall.O_ACCMODE == expectedMode
}

func sentinelDescriptor(fd int, expectedMode int) bool {
	var info syscall.Stat_t
	if err := syscall.Fstat(fd, &info); err != nil ||
		uint32(info.Mode)&uint32(syscall.S_IFMT) != uint32(syscall.S_IFIFO) {
		return false
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(syscall.F_GETFL), 0)
	return errno == 0 && int(flags)&syscall.O_ACCMODE == expectedMode
}

func sentinelDigest(domain string, nonce []byte) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(domain))
	_, _ = digest.Write(nonce)
	var output [sha256.Size]byte
	copy(output[:], digest.Sum(nil))
	return output
}

func writeFull(writer io.Writer, value []byte) error {
	for len(value) != 0 {
		written, err := writer.Write(value)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(value) {
			return io.ErrShortWrite
		}
		value = value[written:]
	}
	return nil
}

type ProcessResult struct {
	Status        int
	Stdout        []byte
	Stderr        []byte
	PeakTempBytes int64
}

type boundedOutput struct {
	mutex    sync.Mutex
	stdout   bytes.Buffer
	stderr   bytes.Buffer
	total    int
	max      int
	exceeded chan struct{}
	once     sync.Once
}

func (output *boundedOutput) writer(target *bytes.Buffer) io.Writer {
	return writerFunc(func(value []byte) (int, error) {
		output.mutex.Lock()
		defer output.mutex.Unlock()
		output.total += len(value)
		if output.total > output.max {
			output.once.Do(func() { close(output.exceeded) })
			return len(value), nil
		}
		_, _ = target.Write(value)
		return len(value), nil
	})
}

type writerFunc func([]byte) (int, error)

func (function writerFunc) Write(value []byte) (int, error) { return function(value) }

func (output *boundedOutput) isExceeded() bool {
	output.mutex.Lock()
	defer output.mutex.Unlock()
	return output.total > output.max
}

var errTempEntryLimit = errors.New("temporary entry limit")

func RunProcess(ctx context.Context, executable string, argv []string, cwd string, limits ProcessLimits) (returned ProcessResult, returnedErr error) {
	var empty ProcessResult
	if !filepath.IsAbs(executable) || !filepath.IsAbs(cwd) {
		return empty, fail("execution", "absolute-path-required")
	}
	argBytes := len(executable) + 1
	for _, argument := range argv {
		argBytes += len(argument) + 1
	}
	if limits.MaxArgBytes > 0 && argBytes > limits.MaxArgBytes {
		return empty, fail("execution", "arg-limit-exceeded")
	}
	tempParent := limits.TempParent
	if tempParent == "" {
		tempParent = privateTempRoot
	}
	privateRoot, err := os.MkdirTemp(tempParent, "process-")
	if err != nil {
		return empty, fail("execution", "process-spawn-failed")
	}
	defer func() {
		if err := os.RemoveAll(privateRoot); err != nil && returnedErr == nil {
			returned = empty
			returnedErr = fail("execution", "process-temp-limit")
		}
	}()
	if err := os.Chmod(privateRoot, 0o700); err != nil {
		return empty, fail("execution", "process-spawn-failed")
	}

	groupID, sentinelWrite, sentinelWait, err := startProcessSentinel()
	if err != nil {
		return empty, fail("execution", "process-spawn-failed")
	}
	sentinelActive := true
	defer func() {
		if sentinelActive {
			_ = cleanupOriginalProcessGroup(groupID, limits.TerminationGrace, sentinelWrite, sentinelWait)
		}
	}()

	command := exec.Command(executable, argv...)
	command.Dir = cwd
	command.Env = []string{
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"HOME=" + privateRoot,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TMPDIR=" + privateRoot,
		"TZ=UTC",
	}
	command.Env = append(command.Env, limits.ExtraEnv...)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: groupID}
	command.WaitDelay = limits.TerminationGrace + time.Second
	output := &boundedOutput{max: limits.MaxOutputBytes, exceeded: make(chan struct{})}
	command.Stdout = output.writer(&output.stdout)
	command.Stderr = output.writer(&output.stderr)
	if err := command.Start(); err != nil {
		_ = cleanupOriginalProcessGroup(groupID, limits.TerminationGrace, sentinelWrite, sentinelWait)
		sentinelActive = false
		return empty, fail("execution", "process-spawn-failed")
	}

	monitorStop := make(chan struct{})
	monitorViolation := make(chan string, 1)
	var monitor sync.WaitGroup
	var peak int64
	monitor.Add(1)
	go func() {
		defer monitor.Done()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-monitorStop:
				return
			case <-ticker.C:
				bytesUsed, code := observeTemporaryLimits(privateRoot, limits)
				if bytesUsed > peak {
					peak = bytesUsed
				}
				if code != "" {
					select {
					case monitorViolation <- code:
					default:
					}
					return
				}
			}
		}
	}()

	wait := make(chan error, 1)
	go func() { wait <- command.Wait() }()
	violation := ""
	var waitErr error
	waitReceived := false
	select {
	case waitErr = <-wait:
		waitReceived = true
	case <-ctx.Done():
		violation = "process-timeout"
	case <-output.exceeded:
		violation = "process-output-limit"
	case violation = <-monitorViolation:
	}
	close(monitorStop)
	monitor.Wait()
	cleanupErr := cleanupOriginalProcessGroup(
		groupID,
		limits.TerminationGrace,
		sentinelWrite,
		sentinelWait,
	)
	sentinelActive = false
	if !waitReceived {
		waitErr = <-wait
	}
	if cleanupErr != nil {
		return empty, cleanupErr
	}
	if ctx.Err() != nil {
		violation = "process-timeout"
	}
	if output.isExceeded() {
		violation = "process-output-limit"
	}
	select {
	case observed := <-monitorViolation:
		if violation == "" {
			violation = observed
		}
	default:
	}
	if _, observed := observeTemporaryLimits(privateRoot, limits); observed != "" && violation == "" {
		violation = observed
	}
	if violation != "" {
		return empty, fail("execution", violation)
	}
	if errors.Is(waitErr, exec.ErrWaitDelay) {
		return empty, fail("execution", "process-tree-not-clean")
	}
	status := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			return empty, fail("execution", "process-spawn-failed")
		}
		status = exitErr.ExitCode()
	}
	output.mutex.Lock()
	defer output.mutex.Unlock()
	return ProcessResult{
		Status:        status,
		Stdout:        append([]byte(nil), output.stdout.Bytes()...),
		Stderr:        append([]byte(nil), output.stderr.Bytes()...),
		PeakTempBytes: peak,
	}, nil
}

func startProcessSentinel() (int, *os.File, <-chan error, error) {
	holdRead, holdWrite, err := os.Pipe()
	if err != nil {
		return 0, nil, nil, err
	}
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		_ = holdRead.Close()
		_ = holdWrite.Close()
		return 0, nil, nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		_ = holdRead.Close()
		_ = holdWrite.Close()
		_ = readyRead.Close()
		_ = readyWrite.Close()
		return 0, nil, nil, err
	}
	sentinel := exec.Command(executable, processSentinelArg)
	sentinel.Env = []string{processSentinelEnv, "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC"}
	sentinel.ExtraFiles = []*os.File{holdRead, readyWrite}
	sentinel.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	childDeadline := time.Now().Add(sentinelHandshakeWindow)
	if holdRead.SetReadDeadline(childDeadline) != nil || readyWrite.SetWriteDeadline(childDeadline) != nil {
		_ = holdRead.Close()
		_ = holdWrite.Close()
		_ = readyRead.Close()
		_ = readyWrite.Close()
		return 0, nil, nil, errors.New("sentinel pipe deadline unavailable")
	}
	if err := sentinel.Start(); err != nil {
		_ = holdRead.Close()
		_ = holdWrite.Close()
		_ = readyRead.Close()
		_ = readyWrite.Close()
		return 0, nil, nil, err
	}
	groupID := sentinel.Process.Pid
	_ = holdRead.Close()
	_ = readyWrite.Close()
	wait := make(chan error, 1)
	go func() { wait <- sentinel.Wait() }()
	deadline := time.Now().Add(sentinelHandshakeWindow)
	handshakeErr := holdWrite.SetWriteDeadline(deadline)
	if handshakeErr == nil {
		handshakeErr = readyRead.SetReadDeadline(deadline)
	}
	nonce := make([]byte, sentinelNonceBytes)
	if handshakeErr == nil {
		_, handshakeErr = rand.Read(nonce)
	}
	challenge := append([]byte(sentinelChallengeMagic), nonce...)
	if handshakeErr == nil {
		handshakeErr = writeFull(holdWrite, challenge)
	}
	response := make([]byte, sha256.Size)
	if handshakeErr == nil {
		_, handshakeErr = io.ReadFull(readyRead, response)
	}
	expectedResponse := sentinelDigest(sentinelResponseDomain, nonce)
	if handshakeErr == nil && subtle.ConstantTimeCompare(response, expectedResponse[:]) != 1 {
		handshakeErr = errors.New("sentinel response mismatch")
	}
	acknowledgement := sentinelDigest(sentinelAcknowledgementDomain, nonce)
	if handshakeErr == nil {
		handshakeErr = writeFull(holdWrite, acknowledgement[:])
	}
	final := make([]byte, sha256.Size)
	if handshakeErr == nil {
		_, handshakeErr = io.ReadFull(readyRead, final)
	}
	expectedFinal := sentinelDigest(sentinelReadyDomain, nonce)
	if handshakeErr == nil && subtle.ConstantTimeCompare(final, expectedFinal[:]) != 1 {
		handshakeErr = errors.New("sentinel ready mismatch")
	}
	if handshakeErr == nil {
		handshakeErr = holdWrite.SetWriteDeadline(time.Time{})
	}
	_ = readyRead.Close()
	if handshakeErr != nil {
		_ = syscall.Kill(-groupID, syscall.SIGKILL)
		_ = holdWrite.Close()
		<-wait
		return 0, nil, nil, handshakeErr
	}
	return groupID, holdWrite, wait, nil
}

func cleanupOriginalProcessGroup(
	pid int,
	grace time.Duration,
	sentinelWrite *os.File,
	sentinelWait <-chan error,
) error {
	if pid <= 0 {
		return fail("execution", "process-tree-not-clean")
	}
	select {
	case <-sentinelWait:
		_ = sentinelWrite.Close()
		return fail("execution", "process-tree-not-clean")
	default:
	}
	if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil {
		_ = sentinelWrite.Close()
		return fail("execution", "process-tree-not-clean")
	}
	if grace > 0 {
		timer := time.NewTimer(grace)
		<-timer.C
	}
	select {
	case <-sentinelWait:
		_ = sentinelWrite.Close()
		return fail("execution", "process-tree-not-clean")
	default:
	}
	// The sentinel ignores SIGTERM and keeps the original process-group ID
	// reserved until this SIGKILL, so this cannot target a reused group.
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
		_ = sentinelWrite.Close()
		return fail("execution", "process-tree-not-clean")
	}
	_ = sentinelWrite.Close()
	select {
	case <-sentinelWait:
	case <-time.After(grace + time.Second):
		return fail("execution", "process-tree-not-clean")
	}
	return nil
}

func observeTemporaryLimits(privateRoot string, limits ProcessLimits) (int64, string) {
	var peak int64
	check := func(root string, bytesLimit int64, entryLimit int) string {
		bytesUsed, entries, err := temporaryUsage(root, entryLimit)
		if bytesUsed > peak {
			peak = bytesUsed
		}
		if errors.Is(err, errTempEntryLimit) || entries > entryLimit {
			return "temp-entry-limit"
		}
		if err != nil || bytesUsed > bytesLimit {
			return "process-temp-limit"
		}
		return ""
	}
	if code := check(privateRoot, limits.MaxTempBytes, limits.MaxTempEntries); code != "" {
		return peak, code
	}
	if limits.AggregateRoot != "" && limits.AggregateRoot != privateRoot {
		if code := check(limits.AggregateRoot, limits.MaxAggregateBytes, limits.MaxAggregateEntries); code != "" {
			return peak, code
		}
	}
	return peak, ""
}

func temporaryUsage(root string, maxEntries int) (int64, int, error) {
	var size int64
	entries := 0
	err := filepath.WalkDir(root, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if current != root && os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if current == root {
			return nil
		}
		entries++
		if entries > maxEntries {
			return errTempEntryLimit
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if info.Size() < 0 || size > int64(^uint64(0)>>1)-info.Size() {
				return fail("execution", "process-temp-limit")
			}
			size += info.Size()
		}
		return nil
	})
	return size, entries, err
}
