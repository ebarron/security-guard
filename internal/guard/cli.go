package guard

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

type cliOptions struct {
	Root           string
	Format         string
	ExplicitFormat bool
	Staged         bool
	Base           string
	Candidate      string
	Ref            string
	Scope          string
	EventPath      string
	GitPath        string
	GitSHA256      string
}

var cliPanicHook func()
var cliRenderError = RenderError
var cliRenderSummary = RenderSummary
var cliRuntimeConfig = DefaultRuntimeConfig

const emergencyRunDigest = "09e916cc0519636f2f5f614f7574ad8764071027a683f9068534c3b1ec4912bd"
const emergencyErrorJSON = `{"kind":"security-guard/error","version":1,"runDigest":"09e916cc0519636f2f5f614f7574ad8764071027a683f9068534c3b1ec4912bd","command":"unknown","identity":{"runtime":"unresolved","repository":"unresolved","policy":"unresolved","subject":"unresolved"},"externalControls":[{"id":"codeql","status":"not-observed"},{"id":"dependabot","status":"not-observed"},{"id":"dependency-review","status":"not-observed"},{"id":"protected-environment","status":"not-observed"},{"id":"provenance-attestation","status":"not-observed"},{"id":"repository-ruleset","status":"not-observed"},{"id":"secret-protection","status":"not-observed"}],"errors":[{"id":"error:execution:unexpected-error","kind":"execution","code":"unexpected-error","message":"An unexpected internal error occurred."}],"decision":{"outcome":"error","authority":"unavailable","counts":{"findings":0,"blocking":0,"waived":0,"legacy":0,"errors":1},"blockingReferences":["error:execution:unexpected-error"]}}` + "\n"
const emergencyErrorHuman = "security-guard: error\ncommand: unknown\ndecision: error\nauthority: unavailable\nerror: error:execution:unexpected-error An unexpected internal error occurred.\nexternal-control: codeql=not-observed\nexternal-control: dependabot=not-observed\nexternal-control: dependency-review=not-observed\nexternal-control: protected-environment=not-observed\nexternal-control: provenance-attestation=not-observed\nexternal-control: repository-ruleset=not-observed\nexternal-control: secret-protection=not-observed\nrun-digest: " + emergencyRunDigest + "\n"
const emergencyErrorSARIF = `{"$schema":"https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json","runs":[{"invocations":[{"executionSuccessful":false,"properties":{"authority":"unavailable","decision":"error","runDigest":"09e916cc0519636f2f5f614f7574ad8764071027a683f9068534c3b1ec4912bd"},"toolExecutionNotifications":[{"descriptor":{"id":"unexpected-error"},"level":"error","message":{"text":"An unexpected internal error occurred."}}]}],"properties":{"authority":"unavailable","counts":{"blocking":0,"errors":1,"findings":0,"legacy":0,"waived":0},"decision":"error","errorCodes":["unexpected-error"],"externalControls":[{"id":"codeql","status":"not-observed"},{"id":"dependabot","status":"not-observed"},{"id":"dependency-review","status":"not-observed"},{"id":"protected-environment","status":"not-observed"},{"id":"provenance-attestation","status":"not-observed"},{"id":"repository-ruleset","status":"not-observed"},{"id":"secret-protection","status":"not-observed"}],"findingFingerprints":[],"runDigest":"09e916cc0519636f2f5f614f7574ad8764071027a683f9068534c3b1ec4912bd","waiverIds":[]},"results":[],"tool":{"driver":{"name":"security-guard","rules":[],"version":"0.1.0-prototype.4"}}}],"version":"2.1.0"}` + "\n"

func RunCLI(argv []string, output io.Writer, isTTY bool) (exitCode int) {
	format := requestedFormat(argv, isTTY)
	command := commandName(argv)
	var runtimeContext *Runtime
	var controls *controlEvidenceProjection
	reportFormat := func() string {
		if controls != nil {
			return "audit-json"
		}
		return format
	}
	summaryRootDigest := "unresolved"
	defer func() {
		if recover() != nil {
			rendered := safeCLIError(
				fail("execution", "unexpected-error"), command, reportFormat(),
				"unresolved", runtimeContext, summaryRootDigest,
			)
			_ = writeCLIOutput(output, rendered)
			exitCode = 2
		}
	}()
	if cliPanicHook != nil {
		cliPanicHook()
	}
	if usage, ok := requestedHelp(argv); ok {
		if !writeCLIOutput(output, []byte(usage)) {
			return 2
		}
		return 0
	}
	writeError := func(err error) int {
		identity := any("unresolved")
		if runtimeContext != nil {
			identity = runtimeContext.Identity
		}
		rendered := safeCLIError(
			err, command, reportFormat(), identity, runtimeContext, summaryRootDigest,
		)
		_ = writeCLIOutput(output, rendered)
		return 2
	}
	if len(argv) == 0 {
		return writeError(fail("config", "usage"))
	}
	switch argv[0] {
	case "doctor", "canary":
	case "scan":
		if len(argv) < 2 {
			return writeError(fail("config", "usage"))
		}
		if argv[1] != "fast" && argv[1] != "full" && argv[1] != "ci" {
			return writeError(fail("config", "unsupported-scan-mode"))
		}
	default:
		return writeError(fail("config", "unsupported-command"))
	}
	mode := ""
	optionStart := 1
	if argv[0] == "scan" {
		if len(argv) < 2 {
			return writeError(fail("config", "usage"))
		}
		mode = argv[1]
		optionStart = 2
	}
	options, err := parseCLIOptions(argv[optionStart:], argv[0], mode, isTTY)
	if err != nil {
		return writeError(err)
	}
	config, err := cliRuntimeConfig()
	if err != nil {
		return writeError(err)
	}
	if options.Format == "summary-json" {
		config.summaryWorkspace, err = captureSummaryWorkspace(options.Root)
		if err != nil {
			return writeError(err)
		}
		summaryRootDigest = SHA256([]byte(options.Root))
	}
	if options.GitPath != "" {
		if options.GitSHA256 == "" {
			return writeError(fail("trust", "git-digest-required"))
		}
		config.GitPath = options.GitPath
		config.ExpectedGitSHA256 = options.GitSHA256
	}
	if mode == "ci" {
		config.Authoritative = true
		if options.GitPath == "" || options.GitSHA256 == "" {
			return writeError(fail("config", "invalid-ci-identity"))
		}
	}
	if mode == "full" && (options.Staged || !validObjectID(options.Ref) || allZero(options.Ref)) {
		return writeError(fail("config", "invalid-full-identity"))
	}
	runtimeContext, err = BootstrapRuntime(config)
	if err != nil {
		return writeError(err)
	}
	defer runtimeContext.Cleanup()

	switch argv[0] {
	case "doctor":
		if options.Format == "sarif" {
			return writeError(fail("config", "unsupported-format"))
		}
		result, err := Doctor(options.Root, runtimeContext)
		if err != nil {
			return writeError(err)
		}
		if options.Format == "summary-json" {
			summary, err := SummaryFromDoctor(result, runtimeContext, options.Root)
			if err != nil {
				return writeError(err)
			}
			rendered, err := cliRenderSummary(summary)
			if err != nil {
				return writeError(err)
			}
			if !writeCLIOutput(output, rendered) {
				return 2
			}
			return summary.ExitCode
		}
		rendered, err := RenderDoctor(result, options.Format)
		if err != nil {
			return writeError(err)
		}
		if !writeCLIOutput(output, rendered) {
			return 2
		}
		return 0
	case "canary":
		result, err := Canary(options.Root, runtimeContext)
		if err != nil {
			return writeError(err)
		}
		if options.Format == "summary-json" {
			summary, err := SummaryFromCanary(result, runtimeContext, options.Root)
			if err != nil {
				return writeError(err)
			}
			rendered, err := cliRenderSummary(summary)
			if err != nil {
				return writeError(err)
			}
			if !writeCLIOutput(output, rendered) {
				return 2
			}
			return summary.ExitCode
		}
		rendered, err := RenderCanary(result, options.Format)
		if err != nil {
			return writeError(err)
		}
		if !writeCLIOutput(output, rendered) {
			return 2
		}
		return 0
	case "scan":
		request := ScanRequest{Root: options.Root}
		switch mode {
		case "fast":
			if !options.Staged {
				return writeError(fail("config", "invalid-fast-scope"))
			}
			request.Mode = "fast-staged"
		case "full":
			request.Mode = "full-ref"
			request.Candidate = options.Ref
			request.Scope = options.Scope
			// Explicit formats are scanner-only, including summary-json used by
			// the existing skill and machine consumers.
			if options.Scope != "full-history" && !options.ExplicitFormat {
				request.controlEvidence = &controls
			}
		case "ci":
			if options.Staged || !validObjectID(options.Base) || allZero(options.Base) ||
				!validObjectID(options.Candidate) || allZero(options.Candidate) ||
				options.EventPath == "" {
				return writeError(fail("config", "invalid-ci-identity"))
			}
			request.Mode = "ci"
			request.Base = options.Base
			request.Candidate = options.Candidate
			request.EventPath = options.EventPath
		default:
			return writeError(fail("config", "unsupported-scan-mode"))
		}
		envelope, err := Scan(request, runtimeContext)
		if err != nil {
			return writeError(err)
		}
		if options.Format == "summary-json" || controls != nil {
			summary, err := SummaryFromRun(
				envelope, runtimeContext, options.Root, command,
			)
			if err != nil {
				return writeError(err)
			}
			rendered, err := cliRenderSummary(summary)
			if err != nil {
				return writeError(err)
			}
			if controls != nil {
				rendered, err = renderAuditReport(rendered, *controls)
				if err != nil {
					return writeError(err)
				}
			}
			if !writeCLIOutput(output, rendered) {
				return 2
			}
			return summary.ExitCode
		}
		rendered, err := RenderRun(envelope, options.Format)
		if err != nil {
			return writeError(err)
		}
		if !writeCLIOutput(output, rendered) {
			return 2
		}
		return ExitCode(envelope)
	default:
		return writeError(fail("config", "unsupported-command"))
	}
}

func safeCLIError(
	err error,
	command, format string,
	runtimeIdentity any,
	runtimeContext *Runtime,
	rootDigest string,
) (rendered []byte) {
	defer func() {
		_ = recover()
		if len(rendered) == 0 {
			rendered = emergencyCLIOutput(format, command)
		}
	}()
	if format == "audit-json" {
		scan := safeCLIError(err, command, "summary-json", runtimeIdentity, runtimeContext, rootDigest)
		rendered, _ = renderAuditReport(scan, unavailableControls("subject-not-verified"))
		return rendered
	}
	if format == "summary-json" {
		envelope, envelopeErr := buildErrorEnvelope(err, command, runtimeIdentity)
		if envelopeErr != nil {
			return rendered
		}
		summary, summaryErr := SummaryFromError(envelope, runtimeContext, rootDigest)
		if summaryErr != nil {
			return rendered
		}
		if candidate, renderErr := cliRenderSummary(summary); renderErr == nil && len(candidate) != 0 {
			rendered = candidate
		}
		return rendered
	}
	if candidate, renderErr := cliRenderError(err, command, format, runtimeIdentity); renderErr == nil && len(candidate) != 0 {
		rendered = candidate
	}
	return rendered
}

func emergencyCLIOutput(format, command string) []byte {
	switch format {
	case "human":
		return []byte(emergencyErrorHuman)
	case "sarif":
		return []byte(emergencyErrorSARIF)
	case "summary-json":
		return emergencySummaryOutput(command)
	case "audit-json":
		rendered, _ := renderAuditReport(emergencySummaryOutput(command), unavailableControls("subject-not-verified"))
		return rendered
	default:
		return []byte(emergencyErrorJSON)
	}
}

func writeCLIOutput(output io.Writer, value []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	written, err := output.Write(value)
	return err == nil && written == len(value)
}

func requestedHelp(argv []string) (string, bool) {
	key := strings.Join(argv, " ")
	usage := map[string]string{
		"--help":           "usage: security-guard <doctor|scan|canary> [options]\n",
		"-h":               "usage: security-guard <doctor|scan|canary> [options]\n",
		"doctor --help":    "usage: security-guard doctor [--root PATH] [--format human|json|summary-json] [--git PATH --git-sha256 HEX]\n",
		"doctor -h":        "usage: security-guard doctor [--root PATH] [--format human|json|summary-json] [--git PATH --git-sha256 HEX]\n",
		"scan --help":      "usage: security-guard scan <fast|full|ci> [options]\n",
		"scan -h":          "usage: security-guard scan <fast|full|ci> [options]\n",
		"scan fast --help": "usage: security-guard scan fast --staged [--root PATH] [--format human|json|sarif|summary-json] [--git PATH --git-sha256 HEX]\n",
		"scan fast -h":     "usage: security-guard scan fast --staged [--root PATH] [--format human|json|sarif|summary-json] [--git PATH --git-sha256 HEX]\n",
		"scan full --help": fullScanHelp,
		"scan full -h":     fullScanHelp,
		"scan ci --help":   "usage: security-guard scan ci --base SHA --candidate SHA --event PATH --git PATH --git-sha256 HEX [--root PATH] [--format human|json|sarif]\n",
		"scan ci -h":       "usage: security-guard scan ci --base SHA --candidate SHA --event PATH --git PATH --git-sha256 HEX [--root PATH] [--format human|json|sarif]\n",
		"canary --help":    "usage: security-guard canary [--root PATH] [--format human|json|sarif|summary-json] [--git PATH --git-sha256 HEX]\n",
		"canary -h":        "usage: security-guard canary [--root PATH] [--format human|json|sarif|summary-json] [--git PATH --git-sha256 HEX]\n",
	}
	value, ok := usage[key]
	return value, ok
}

const fullScanHelp = "usage: security-guard scan full --ref SHA [--scope current-source|full-history] [--root PATH] [--format human|json|sarif|summary-json] [--git PATH --git-sha256 HEX]\n" +
	"       a trusted policy with fullAdvisorySuiteSha256 enables a current-source control audit\n"

func parseCLIOptions(argv []string, command, mode string, isTTY bool) (cliOptions, error) {
	options := cliOptions{Format: defaultFormat(isTTY)}
	seen := map[string]bool{}
	for index := 0; index < len(argv); index++ {
		name := argv[index]
		if !strings.HasPrefix(name, "--") {
			return cliOptions{}, fail("config", "usage")
		}
		key := strings.TrimPrefix(name, "--")
		if seen[key] {
			return cliOptions{}, fail("config", "duplicate-option")
		}
		seen[key] = true
		if key == "staged" {
			if command != "scan" || mode != "fast" {
				return cliOptions{}, fail("config", "unsupported-option")
			}
			options.Staged = true
			continue
		}
		allowed := map[string]bool{"root": true, "format": true, "git": true, "git-sha256": true}
		if command == "scan" && mode == "ci" {
			allowed["base"], allowed["candidate"], allowed["event"] = true, true, true
		}
		if command == "scan" && mode == "full" {
			allowed["ref"], allowed["scope"] = true, true
		}
		if !allowed[key] {
			return cliOptions{}, fail("config", "unsupported-option")
		}
		if index+1 >= len(argv) || strings.HasPrefix(argv[index+1], "--") {
			return cliOptions{}, fail("config", "missing-option-value")
		}
		value := argv[index+1]
		index++
		switch key {
		case "root":
			options.Root = value
		case "format":
			if value != "human" && value != "json" && value != "sarif" &&
				value != "summary-json" {
				return cliOptions{}, fail("config", "invalid-format")
			}
			if value == "summary-json" && command == "scan" && mode == "ci" {
				return cliOptions{}, fail("config", "unsupported-format")
			}
			options.Format = value
			options.ExplicitFormat = true
		case "base":
			options.Base = value
		case "candidate":
			options.Candidate = value
		case "ref":
			options.Ref = value
		case "scope":
			if value != "current-source" && value != "full-history" {
				return cliOptions{}, fail("config", "unsupported-option")
			}
			options.Scope = value
		case "event":
			absolute, err := filepath.Abs(value)
			if err != nil {
				return cliOptions{}, fail("trust", "event-file-missing")
			}
			options.EventPath = absolute
		case "git":
			if !filepath.IsAbs(value) {
				return cliOptions{}, fail("trust", "absolute-path-required")
			}
			options.GitPath = value
		case "git-sha256":
			if !requireHex(value, 64) {
				return cliOptions{}, fail("trust", "git-digest-required")
			}
			options.GitSHA256 = value
		}
	}
	if (options.GitPath == "") != (options.GitSHA256 == "") {
		return cliOptions{}, fail("trust", "git-digest-required")
	}
	var err error
	if !seen["root"] {
		options.Root, err = os.Getwd()
	} else if options.Format != "summary-json" {
		// Preserve legacy relative and normalized paths. The Git layer still
		// verifies the resulting repository boundary for every format.
		options.Root, err = filepath.Abs(options.Root)
	}
	if err != nil {
		return cliOptions{}, fail("config", "repository-root-missing")
	}
	return options, nil
}

func hardenedCLIRepositoryRoot(root string) (string, error) {
	if root == "" || len(root) > 4096 || !filepath.IsAbs(root) ||
		filepath.Clean(root) != root || containsUnsafeRootCharacter(root) {
		return "", fail("trust", "repository-root-unsafe")
	}
	metadata, err := os.Lstat(root)
	if err != nil || !metadata.IsDir() || metadata.Mode()&os.ModeSymlink != 0 {
		return "", fail("trust", "repository-root-unsafe")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return "", fail("trust", "repository-root-unsafe")
	}
	return root, nil
}

func containsUnsafeRootCharacter(root string) bool {
	return strings.ContainsFunc(root, func(r rune) bool { return r < ' ' || r == 127 })
}

func requestedFormat(argv []string, isTTY bool) string {
	for index := 0; index+1 < len(argv); index++ {
		if argv[index] == "--format" {
			value := argv[index+1]
			if value == "human" || value == "json" || value == "sarif" ||
				value == "summary-json" && commandName(argv) != "scan-ci" {
				return value
			}
		}
	}
	return defaultFormat(isTTY)
}

func defaultFormat(isTTY bool) string {
	if isTTY {
		return "human"
	}
	return "json"
}

func commandName(argv []string) string {
	if len(argv) == 0 {
		return "unknown"
	}
	if argv[0] == "doctor" || argv[0] == "canary" {
		return argv[0]
	}
	if argv[0] == "scan" && len(argv) > 1 {
		if argv[1] == "fast" {
			return "scan-fast"
		}
		if argv[1] == "ci" {
			return "scan-ci"
		}
		if argv[1] == "full" {
			return "scan-full"
		}
	}
	return "unknown"
}
