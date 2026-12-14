// The source-only onboarding example prepares reviewable files. It does not
// inspect a repository, provision scanners, or change what the guard trusts.
package main

import (
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ebarron/security-guard/internal/guard"
)

//go:embed config.multi-adapter.fixture.json *.adapter.fixture.json gitleaks.config.fixture.toml gitleaks-history.fixture.json onboarding.tools.lock.json
var templates embed.FS

type profileFile struct {
	name string
	data []byte
}

var (
	numericID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	nodeID    = regexp.MustCompile(`^[a-zA-Z0-9_+/=-]{1,128}$`)
	slug      = regexp.MustCompile(`^[a-zA-Z0-9_-]([a-zA-Z0-9_.-]*[a-zA-Z0-9_-])?/[a-zA-Z0-9_-]([a-zA-Z0-9_.-]*[a-zA-Z0-9_-])?$`)
)

func main() {
	var repo guard.RepositoryPolicyIdentity
	repo.Provider = "github"
	flag.StringVar(&repo.CanonicalSlug, "repo", "", "GitHub canonical OWNER/REPO")
	flag.StringVar(&repo.NumericID, "id", "", "GitHub numeric repository ID")
	flag.StringVar(&repo.NodeID, "node-id", "", "GitHub repository node ID")
	flag.StringVar(&repo.ObjectFormat, "object-format", "", "target Git object format: sha1 or sha256")
	owner := flag.String("owner", "", "lowercase repo-owned Gitleaks policy owner identifier")
	output := flag.String("output", "", "new .security-guard directory (must not exist)")
	flag.Parse()
	if *output == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	files, err := renderProfile(repo, *owner)
	if err == nil {
		err = writeProfile(*output, files)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "prepare advisory profile:", err)
		os.Exit(2)
	}
	fmt.Println("Prepared six files for review. Review and commit the policy before running the guard.")
}

func renderProfile(repo guard.RepositoryPolicyIdentity, owner string) ([]profileFile, error) {
	if repo.Provider != "github" || !numericID.MatchString(repo.NumericID) ||
		!nodeID.MatchString(repo.NodeID) || !slug.MatchString(repo.CanonicalSlug) ||
		(repo.ObjectFormat != "sha1" && repo.ObjectFormat != "sha256") {
		return nil, errors.New("provide a GitHub repository identity and its Git object format")
	}
	var files []profileFile
	for _, file := range []struct{ template, name string }{
		{"onboarding.tools.lock.json", "tools.lock.json"},
		{"zizmor.adapter.fixture.json", "zizmor.adapter.json"},
		{"gitleaks.config.fixture.toml", "gitleaks.toml"},
		{"gitleaks-history.fixture.json", "gitleaks-history.json"},
	} {
		data, err := templates.ReadFile(file.template)
		if err != nil {
			return nil, err
		}
		files = append(files, profileFile{file.name, data})
	}
	config, err := readTemplate[guard.Config]("config.multi-adapter.fixture.json", "config")
	if err != nil {
		return nil, err
	}
	config.Profile = "local-advisory"
	config.Repository = repo
	config.WaiverFiles = []string{}
	config.WaiverPolicy = guard.WaiverPolicy{
		MaxValidityDays:        guard.MaxWaiverValidityDays,
		AuthorizedApprovers:    []guard.WaiverApprover{},
		HighSeverityExceptions: []guard.HighSeverityWaiverPolicy{},
	}

	gitleaks, err := readTemplate[guard.AdapterDefinition]("gitleaks.adapter.fixture.json", "adapter-definition")
	if err != nil {
		return nil, err
	}
	toml, history := files[2], files[3]
	gitleaks.AuthorizedOwners = []string{owner}
	gitleaks.PolicyFiles = []guard.AdapterPolicyFile{
		{Path: ".security-guard/" + toml.name, SHA256: guard.SHA256(toml.data), Role: "config"},
		{Path: ".security-guard/" + history.name, SHA256: guard.SHA256(history.data), Role: "historical-exceptions"},
	}
	if err := guard.ValidateGitleaksPolicy(toml.data, history.data, time.Time{}, gitleaks.AuthorizedOwners); err != nil {
		return nil, err
	}
	if _, err := guard.DecodeSchemaStrict[guard.ToolLock]("tool-lock", files[0].data); err != nil {
		return nil, err
	}
	if _, err := guard.DecodeSchemaStrict[guard.AdapterDefinition]("adapter-definition", files[1].data); err != nil {
		return nil, err
	}
	adapterBytes, err := renderJSON("adapter-definition", gitleaks)
	if err != nil {
		return nil, fmt.Errorf("invalid Gitleaks definition or owner identifier: %w", err)
	}
	configBytes, err := renderJSON("config", config)
	if err != nil {
		return nil, err
	}
	return append(files, profileFile{"gitleaks.adapter.json", adapterBytes}, profileFile{"config.json", configBytes}), nil
}

func readTemplate[T any](name, schema string) (T, error) {
	data, err := templates.ReadFile(name)
	if err != nil {
		var zero T
		return zero, err
	}
	return guard.DecodeSchemaStrict[T](schema, data)
}

func renderJSON[T any](schema string, v T) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := guard.DecodeSchemaStrict[T](schema, data); err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func writeProfile(output string, files []profileFile) (err error) {
	output = filepath.Clean(output)
	parent, err := os.OpenRoot(filepath.Dir(output))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(output)
	if err := parent.Mkdir(name, 0o755); err != nil {
		return err
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return errors.Join(err, parent.Remove(name))
	}
	var created []string
	defer func() {
		if err != nil {
			for _, file := range created {
				err = errors.Join(err, dir.Remove(file))
			}
		}
		dir.Close()
		if err != nil {
			err = errors.Join(err, parent.Remove(name))
		}
	}()
	for _, file := range files {
		f, err := dir.OpenFile(file.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		created = append(created, file.name)
		_, writeErr := f.Write(file.data)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
	}
	return nil
}
