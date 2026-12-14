package guard

import (
	"debug/buildinfo"
	"os"
	"reflect"
	"runtime/debug"
	"sort"
	"strings"
	"testing"
)

func TestRuntimeIdentityMatchesActualExecutableBuildInformation(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executableBytes, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := buildIdentity(executable, executableBytes)
	if err != nil {
		t.Fatal(err)
	}
	fileInfo, err := buildinfo.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	runtimeInfo, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("running binary did not expose build information")
	}
	if identity.ExecutableSHA256 != SHA256(executableBytes) ||
		identity.GoVersion != fileInfo.GoVersion || identity.GoVersion != runtimeInfo.GoVersion ||
		identity.MainModule.Path != runtimeInfo.Main.Path ||
		identity.MainModule.Version != runtimeInfo.Main.Version ||
		identity.MainModule.Sum != runtimeInfo.Main.Sum ||
		!requireHex(identity.BuildInfoSHA256, 64) {
		t.Fatalf("runtime identity does not match the actual executable: %#v", identity)
	}
	expectedDependencies := make([]ModuleIdentity, 0, len(runtimeInfo.Deps))
	for _, dependency := range runtimeInfo.Deps {
		expectedDependencies = append(expectedDependencies, moduleIdentity(dependency))
	}
	sort.Slice(expectedDependencies, func(i, j int) bool {
		if expectedDependencies[i].Path == expectedDependencies[j].Path {
			return expectedDependencies[i].Version < expectedDependencies[j].Version
		}
		return expectedDependencies[i].Path < expectedDependencies[j].Path
	})
	if !reflect.DeepEqual(identity.Dependencies, expectedDependencies) {
		t.Fatalf("module dependency identity mismatch:\nactual=%#v\nexpected=%#v", identity.Dependencies, expectedDependencies)
	}
	allBuildSettings := make([]BuildSetting, 0, len(runtimeInfo.Settings))
	for _, setting := range runtimeInfo.Settings {
		allBuildSettings = append(allBuildSettings, BuildSetting{Key: setting.Key, Value: setting.Value})
	}
	sort.Slice(allBuildSettings, func(i, j int) bool {
		if allBuildSettings[i].Key == allBuildSettings[j].Key {
			return allBuildSettings[i].Value < allBuildSettings[j].Value
		}
		return allBuildSettings[i].Key < allBuildSettings[j].Key
	})
	expectedDigest, err := DigestJSON(map[string]any{
		"goVersion": identity.GoVersion, "mainModule": identity.MainModule,
		"dependencies": identity.Dependencies, "buildSettings": allBuildSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	if identity.BuildInfoSHA256 != expectedDigest {
		t.Fatalf("build information digest mismatch: %s != %s", identity.BuildInfoSHA256, expectedDigest)
	}
}

func TestModuleIdentityPreservesOriginalAndRedactsLocalReplacement(t *testing.T) {
	module := &debug.Module{
		Path: "example.invalid/original", Version: "v1.2.3", Sum: "h1:original",
		Replace: &debug.Module{Path: "/home/example/private/source"},
	}
	identity := moduleIdentity(module)
	if identity.Path != module.Path || identity.Version != module.Version || identity.Sum != module.Sum ||
		identity.Replacement == nil ||
		identity.Replacement.Path != "local-path-sha256:"+SHA256([]byte(module.Replace.Path)) ||
		identity.Replacement.Version != "" || identity.Replacement.Sum != "" {
		t.Fatalf("module replacement identity was lost or exposed: %#v", identity)
	}
	encoded, err := CanonicalJSON(identity)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "/home/example/private") {
		t.Fatalf("local replacement path leaked: %s", encoded)
	}
}

func TestReleaseIdentityIsConservative(t *testing.T) {
	base := &debug.BuildInfo{Main: debug.Module{
		Path: "example.invalid/tool", Version: "v1.2.3", Sum: "h1:release",
	}}
	if !releaseBuildIdentity(base) {
		t.Fatal("fully versioned module was not identified as a release build")
	}
	localReplacement := *base
	localReplacement.Deps = []*debug.Module{{
		Path: "example.invalid/dependency", Version: "v1.0.0",
		Replace: &debug.Module{Path: "/private/dependency"},
	}}
	if releaseBuildIdentity(&localReplacement) {
		t.Fatal("local replacement was overclaimed as a release build")
	}
	modified := *base
	modified.Settings = []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}}
	if releaseBuildIdentity(&modified) {
		t.Fatal("modified build was overclaimed as a release build")
	}
}
