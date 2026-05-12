package cmdinfo

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/parse"
	"github.com/stretchr/testify/require"
)

func TestLookup(t *testing.T) {
	tests := []struct {
		exe  string
		want bool
	}{
		{"go", true},
		{"git", true},
		{"docker", true},
		{"cargo", true},
		{"npm", true},
		{"yarn", true},
		{"npx", true},
		{"kubectl", true},
		{"pip", true},
		{"helm", true},
		{"make", true},
		{"brew", true},
		{"nonexistent", false},
		{"ls", false},
		{"grep", false},
	}
	for _, tt := range tests {
		t.Run(tt.exe, func(t *testing.T) {
			_, ok := Lookup(tt.exe)
			require.Equal(t, tt.want, ok)
		})
	}
}

func TestSupportsSubcommand(t *testing.T) {
	tests := []struct {
		exe, sub string
		want     bool
	}{
		// git
		{"git", "checkout", true},
		{"git", "commit", true},
		{"git", "push", true},
		{"git", "pull", true},
		{"git", "diff", true},
		{"git", "log", true},
		{"git", "status", true},
		{"git", "nonsense", false},
		// go
		{"go", "build", true},
		{"go", "test", true},
		{"go", "tool", true},
		{"go", "mod", true},
		{"go", "work", true},
		{"go", "nonsense", false},
		// docker
		{"docker", "run", true},
		{"docker", "build", true},
		{"docker", "ps", true},
		{"docker", "nonsense", false},
		// npx has no subcommands map — everything is supported
		{"npx", "anything", true},
		{"npx", "jest", true},
		// make has no subcommands map — everything is supported
		{"make", "build", true},
		// cargo (has FallbackBehavior — unknown subcommands accepted)
		{"cargo", "build", true},
		{"cargo", "test", true},
		{"cargo", "nonsense", true}, // cargo extensions
		// npm (has FallbackBehavior — unknown subcommands accepted)
		{"npm", "install", true},
		{"npm", "run", true},
		{"npm", "nonsense", true}, // npm scripts
		// not registered
		{"ls", "anything", false},
	}
	for _, tt := range tests {
		t.Run(tt.exe+"/"+tt.sub, func(t *testing.T) {
			require.Equal(t, tt.want, SupportsSubcommand(tt.exe, tt.sub))
		})
	}
}

func TestIsBenignSubcommand(t *testing.T) {
	tests := []struct {
		exe, sub string
		want     bool
	}{
		// git benign
		{"git", "diff", true},
		{"git", "log", true},
		{"git", "status", true},
		{"git", "show", true},
		{"git", "describe", true},
		{"git", "blame", true},
		{"git", "for-each-ref", true},
		// git non-benign
		{"git", "checkout", false},
		{"git", "commit", false},
		{"git", "push", false},
		// go benign
		{"go", "vet", true},
		{"go", "doc", true},
		{"go", "version", true},
		{"go", "list", true},
		{"go", "help", true},
		// go non-benign
		{"go", "build", false},
		{"go", "test", false},
		// docker benign
		{"docker", "ps", true},
		{"docker", "images", true},
		{"docker", "logs", true},
		{"docker", "inspect", true},
		// docker non-benign
		{"docker", "run", false},
		{"docker", "build", false},
		// cargo benign
		{"cargo", "tree", true},
		{"cargo", "version", true},
		// cargo non-benign
		{"cargo", "build", false},
		// npm benign
		{"npm", "list", true},
		{"npm", "outdated", true},
		// npm non-benign
		{"npm", "install", false},
		// kubectl benign
		{"kubectl", "api-resources", true},
		{"kubectl", "version", true},
		// kubectl non-benign
		{"kubectl", "get", false},
		{"kubectl", "apply", false},
		// not registered
		{"ls", "anything", false},
		// unknown subcommand
		{"git", "nonsense", false},
	}
	for _, tt := range tests {
		t.Run(tt.exe+"/"+tt.sub, func(t *testing.T) {
			require.Equal(t, tt.want, IsBenignSubcommand(tt.exe, tt.sub))
		})
	}
}

func TestExpectsTarget(t *testing.T) {
	// git clone needs endpoint
	require.False(t, ExpectsTarget("git", "clone"))
	// Most registry commands don't set ExpectsTarget
	require.False(t, ExpectsTarget("git", "checkout"))
	require.False(t, ExpectsTarget("docker", "run"))
	// Not registered
	require.False(t, ExpectsTarget("ls", "anything"))
}

func TestNeedsEndpoint(t *testing.T) {
	require.True(t, NeedsEndpoint("git", "clone"))
	require.False(t, NeedsEndpoint("git", "checkout"))
	require.False(t, NeedsEndpoint("git", "push"))
	require.False(t, NeedsEndpoint("docker", "run"))
	require.False(t, NeedsEndpoint("ls", "anything"))
}

func TestSkipFlagPrefixes(t *testing.T) {
	args := []parse.ArgRef{
		{Text: "-C"},
		{Text: "/some/dir"},
		{Text: "build"},
		{Text: "./..."},
	}
	prefixes := []FlagPrefix{{Flag: "-C", HasValue: true}}
	result := SkipFlagPrefixes(args, prefixes)
	require.Len(t, result, 2)
	require.Equal(t, "build", result[0].Text)
	require.Equal(t, "./...", result[1].Text)
}

func TestSkipFlagPrefixes_Multiple(t *testing.T) {
	args := []parse.ArgRef{
		{Text: "-n"},
		{Text: "default"},
		{Text: "--context"},
		{Text: "minikube"},
		{Text: "get"},
		{Text: "pods"},
	}
	prefixes := []FlagPrefix{
		{Flag: "-n", HasValue: true},
		{Flag: "--namespace", HasValue: true},
		{Flag: "--context", HasValue: true},
	}
	result := SkipFlagPrefixes(args, prefixes)
	require.Len(t, result, 2)
	require.Equal(t, "get", result[0].Text)
}

func TestSkipFlagPrefixes_NoMatch(t *testing.T) {
	args := []parse.ArgRef{{Text: "build"}, {Text: "./..."}}
	result := SkipFlagPrefixes(args, []FlagPrefix{{Flag: "-C", HasValue: true}})
	require.Len(t, result, 2)
	require.Equal(t, "build", result[0].Text)
}

func TestSkipFlagPrefixes_Empty(t *testing.T) {
	args := []parse.ArgRef{{Text: "build"}}
	result := SkipFlagPrefixes(args, nil)
	require.Len(t, result, 1)
}

func TestGoCustomOps_Tool_Pprof_File(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	// subArgs for "go tool pprof cpu.pprof" = ["pprof", "cpu.pprof"]
	args := []parse.ArgRef{{Text: "pprof"}, {Text: "cpu.pprof"}}
	ops := goCustomOps("go", unit, args, "tool")
	require.Len(t, ops, 1)
	require.Equal(t, string(model.BehaviorFilesystemRead), ops[0].Kind)
	require.Equal(t, "cpu.pprof", ops[0].TargetValue)
}

func TestGoCustomOps_Tool_Pprof_URL(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	args := []parse.ArgRef{{Text: "pprof"}, {Text: "http://localhost:6060/debug/pprof/heap"}}
	ops := goCustomOps("go", unit, args, "tool")
	require.Len(t, ops, 1)
	require.Equal(t, string(model.BehaviorNetworkFetch), ops[0].Kind)
}

func TestGoCustomOps_Tool_Cover(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	args := []parse.ArgRef{{Text: "cover"}, {Text: "-func"}, {Text: "coverage.cov"}}
	ops := goCustomOps("go", unit, args, "tool")
	require.Len(t, ops, 1)
	require.Equal(t, string(model.BehaviorFilesystemRead), ops[0].Kind)
}

func TestGoCustomOps_Tool_Bare(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	ops := goCustomOps("go", unit, nil, "tool")
	require.Nil(t, ops)
}

func TestGitCustomOps_Push_NoRemote(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	args := []parse.ArgRef{{Text: "origin"}, {Text: "main"}}
	ops := gitCustomOps("git", unit, args, "push")
	require.Len(t, ops, 1)
	require.Equal(t, string(model.BehaviorNetworkFetch), ops[0].Kind)
	// "origin" is not a URL/remote pattern, so no target — just the operation
}

func TestGitCustomOps_Pull_ImplicitOrigin(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	ops := gitCustomOps("git", unit, nil, "pull")
	require.Len(t, ops, 1)
	require.Equal(t, string(model.BehaviorNetworkFetch), ops[0].Kind)
}

func TestGitCustomOps_Clone_WithURL(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	args := []parse.ArgRef{{Text: "https://github.com/user/repo.git"}}
	ops := gitCustomOps("git", unit, args, "clone")
	require.Len(t, ops, 1)
	require.Equal(t, string(model.BehaviorNetworkFetch), ops[0].Kind)
	require.Equal(t, "https://github.com/user/repo.git", ops[0].TargetValue)
}

func TestGitCustomOps_RemoteAdd(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	args := []parse.ArgRef{{Text: "add"}, {Text: "upstream"}, {Text: "https://github.com/other/repo.git"}}
	ops := gitCustomOps("git", unit, args, "remote")
	require.Len(t, ops, 1)
	require.Equal(t, "https://github.com/other/repo.git", ops[0].TargetValue)
}

func TestGitCustomOps_RemoteBare(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	ops := gitCustomOps("git", unit, nil, "remote")
	require.Nil(t, ops) // falls through to declarative
}

func TestKubectlCustomOps_PortForward(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	args := []parse.ArgRef{{Text: "pod/mypod"}, {Text: "8080:80"}}
	ops := kubectlCustomOps("kubectl", unit, args, "port-forward")
	require.Len(t, ops, 1)
	require.Equal(t, "127.0.0.1:8080", ops[0].TargetValue)
}

func TestKubectlCustomOps_NonPortForward(t *testing.T) {
	unit := parse.Unit{ID: "u1"}
	ops := kubectlCustomOps("kubectl", unit, nil, "get")
	require.Nil(t, ops) // falls through to declarative
}

func TestIsRegistered(t *testing.T) {
	require.True(t, IsRegistered("go"))
	require.True(t, IsRegistered("git"))
	require.True(t, IsRegistered("docker"))
	require.False(t, IsRegistered("ls"))
	require.False(t, IsRegistered(""))
}

func TestAllExecutables(t *testing.T) {
	all := AllExecutables()
	require.Greater(t, len(all), 10)
	// Spot check
	found := map[string]bool{}
	for _, e := range all {
		found[e] = true
	}
	require.True(t, found["go"])
	require.True(t, found["git"])
	require.True(t, found["docker"])
	require.True(t, found["cargo"])
}
