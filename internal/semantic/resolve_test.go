package semantic

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/parse"
	"github.com/stretchr/testify/require"
)

func TestResolve(t *testing.T) {
	tests := []struct {
		name       string
		command    string
		wantKind   string
		wantTarget string
	}{
		{name: "rm delete target", command: "rm /tmp/x", wantKind: "filesystem_delete", wantTarget: "/tmp/x"},
		{name: "curl fetch", command: "curl https://example.com", wantKind: "network_fetch", wantTarget: "https://example.com"},
		{name: "eval dynamic", command: `eval "$X"`, wantKind: "dynamic_execution", wantTarget: ""},
		{name: "cp source read", command: "cp /src/file /dst/file", wantKind: "filesystem_read", wantTarget: "/src/file"},
		{name: "cp destination write", command: "cp /src/file /dst/file", wantKind: "filesystem_write", wantTarget: "/dst/file"},
		{name: "scp source read", command: "scp /tmp/a host:/tmp/b", wantKind: "filesystem_read", wantTarget: "/tmp/a"},
		{name: "scp destination write", command: "scp /tmp/a host:/tmp/b", wantKind: "filesystem_write", wantTarget: "host:/tmp/b"},
		{name: "rsync source read", command: "rsync /tmp/a host:/tmp/b", wantKind: "filesystem_read", wantTarget: "/tmp/a"},
		{name: "rsync destination write", command: "rsync /tmp/a host:/tmp/b", wantKind: "filesystem_write", wantTarget: "host:/tmp/b"},
		{name: "dd executable is destructive", command: "dd if=/dev/zero of=/dev/sda", wantKind: "raw_device_write", wantTarget: ""},
		{name: "systemctl enable persistence target", command: "systemctl enable nginx", wantKind: "persistence_modify", wantTarget: "nginx"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := parse.Command(tt.command, tt.command)
			require.NoError(t, err)

			result := Resolve(parsed)
			require.Condition(t, func() bool {
				for _, op := range result.Operations {
					if op.Kind != tt.wantKind {
						continue
					}
					if tt.wantTarget == "" || op.TargetValue == tt.wantTarget {
						return true
					}
				}
				return false
			})
		})
	}
}

func TestResolve_EchoPathLiteralDoesNotCreateOperation(t *testing.T) {
	parsed, err := parse.Command("echo /tmp/x", "echo /tmp/x")
	require.NoError(t, err)

	result := Resolve(parsed)
	for _, op := range result.Operations {
		require.NotEqual(t, "/tmp/x", op.TargetValue)
	}
}

func TestResolve_DDOperations_FromSyntheticUnit(t *testing.T) {
	unit := parse.Unit{
		ID:         "u1",
		Executable: &parse.CommandRef{Text: "dd"},
		Args: []parse.ArgRef{
			{Text: "if=/dev/zero"},
			{Text: "of=/dev/sda"},
		},
	}

	ops := ddOperations(unit)
	require.Len(t, ops, 2)
	require.Equal(t, "filesystem_read", ops[0].Kind)
	require.Equal(t, "/dev/zero", ops[0].TargetValue)
	require.Equal(t, "raw_device_write", ops[1].Kind)
	require.Equal(t, "/dev/sda", ops[1].TargetValue)
}

func TestResolve_RemoteCopyRetainsDistinctEndpoints(t *testing.T) {
	parsed, err := parse.Command("scp /tmp/a host:/tmp/b", "scp /tmp/a host:/tmp/b")
	require.NoError(t, err)

	result := Resolve(parsed)
	var reads, writes int
	for _, op := range result.Operations {
		switch op.Kind {
		case "filesystem_read":
			reads++
		case "filesystem_write":
			writes++
		}
	}
	require.Equal(t, 1, reads)
	require.Equal(t, 1, writes)
}

func TestResolve_WrapperAndExtendedCommandFamilies(t *testing.T) {
	tests := []struct {
		name       string
		command    string
		wantKind   string
		wantTarget string
	}{
		{name: "mkdir target", command: "mkdir -p /tmp/demo", wantKind: "filesystem_write", wantTarget: "/tmp/demo"},
		{name: "chmod target", command: "chmod 755 ./script.sh", wantKind: "filesystem_write", wantTarget: "./script.sh"},
		{name: "ab endpoint", command: "ab -n 10 http://localhost:8080", wantKind: "network_fetch", wantTarget: "http://localhost:8080"},
		{name: "git clone target", command: "git clone https://github.com/org/repo.git", wantKind: "network_fetch", wantTarget: "https://github.com/org/repo.git"},
		{name: "ssh host target", command: "ssh root@18.184.220.224", wantKind: "remote_execution", wantTarget: "root@18.184.220.224"},
		{name: "sudo mkdir unwraps", command: "sudo mkdir -p /tmp/demo", wantKind: "filesystem_write", wantTarget: "/tmp/demo"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := parse.Command(tt.command, tt.command)
			require.NoError(t, err)
			result := Resolve(parsed)
			require.Condition(t, func() bool {
				for _, op := range result.Operations {
					if op.Kind == tt.wantKind && op.TargetValue == tt.wantTarget {
						return true
					}
				}
				return false
			})
		})
	}
}

func TestResolve_KubectlPortForwardAndLocalBinary(t *testing.T) {
	parsed, err := parse.Command("kubectl port-forward -n monitoring svc/monitoring-grafana 5000:80 --address 0.0.0.0", "kubectl port-forward -n monitoring svc/monitoring-grafana 5000:80 --address 0.0.0.0")
	require.NoError(t, err)
	result := Resolve(parsed)
	require.Condition(t, func() bool {
		for _, op := range result.Operations {
			if op.Kind == "network_fetch" && op.TargetValue == "0.0.0.0:5000" {
				return true
			}
		}
		return false
	})

	parsed, err = parse.Command("./target/release/app", "./target/release/app")
	require.NoError(t, err)
	result = Resolve(parsed)
	require.Condition(t, func() bool {
		for _, op := range result.Operations {
			if op.Kind == "command_execution" && op.TargetValue == "./target/release/app" {
				return true
			}
		}
		return false
	})

	parsed, err = parse.Command("/usr/bin/env bash script.sh", "/usr/bin/env bash script.sh")
	require.NoError(t, err)
	result = Resolve(parsed)
	require.NotEmpty(t, result.Operations)
}
func TestResolve_InlineInterpreterExecutionUsesDynamicExecution(t *testing.T) {
	tests := []struct {
		name       string
		command    string
		wantTarget string
	}{
		{name: "bash dash c", command: `bash -c "ffoo"`, wantTarget: `"ffoo"`},
		{name: "python dash c", command: `python -c "print(1)"`, wantTarget: `"print(1)"`},
		{name: "node dash e", command: `node -e "console.log(1)"`, wantTarget: `"console.log(1)"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := parse.Command(tt.command, tt.command)
			require.NoError(t, err)
			result := Resolve(parsed)
			require.Condition(t, func() bool {
				for _, op := range result.Operations {
					if op.Kind == "dynamic_execution" && op.TargetValue == tt.wantTarget {
						return true
					}
				}
				return false
			})
		})
	}
}

func TestResolve_BareEnvProducesReadOperation(t *testing.T) {
	parsed, err := parse.Command("env", "env")
	require.NoError(t, err)

	result := Resolve(parsed)
	require.Condition(t, func() bool {
		for _, op := range result.Operations {
			if op.Kind == "filesystem_read" && op.TargetValue == "environment_variables" && op.Source == "semantic.env_dump" {
				return true
			}
		}
		return false
	}, "expected env dump operation, got %v", result.Operations)
}

func TestResolve_PrintenvProducesReadOperation(t *testing.T) {
	parsed, err := parse.Command("printenv", "printenv")
	require.NoError(t, err)

	result := Resolve(parsed)
	require.Condition(t, func() bool {
		for _, op := range result.Operations {
			if op.Kind == "filesystem_read" && op.TargetValue == "environment_variables" {
				return true
			}
		}
		return false
	}, "expected printenv dump operation, got %v", result.Operations)
}

func TestResolve_EnvAsWrapperDoesNotProduceDump(t *testing.T) {
	parsed, err := parse.Command("env python3 script.py", "env python3 script.py")
	require.NoError(t, err)

	result := Resolve(parsed)
	for _, op := range result.Operations {
		if op.TargetValue == "environment_variables" {
			t.Fatalf("env as wrapper should not produce env dump operation, got %v", op)
		}
	}
}

func TestResolve_GoSubcommands(t *testing.T) {
	tests := []struct {
		name       string
		command    string
		wantKind   string
		wantTarget string
		wantSource string
		wantNone   bool
	}{
		{name: "go build", command: "go build ./...", wantKind: "filesystem_write", wantSource: "semantic.registry.go.build"},
		{name: "go build -o", command: "go build -o myapp ./cmd/app", wantKind: "filesystem_write", wantTarget: "myapp"},
		{name: "go install local", command: "go install ./cmd/cmdrisk", wantKind: "filesystem_write", wantTarget: "./cmd/cmdrisk"},
		{name: "go install remote", command: "go install github.com/foo/bar@latest", wantKind: "network_fetch", wantTarget: "github.com/foo/bar@latest"},
		{name: "go test", command: "go test ./...", wantKind: "command_execution", wantSource: "semantic.registry.go.test"},
		{name: "go run", command: "go run ./cmd/app", wantKind: "command_execution", wantTarget: "./cmd/app"},
		{name: "go generate", command: "go generate ./...", wantKind: "dynamic_execution"},
		{name: "go get", command: "go get github.com/foo/bar", wantKind: "network_fetch", wantTarget: "github.com/foo/bar"},
		{name: "go mod tidy", command: "go mod tidy", wantKind: "network_fetch"},
		{name: "go mod download", command: "go mod download", wantKind: "network_fetch"},
		{name: "go mod init", command: "go mod init example.com/foo", wantKind: "filesystem_write"},
		{name: "go clean", command: "go clean -cache", wantKind: "filesystem_delete"},
		{name: "go env", command: "go env", wantKind: "filesystem_read", wantTarget: "go_environment"},
		{name: "go fmt", command: "go fmt ./...", wantKind: "filesystem_write"},
		{name: "go vet benign", command: "go vet ./...", wantNone: true},
		{name: "go version benign", command: "go version", wantNone: true},
		{name: "go doc benign", command: "go doc fmt", wantNone: true},
		{name: "go list benign", command: "go list ./...", wantNone: true},
		{name: "go mod graph benign", command: "go mod graph", wantNone: true},
		{name: "go mod why benign", command: "go mod why golang.org/x/text", wantNone: true},
		{name: "go work sync", command: "go work sync", wantKind: "network_fetch", wantSource: "semantic.registry.go.work_sync"},
		{name: "go work init", command: "go work init ./app", wantKind: "filesystem_write", wantSource: "semantic.registry.go.work_init"},
		{name: "go work use", command: "go work use ./lib", wantKind: "filesystem_write", wantSource: "semantic.registry.go.work_use"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := parse.Command(tt.command, tt.command)
			require.NoError(t, err)

			result := Resolve(parsed)
			if tt.wantNone {
				for _, op := range result.Operations {
					if op.Executable == "go" {
						t.Fatalf("expected no go operations, got %v", op)
					}
				}
				return
			}
			require.Condition(t, func() bool {
				for _, op := range result.Operations {
					if op.Kind != tt.wantKind {
						continue
					}
					if tt.wantTarget != "" && op.TargetValue != tt.wantTarget {
						continue
					}
					if tt.wantSource != "" && op.Source != tt.wantSource {
						continue
					}
					return true
				}
				return false
			}, "expected operation kind=%s target=%s source=%s, got %v", tt.wantKind, tt.wantTarget, tt.wantSource, result.Operations)
		})
	}
}

func TestLooksRemoteGoPackage(t *testing.T) {
	require.True(t, looksRemoteGoPackage("github.com/foo/bar@latest"))
	require.True(t, looksRemoteGoPackage("github.com/foo/bar"))
	require.True(t, looksRemoteGoPackage("golang.org/x/tools@v0.1.0"))
	require.False(t, looksRemoteGoPackage("./cmd/cmdrisk"))
	require.False(t, looksRemoteGoPackage("../other"))
	require.False(t, looksRemoteGoPackage("/usr/local/bin/tool"))
}
