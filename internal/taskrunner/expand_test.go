package taskrunner

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDetect_TaskRunner(t *testing.T) {
	runner, target := Detect("task", []string{"install"})
	require.Equal(t, RunnerTask, runner)
	require.Equal(t, "install", target)
}

func TestDetect_TaskRunnerWithFlags(t *testing.T) {
	runner, target := Detect("task", []string{"-v", "deploy"})
	require.Equal(t, RunnerTask, runner)
	require.Equal(t, "deploy", target)
}

func TestDetect_TaskRunnerNoTarget(t *testing.T) {
	runner, target := Detect("task", []string{"-l"})
	require.Equal(t, RunnerKind(""), runner)
	require.Equal(t, "", target)
}

func TestDetect_UnknownRunner(t *testing.T) {
	runner, target := Detect("ls", []string{"-la"})
	require.Equal(t, RunnerKind(""), runner)
	require.Equal(t, "", target)
}

func TestExpand_Taskfile(t *testing.T) {
	taskfileContent := `
version: "3"
tasks:
  install:
    cmds:
      - go install ./cmd/cmdrisk
  build:
    cmds:
      - go build -o cmdrisk ./cmd/cmdrisk
`
	readFile := fakeFileReader(map[string]string{
		"/project/Taskfile.yaml": taskfileContent,
	})

	result, err := Expand(RunnerTask, "install", "/project", readFile)
	require.NoError(t, err)
	require.Equal(t, "task", result.Runner)
	require.Equal(t, "install", result.Target)
	require.Equal(t, "/project/Taskfile.yaml", result.DefinitionFile)
	require.False(t, result.Uncertain)
	require.Len(t, result.Commands, 1)
	require.Equal(t, "go install ./cmd/cmdrisk", result.Commands[0].Raw)
}

func TestExpand_Taskfile_WithDeps(t *testing.T) {
	taskfileContent := `
version: "3"
tasks:
  deploy:
    deps: [build, test]
    cmds:
      - scp ./bin/app prod:/opt/app/
      - ssh prod systemctl restart app
  build:
    cmds:
      - go build -o ./bin/app ./cmd/app
  test:
    cmds:
      - go test ./...
`
	readFile := fakeFileReader(map[string]string{
		"/project/Taskfile.yaml": taskfileContent,
	})

	result, err := Expand(RunnerTask, "deploy", "/project", readFile)
	require.NoError(t, err)
	require.False(t, result.Uncertain)
	require.Len(t, result.Commands, 4)
	require.Equal(t, "go build -o ./bin/app ./cmd/app", result.Commands[0].Raw)
	require.Equal(t, "go test ./...", result.Commands[1].Raw)
	require.Equal(t, "scp ./bin/app prod:/opt/app/", result.Commands[2].Raw)
	require.Equal(t, "ssh prod systemctl restart app", result.Commands[3].Raw)
}

func TestExpand_Taskfile_NotFound(t *testing.T) {
	readFile := fakeFileReader(map[string]string{})

	_, err := Expand(RunnerTask, "install", "/project", readFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no Taskfile found")
}

func TestExpand_Taskfile_TargetNotFound(t *testing.T) {
	taskfileContent := `
version: "3"
tasks:
  build:
    cmds:
      - go build .
`
	readFile := fakeFileReader(map[string]string{
		"/project/Taskfile.yaml": taskfileContent,
	})

	_, err := Expand(RunnerTask, "missing", "/project", readFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found")
}

func TestExpand_Taskfile_CircularDep(t *testing.T) {
	taskfileContent := `
version: "3"
tasks:
  a:
    deps: [b]
    cmds:
      - echo a
  b:
    deps: [a]
    cmds:
      - echo b
`
	readFile := fakeFileReader(map[string]string{
		"/project/Taskfile.yaml": taskfileContent,
	})

	result, err := Expand(RunnerTask, "a", "/project", readFile)
	require.NoError(t, err)
	require.True(t, result.Uncertain)
	require.Len(t, result.Warnings, 1)
	require.Equal(t, "circular_dependency", result.Warnings[0].Code)
}

func TestExpand_Taskfile_SearchesParentDirs(t *testing.T) {
	taskfileContent := `
version: "3"
tasks:
  build:
    cmds:
      - go build .
`
	readFile := fakeFileReader(map[string]string{
		"/project/Taskfile.yaml": taskfileContent,
	})

	result, err := Expand(RunnerTask, "build", "/project/src/pkg", readFile)
	require.NoError(t, err)
	require.Equal(t, "/project/Taskfile.yaml", result.DefinitionFile)
	require.Len(t, result.Commands, 1)
}

// fakeFileReader returns a readFile function backed by an in-memory map.
func fakeFileReader(files map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		content, ok := files[path]
		if !ok {
			return nil, fmt.Errorf("file not found: %s", path)
		}
		return []byte(content), nil
	}
}
