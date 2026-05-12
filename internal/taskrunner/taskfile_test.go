package taskrunner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseTaskfile_SimpleTasks(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  install:
    cmds:
      - go install ./cmd/cmdrisk
  build:
    cmds:
      - go build -o cmdrisk ./cmd/cmdrisk
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks, 2)
	require.Len(t, root.Tasks["install"].Cmds, 1)
	require.Equal(t, "go install ./cmd/cmdrisk", root.Tasks["install"].Cmds[0].Cmd)
}

func TestParseTaskfile_StringTask(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  hello: echo "Hello World"
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["hello"].Cmds, 1)
	require.Equal(t, `echo "Hello World"`, root.Tasks["hello"].Cmds[0].Cmd)
}

func TestParseTaskfile_ArrayTask(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  build:
    - go mod tidy
    - go build ./...
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["build"].Cmds, 2)
	require.Equal(t, "go mod tidy", root.Tasks["build"].Cmds[0].Cmd)
	require.Equal(t, "go build ./...", root.Tasks["build"].Cmds[1].Cmd)
}

func TestParseTaskfile_CmdShorthand(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  test:
    cmd: go test ./...
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["test"].Cmds, 1)
	require.Equal(t, "go test ./...", root.Tasks["test"].Cmds[0].Cmd)
}

func TestParseTaskfile_WithDeps(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  deploy:
    deps: [build, test]
    cmds:
      - scp ./bin/app prod:/opt/app/
  build:
    cmds:
      - go build -o ./bin/app ./cmd/app
  test:
    cmds:
      - go test ./...
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["deploy"].Deps, 2)
	require.Equal(t, "build", root.Tasks["deploy"].Deps[0].Task)
	require.Equal(t, "test", root.Tasks["deploy"].Deps[1].Task)
}

func TestParseTaskfile_ObjectDeps(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  deploy:
    deps:
      - task: build
      - task: test
    cmds:
      - echo done
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["deploy"].Deps, 2)
	require.Equal(t, "build", root.Tasks["deploy"].Deps[0].Task)
}

func TestParseTaskfile_ObjectCmds(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  deploy:
    cmds:
      - cmd: echo deploying
      - scp ./bin/app prod:/opt/
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["deploy"].Cmds, 2)
	require.Equal(t, "echo deploying", root.Tasks["deploy"].Cmds[0].Cmd)
	require.Equal(t, "scp ./bin/app prod:/opt/", root.Tasks["deploy"].Cmds[1].Cmd)
}

func TestParseTaskfile_TaskRefInCmds(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  deploy:
    cmds:
      - task: build
      - echo "deploying"
  build:
    cmds:
      - go build .
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["deploy"].Cmds, 2)
	require.Equal(t, "build", root.Tasks["deploy"].Cmds[0].TaskRef)
	require.Equal(t, "", root.Tasks["deploy"].Cmds[0].Cmd)
	require.Equal(t, `echo "deploying"`, root.Tasks["deploy"].Cmds[1].Cmd)
}

func TestParseTaskfile_DeferredCmd(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  with-cleanup:
    cmds:
      - echo "Starting"
      - defer: echo "Cleaning up"
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["with-cleanup"].Cmds, 2)
	require.False(t, root.Tasks["with-cleanup"].Cmds[0].Deferred)
	require.Equal(t, `echo "Starting"`, root.Tasks["with-cleanup"].Cmds[0].Cmd)
	require.True(t, root.Tasks["with-cleanup"].Cmds[1].Deferred)
	require.Equal(t, `echo "Cleaning up"`, root.Tasks["with-cleanup"].Cmds[1].Cmd)
}

func TestParseTaskfile_DeferredTaskRef(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  main:
    cmds:
      - echo "work"
      - defer:
          task: cleanup
  cleanup:
    cmds:
      - echo "cleaned"
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["main"].Cmds, 2)
	require.True(t, root.Tasks["main"].Cmds[1].Deferred)
	require.Equal(t, "cleanup", root.Tasks["main"].Cmds[1].TaskRef)
}

func TestParseTaskfile_ForLoop(t *testing.T) {
	data := []byte(`
version: "3"
tasks:
  greet:
    cmds:
      - for: [alice, bob]
        cmd: echo "Hello {{.ITEM}}"
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Tasks["greet"].Cmds, 1)
	require.Equal(t, `echo "Hello {{.ITEM}}"`, root.Tasks["greet"].Cmds[0].Cmd)
}

func TestParseTaskfile_Includes(t *testing.T) {
	data := []byte(`
version: "3"
includes:
  backend: ./backend
  frontend:
    taskfile: ./frontend/Taskfile.yml
    dir: ./frontend
tasks:
  hello:
    cmds:
      - echo hi
`)
	root, err := parseTaskfile(data)
	require.NoError(t, err)
	require.Len(t, root.Includes, 2)
	require.Equal(t, "./backend", root.Includes["backend"].Taskfile)
	require.Equal(t, "./frontend/Taskfile.yml", root.Includes["frontend"].Taskfile)
}

// --- Resolution tests ---

func TestResolveTaskfileTarget_Simple(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"install": {Cmds: []taskfileCmd{{Cmd: "go install ./cmd/cmdrisk"}}},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "install", nil)
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Len(t, cmds, 1)
	require.Equal(t, "go install ./cmd/cmdrisk", cmds[0].Raw)
	require.Equal(t, "install", cmds[0].FromTarget)
}

func TestResolveTaskfileTarget_WithDeps(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"deploy": {
				Deps: []taskfileDep{{Task: "build"}, {Task: "test"}},
				Cmds: []taskfileCmd{{Cmd: "scp ./bin/app prod:/opt/"}},
			},
			"build": {Cmds: []taskfileCmd{{Cmd: "go build -o ./bin/app ./cmd/app"}}},
			"test":  {Cmds: []taskfileCmd{{Cmd: "go test ./..."}}},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "deploy", nil)
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Len(t, cmds, 3)
	require.Equal(t, "go build -o ./bin/app ./cmd/app", cmds[0].Raw)
	require.Equal(t, "build", cmds[0].FromTarget)
	require.Equal(t, "go test ./...", cmds[1].Raw)
	require.Equal(t, "test", cmds[1].FromTarget)
	require.Equal(t, "scp ./bin/app prod:/opt/", cmds[2].Raw)
	require.Equal(t, "deploy", cmds[2].FromTarget)
}

func TestResolveTaskfileTarget_TaskRefInCmds(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"deploy": {
				Cmds: []taskfileCmd{
					{TaskRef: "build"},
					{Cmd: "echo deploying"},
				},
			},
			"build": {Cmds: []taskfileCmd{{Cmd: "go build ."}}},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "deploy", nil)
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Len(t, cmds, 2)
	require.Equal(t, "go build .", cmds[0].Raw)
	require.Equal(t, "build", cmds[0].FromTarget)
	require.Equal(t, "echo deploying", cmds[1].Raw)
	require.Equal(t, "deploy", cmds[1].FromTarget)
}

func TestResolveTaskfileTarget_DeferredCmds(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"main": {
				Cmds: []taskfileCmd{
					{Cmd: "echo start"},
					{Cmd: "echo cleanup", Deferred: true},
					{Cmd: "echo work"},
				},
			},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "main", nil)
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Len(t, cmds, 3)
	// Non-deferred first, then deferred
	require.Equal(t, "echo start", cmds[0].Raw)
	require.Equal(t, "echo work", cmds[1].Raw)
	require.Equal(t, "echo cleanup", cmds[2].Raw)
}

func TestResolveTaskfileTarget_DeferredTaskRef(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"main": {
				Cmds: []taskfileCmd{
					{Cmd: "echo work"},
					{TaskRef: "cleanup", Deferred: true},
				},
			},
			"cleanup": {Cmds: []taskfileCmd{{Cmd: "rm -f /tmp/lock"}}},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "main", nil)
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Len(t, cmds, 2)
	require.Equal(t, "echo work", cmds[0].Raw)
	require.Equal(t, "rm -f /tmp/lock", cmds[1].Raw)
	require.Equal(t, "cleanup", cmds[1].FromTarget)
}

func TestResolveTaskfileTarget_TemplateWarning(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"greet": {Cmds: []taskfileCmd{{Cmd: `echo "Hello {{.NAME}}"`}}},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "greet", nil)
	require.NoError(t, err)
	require.Len(t, cmds, 1)
	require.Len(t, warnings, 1)
	require.Equal(t, "template_variable", warnings[0].Code)
}

func TestResolveTaskfileTarget_NamespacedTarget(t *testing.T) {
	root := taskfileRoot{
		Tasks:    map[string]taskfileTask{},
		Includes: map[string]taskfileInclude{"backend": {Taskfile: "./backend"}},
	}
	_, warnings, err := resolveTaskfileTarget(root, "backend:build", nil)
	require.NoError(t, err)
	require.Len(t, warnings, 1)
	require.Equal(t, "include_not_resolved", warnings[0].Code)
}

func TestResolveTaskfileTarget_CircularDependency(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"a": {Deps: []taskfileDep{{Task: "b"}}, Cmds: []taskfileCmd{{Cmd: "echo a"}}},
			"b": {Deps: []taskfileDep{{Task: "a"}}, Cmds: []taskfileCmd{{Cmd: "echo b"}}},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "a", nil)
	require.NoError(t, err)
	require.Len(t, warnings, 1)
	require.Equal(t, "circular_dependency", warnings[0].Code)
	require.Len(t, cmds, 2) // echo b (from b), echo a (from a)
}

func TestResolveTaskfileTarget_NotFound(t *testing.T) {
	root := taskfileRoot{Tasks: map[string]taskfileTask{}}
	_, _, err := resolveTaskfileTarget(root, "missing", nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found")
}

func TestResolveTaskfileTarget_NestedDeps(t *testing.T) {
	root := taskfileRoot{
		Tasks: map[string]taskfileTask{
			"deploy": {Deps: []taskfileDep{{Task: "build"}}},
			"build":  {Deps: []taskfileDep{{Task: "lint"}}, Cmds: []taskfileCmd{{Cmd: "go build ."}}},
			"lint":   {Cmds: []taskfileCmd{{Cmd: "go vet ./..."}}},
		},
	}
	cmds, warnings, err := resolveTaskfileTarget(root, "deploy", nil)
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Len(t, cmds, 2)
	require.Equal(t, "go vet ./...", cmds[0].Raw)
	require.Equal(t, "lint", cmds[0].FromTarget)
	require.Equal(t, "go build .", cmds[1].Raw)
	require.Equal(t, "build", cmds[1].FromTarget)
}
