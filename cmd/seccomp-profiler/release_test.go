package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFailedMergePreservesSharedReference(t *testing.T) {
	t.Chdir(t.TempDir())
	writeShard := func(name string) {
		t.Helper()
		data := `{"schemaVersion":"v1","host":{"arch":"amd64"},"target":{"name":"api"},"syscalls":{"` + name + `":{"totalCalls":1}}}`
		if err := os.WriteFile("input.json", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.FromSlash(".seccomp-profiler/" + path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	writeShard("read")
	if err := runMerge([]string{"input.json"}); err != nil {
		t.Fatal(err)
	}
	original, lock := read("profiles/api.json"), read("lock.json")
	writeShard("write")
	if err := runMerge([]string{"--on-change", "fail", "input.json"}); err == nil || !strings.Contains(err.Error(), "api:write") {
		t.Fatalf("expected policy failure, got %v", err)
	}
	if read("profiles/api.json") != original || read("lock.json") != lock {
		t.Fatal("failed merge changed reference or lock")
	}
	if !strings.Contains(read("profiles/api.suggested.json"), `"write"`) || !strings.Contains(read("raw/api.profile.v1.json"), `"write"`) {
		t.Fatal("missing diagnostic artifacts")
	}
}

func TestMergeCountsKernelErrorsOncePerSession(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, target := range []string{"api", "worker", "web"} {
		id := "one"
		if target == "web" {
			id = "two"
		}
		data := `{"schemaVersion":"v1","sessionId":"` + id + `","target":{"name":"` + target + `"},"kernelErrors":{"ringbufDrops":1},"syscalls":{"read":{}}}`
		if err := os.WriteFile(target, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"api", "worker", "web"}, {"--input-dir", ".seccomp-profiler/raw"}} {
		if err := runMerge(args); err == nil || !strings.Contains(err.Error(), "ringbufDrops=2 ") {
			t.Fatalf("want two independent drops, got %v", err)
		}
	}
}
