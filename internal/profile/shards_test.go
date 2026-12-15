package profile

import (
	"os"
	"testing"
	"time"

	"github.com/alexno10/seccomp-profiler/internal/ebpf"
)

func TestFailedGateProtectsOtherTargetsReference(t *testing.T) {
	t.Chdir(t.TempDir())
	targets := []*BuiltProfile{{TargetName: "api"}, {TargetName: "prod-api"}}
	if _, err := WriteTargetFiles("out", "raw", "lock.json", targets); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile("out/prod-api.json")
	if err != nil {
		t.Fatal(err)
	}
	targets[1].OCI.DefaultAction = "SCMP_ACT_ERRNO"
	results, err := WriteEvaluatedTargets("out", "raw", "lock.json", targets, false, "out/prod-{name}.json", "")
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile("out/prod-api.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || results[1].SuggestedPath == "" || results[0].SuggestedPath != "" {
		t.Fatalf("failed gate must protect api's reference and allow separate outputs: %+v", results)
	}
	if _, err := WriteEvaluatedTargets("out", "raw", "lock.json", targets, false, "out/{name}.json", "out/{name}.suggested.json"); err == nil {
		t.Error("expected error when candidate would replace a working reference")
	}
}

func TestMergeDeduplicatesCopiesAndRejectsPartialOverlap(t *testing.T) {
	a := RawProfileV1{Target: RawTargetInfo{Name: "api", Containers: []RawContainerInfo{{ID: "a"}, {ID: "b"}}, ContainerCount: 2}, KernelErrors: ebpf.ErrorStats{ReadErrors: 1}, Syscalls: map[string]RawSyscallEntry{"read": {TotalCalls: 5, ContainersSeen: 1}}}
	b := a
	out, err := MergeRawProfiles([]*RawProfileV1{&a, &b}, time.Time{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if r := out[0].Raw; r.Syscalls["read"].TotalCalls != 5 || r.Syscalls["read"].ContainersSeen != 1 || r.KernelErrors.ReadErrors != 1 {
		t.Errorf("duplicate counted: %+v", r)
	}
	b.Target.Containers = []RawContainerInfo{{ID: "b"}, {ID: "c"}}
	if _, err := MergeRawProfiles([]*RawProfileV1{&a, &b}, time.Time{}, "test"); err == nil {
		t.Fatal("ambiguous partial overlap accepted")
	}
}
