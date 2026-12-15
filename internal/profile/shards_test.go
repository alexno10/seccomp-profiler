package profile

import (
	"testing"
	"time"

	"github.com/alexno10/seccomp-profiler/internal/ebpf"
)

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
