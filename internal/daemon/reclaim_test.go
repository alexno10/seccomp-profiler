package daemon

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/alexno10/seccomp-profiler/internal/docker"
	"github.com/alexno10/seccomp-profiler/internal/ebpf"
)

type failingReclaim struct {
	testStopCollector
	failRead, deleted bool
}

func (c *failingReclaim) FlushCgroup(uint64) (ebpf.CgroupStats, bool, error) {
	if c.failRead {
		return ebpf.CgroupStats{}, false, errors.New("snapshot failed")
	}
	return ebpf.CgroupStats{}, true, nil
}

func (c *failingReclaim) DeleteCgroup(uint64) error {
	c.deleted = true
	return errors.New("delete failed")
}

func TestReclaimFailureReportedAtStop(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, failRead := range []bool{true, false} {
		c := &failingReclaim{failRead: failRead}
		corr := docker.NewCorrelator(nil)
		corr.BindCgroup(12, "abc")
		s, err := NewServer(Config{StoppedMarkerPath: "marker"}, c, corr)
		if err != nil {
			t.Fatal(err)
		}
		s.HandleDockerEvent(docker.DockerEvent{Action: "die", ID: "abc"})
		if c.deleted == failRead {
			t.Errorf("delete attempted=%v after read error=%v", c.deleted, failRead)
		}
		resp := s.executeStop()
		if !resp.OK || resp.GatePassed || !strings.Contains(resp.GateReason, "reclaim") {
			t.Errorf("missing reclaim failure: %+v", resp)
		}
	}
}

func TestFailedStopPreservesWorkingReference(t *testing.T) {
	t.Chdir(t.TempDir())
	var stats ebpf.CgroupStats
	stats.Counts[0] = 1
	corr := docker.NewCorrelator(nil)
	corr.BindCgroup(1, "api")
	s, err := NewServer(Config{StoppedMarkerPath: "marker", CommittedProfile: "base/{name}.json", WorkingCommitted: "out/{name}.json", OutputDir: "out", OnChange: "fail", BaselineMode: "none", Arch: "amd64"}, &testStopCollector{stats: map[uint64]ebpf.CgroupStats{1: stats}}, corr)
	if err != nil {
		t.Fatal(err)
	}
	if resp := s.executeStop(); !resp.OK || resp.GatePassed {
		t.Fatalf("unexpected stop: %+v", resp)
	}
	if _, err := os.Stat("out/api.json"); !os.IsNotExist(err) {
		t.Fatal("failed stop published to working reference")
	}
	if _, err := os.Stat("out/api.suggested.json"); err != nil {
		t.Fatal(err)
	}
}
