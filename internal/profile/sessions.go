package profile

import (
	"fmt"

	"github.com/alexno10/seccomp-profiler/internal/ebpf"
)

// The collector snapshot belongs to the entire session, even when written
// into several target artifacts. Merged artifacts retain the source totals.
type sessionErrors map[string]ebpf.ErrorStats

func (m sessionErrors) total() ebpf.ErrorStats {
	var total ebpf.ErrorStats
	for _, stats := range m {
		total = total.Add(stats)
	}
	return total
}

func (m sessionErrors) include(r *RawProfileV1) error {
	sources := sessionErrors(r.ErrorsBySession)
	if len(sources) > 0 {
		if sources.total() != r.KernelErrors || r.SessionID != "" {
			return fmt.Errorf("inconsistent merged kernel error totals")
		}
	} else if r.KernelErrors.Any() {
		sources = sessionErrors{r.SessionID: r.KernelErrors}
	}
	for id, stats := range sources {
		if prev, ok := m[id]; id == "" || (ok && prev != stats) {
			return fmt.Errorf("missing or conflicting kernel error session %q", id)
		}
		m[id] = stats
	}
	return nil
}

// MergedKernelErrors combines the per-target results of MergeRawProfiles.
func MergedKernelErrors(profiles []*BuiltProfile) (ebpf.ErrorStats, error) {
	sessions := make(sessionErrors)
	for _, p := range profiles {
		if err := sessions.include(&p.Raw); err != nil {
			return ebpf.ErrorStats{}, err
		}
	}
	return sessions.total(), nil
}
