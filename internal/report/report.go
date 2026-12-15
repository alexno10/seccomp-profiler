package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/alexno10/seccomp-profiler/internal/diff"
	"github.com/alexno10/seccomp-profiler/internal/ebpf"
	"github.com/alexno10/seccomp-profiler/internal/profile"
	"github.com/alexno10/seccomp-profiler/internal/selector"
)

type SummaryInput struct {
	Profiles     []*profile.BuiltProfile
	WriteResults []profile.WriteResult
	Diffs        []*diff.TargetDiff
	Skipped      []selector.SkippedContainer
	DriftNotes   []string
	UpdatedPaths []string
	KernelErrors ebpf.ErrorStats
	Prune        bool
	GatePassed   bool
	GateReason   string
}

// mdCell escapes content that comes from container labels, image names, or
// approval reasons so it cannot break the markdown table layout or inject HTML
// tags/comments/links into the GitHub job summary.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "[", "\\[")
	s = strings.ReplaceAll(s, "]", "\\]")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func RenderMarkdown(in SummaryInput) string {
	var b strings.Builder

	totalAdded := 0
	totalHighRisk := 0
	totalRemoved := 0
	totalEscalated := 0
	unapprovedCount := 0

	diffByTarget := make(map[string]*diff.TargetDiff)
	for _, d := range in.Diffs {
		diffByTarget[d.TargetName] = d
		totalAdded += len(d.Added)
		totalRemoved += len(d.Removed)
		totalEscalated += len(d.Escalated)
		for _, a := range d.Added {
			if a.Risk == diff.RiskHigh {
				totalHighRisk++
			}
			if !a.Approved {
				unapprovedCount++
			}
		}
		for _, e := range d.Escalated {
			totalHighRisk++
			if !e.Approved {
				unapprovedCount++
			}
		}
		for _, ac := range d.ArgsChangeDetails {
			totalHighRisk++
			if !ac.Approved {
				unapprovedCount++
			}
		}
	}

	writeByTarget := make(map[string]profile.WriteResult)
	for _, w := range in.WriteResults {
		writeByTarget[w.TargetName] = w
	}

	gateBadge := "PASSED"
	if !in.GatePassed {
		gateBadge = "FAILED"
	}

	removedLabel := "informational"
	if in.Prune {
		removedLabel = "pruned"
	}

	fmt.Fprintf(&b, "## eBPF Seccomp Profiler Summary (%s)\n\n", gateBadge)
	fmt.Fprintf(&b, "**+%d new syscalls (%d high-risk)", totalAdded, totalHighRisk)
	if totalEscalated > 0 {
		fmt.Fprintf(&b, ", %d constraint escalations", totalEscalated)
	}
	fmt.Fprintf(&b, "  -%d removed (%s)**\n\n", totalRemoved, removedLabel)
	if in.GateReason != "" {
		fmt.Fprintf(&b, "- **Security Gate:** `%s` — %s\n\n", gateBadge, mdCell(in.GateReason))
	}
	if in.Prune {
		fmt.Fprintf(&b, "- **Prune mode:** syscalls removed from the committed profile were NOT re-added; review removed syscalls below before merging.\n\n")
	}
	for _, note := range in.DriftNotes {
		fmt.Fprintf(&b, "> [!WARNING]\n> %s\n\n", mdCell(note))
	}
	var updated, suggestions []string
	for _, p := range in.UpdatedPaths {
		if strings.HasSuffix(p, ".suggested.json") {
			suggestions = append(suggestions, p)
		} else {
			updated = append(updated, p)
		}
	}
	if len(updated) > 0 {
		fmt.Fprintf(&b, "- **on-change: update-pr** wrote updated profiles to:\n")
		for _, p := range updated {
			fmt.Fprintf(&b, "  - `%s`\n", mdCell(p))
		}
		fmt.Fprintf(&b, "\n  Commit these files to accept the new syscalls.\n\n")
	}
	if len(suggestions) > 0 {
		fmt.Fprintln(&b, "- **Suggested profiles** — Review the differences and apply desired changes to the original profiles before committing.")
		for _, p := range suggestions {
			fmt.Fprintf(&b, "  - `%s`\n", mdCell(p))
		}
		fmt.Fprintln(&b)
	}

	renderedDiffs := make(map[string]bool)
	for _, p := range in.Profiles {
		tName := p.TargetName
		fmt.Fprintf(&b, "### Target: `%s`\n\n", mdCell(tName))
		fmt.Fprintf(&b, "- **Group By:** `%s` | **Containers Merged:** `%d` | **Detected Runtimes:** `%s`\n",
			mdCell(p.Raw.Target.GroupBy),
			p.Raw.Target.ContainerCount,
			mdCell(strings.Join(p.Raw.Target.DetectedRuntimes, ", ")),
		)
		if wr, ok := writeByTarget[tName]; ok {
			if wr.ProtectedManualEdit {
				fmt.Fprintf(&b, "- **Protected Hand-Edited Profile:** kept `%s` untouched; wrote suggested profile to `%s`\n", mdCell(wr.ProfilePath), mdCell(wr.SuggestedPath))
			} else if wr.SuggestedPath != "" {
				fmt.Fprintf(&b, "- **Gate failed** — kept reference `%s` unchanged. Review `%s` (raw: `%s`).\n", mdCell(wr.ProfilePath), mdCell(wr.SuggestedPath), mdCell(wr.RawPath))
			} else {
				fmt.Fprintf(&b, "- **Profile Output:** `%s` (raw: `%s`)\n", mdCell(wr.ProfilePath), mdCell(wr.RawPath))
			}
		}
		fmt.Fprintln(&b)

		if p.Raw.Target.CompatSyscallCount > 0 {
			fmt.Fprintf(&b, "> [!WARNING]\n> 32-bit compatibility syscalls detected (%d calls) in target `%s`. seccomp-profiler does not support 32-bit compat: the generated profile covers native 64-bit syscalls only and the security gate fails. Rebuild the workload as 64-bit.\n\n",
				p.Raw.Target.CompatSyscallCount, mdCell(tName))
		}

		sourceCounts := make(map[string]int)
		var neverObserved []string
		var lowCoverage []string
		containerCount := p.Raw.Target.ContainerCount

		var allSyscalls []string
		for sc := range p.Raw.Syscalls {
			allSyscalls = append(allSyscalls, sc)
		}
		sort.Strings(allSyscalls)

		for _, sc := range allSyscalls {
			meta := p.Raw.Syscalls[sc]
			for _, src := range meta.Sources {
				sourceCounts[src]++
			}
			if meta.ContainersSeen == 0 {
				neverObserved = append(neverObserved, sc)
			} else if containerCount > 1 && meta.ContainersSeen < containerCount {
				lowCoverage = append(lowCoverage, fmt.Sprintf("%s (%d/%d)", sc, meta.ContainersSeen, containerCount))
			}
		}

		var srcKeys []string
		for k := range sourceCounts {
			srcKeys = append(srcKeys, k)
		}
		sort.Strings(srcKeys)

		fmt.Fprintf(&b, "#### Layer Provenance Breakdown\n\n")
		fmt.Fprintf(&b, "| Source Layer | Syscall Count |\n|---|---|\n")
		for _, k := range srcKeys {
			fmt.Fprintf(&b, "| `%s` | %d |\n", mdCell(k), sourceCounts[k])
		}
		fmt.Fprintln(&b)

		if len(neverObserved) > 0 {
			fmt.Fprintf(&b, "- **Baseline syscalls never observed at runtime:** `%s`\n", joinMDCode(neverObserved))
		}
		if len(lowCoverage) > 0 {
			fmt.Fprintf(&b, "- **Low-coverage observed syscalls:** `%s`\n", joinMDCode(lowCoverage))
		}
		fmt.Fprintln(&b)

		if td, ok := diffByTarget[tName]; ok {
			renderedDiffs[tName] = true
			renderTargetDiff(&b, tName, td, in.Prune)
		}
	}

	for _, td := range in.Diffs {
		if td == nil || renderedDiffs[td.TargetName] {
			continue
		}
		renderedDiffs[td.TargetName] = true
		fmt.Fprintf(&b, "### Target: `%s`\n\n", mdCell(td.TargetName))
		renderTargetDiff(&b, td.TargetName, td, in.Prune)
	}

	if len(in.Skipped) > 0 {
		fmt.Fprintf(&b, "### Skipped / Unmatched Containers\n\n")
		fmt.Fprintf(&b, "| Container ID | Image | Labels | Reason |\n|---|---|---|---|\n")
		for _, s := range in.Skipped {
			var kv []string
			for k, v := range s.Labels {
				kv = append(kv, fmt.Sprintf("%s=%s", k, v))
			}
			sort.Strings(kv)
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` |\n",
				mdCell(s.ID), mdCell(s.Image), mdCell(strings.Join(kv, ",")), mdCell(s.Reason))
		}
		fmt.Fprintln(&b)
	}

	if unapprovedCount > 0 {
		fmt.Fprintf(&b, "### Auditing & Approval Guidance\n\n")
		fmt.Fprintf(&b, "To approve intentional new syscalls, add an entry to `.seccomp-profiler/accepted.yml` with a rationale and optional expiration date. ")
		fmt.Fprintf(&b, "Protect `.seccomp-profiler/` and committed seccomp profiles in `.github/CODEOWNERS` so security-sensitive approvals require security team review. ")
		fmt.Fprintf(&b, "The committed profile and approvals are read from the PR base ref (see `baseline-ref`), so self-approving a syscall inside the same PR is not possible.\n")
	}

	return b.String()
}

func joinMDCode(items []string) string {
	escaped := make([]string, len(items))
	for i, item := range items {
		escaped[i] = mdCell(item)
	}
	return strings.Join(escaped, "`, `")
}

func renderTargetDiff(b *strings.Builder, tName string, td *diff.TargetDiff, prune bool) {
	if len(td.Added) > 0 {
		fmt.Fprintf(b, "#### Newly Added Syscalls\n\n")
		fmt.Fprintf(b, "| Syscall | Risk | Sources | Containers Seen | Approval Status | Security Rationale |\n|---|---|---|---|---|---|\n")
		for _, a := range td.Added {
			status := "Unapproved"
			if a.Approved {
				status = fmt.Sprintf("Approved (%s)", mdCell(a.ApprovalReason))
			} else if a.ApprovalExpired {
				status = fmt.Sprintf("Expired (%s)", mdCell(a.ApprovalExpires))
			}
			coverage := "N/A"
			if a.ContainerTotal > 0 {
				coverage = fmt.Sprintf("%d/%d", a.ContainersSeen, a.ContainerTotal)
			}
			fmt.Fprintf(b, "| `%s` | `%s` | `%s` | `%s` | %s | %s |\n",
				mdCell(a.Name),
				mdCell(string(a.Risk)),
				mdCell(strings.Join(a.Sources, ", ")),
				coverage,
				status,
				mdCell(a.RiskReason),
			)
		}
		fmt.Fprintln(b)
	}
	if len(td.Escalated) > 0 {
		fmt.Fprintf(b, "#### Constraint Escalations (conditional -> unconditional)\n\n")
		fmt.Fprintf(b, "| Syscall | Risk | Security Rationale |\n|---|---|---|\n")
		for _, e := range td.Escalated {
			status := ""
			if e.Approved {
				status = fmt.Sprintf(" (approved: %s)", mdCell(e.ApprovalReason))
			}
			fmt.Fprintf(b, "| `%s` | `%s` | %s%s |\n", mdCell(e.Name), mdCell(string(e.Risk)), mdCell(e.RiskReason), status)
		}
		fmt.Fprintln(b)
	}
	if len(td.ArgsChangeDetails) > 0 {
		fmt.Fprintf(b, "- **Changed argument constraints:**\n")
		for _, ac := range td.ArgsChangeDetails {
			status := "unapproved"
			if ac.Approved {
				status = fmt.Sprintf("approved: %s", mdCell(ac.ApprovalReason))
			} else if ac.ApprovalExpired {
				status = fmt.Sprintf("expired %s", mdCell(ac.ApprovalExpires))
			}
			fmt.Fprintf(b, "  - `%s` (`%s`, %s)\n", mdCell(ac.Name), mdCell(string(ac.Risk)), status)
		}
		fmt.Fprintln(b)
	} else if len(td.ArgsChanged) > 0 {
		fmt.Fprintf(b, "- **Changed argument constraints:** `%s`\n\n", joinMDCode(td.ArgsChanged))
	}
	if td.PermissiveDefaultAction {
		fmt.Fprintf(b, "> [!WARNING]\n> Target `%s` sets permissive `defaultAction` (`%s`).\n\n", mdCell(tName), mdCell(td.NewDefaultAction))
	}
	if len(td.AddedArchitectures) > 0 {
		fmt.Fprintf(b, "> [!WARNING]\n> Target `%s` added unprofiled architecture(s): `%s`.\n\n", mdCell(tName), joinMDCode(td.AddedArchitectures))
	}
	if len(td.Removed) > 0 {
		if prune {
			fmt.Fprintf(b, "- **Removed syscalls (pruned from generated profile):** `%s`\n\n", joinMDCode(td.Removed))
		} else {
			fmt.Fprintf(b, "- **Removed syscalls (informational only — not auto-removed):** `%s`\n\n", joinMDCode(td.Removed))
		}
	}
}
