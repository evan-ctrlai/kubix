package tui

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/evan-ctrlai/kubix/internal/core"
)

type tableColumnSpec struct {
	id    string
	title string
	width int
}

func resourceColumns(tableWidth int) []tableColumnSpec {
	// Wide full-width mode: generous namespace & name with full operator column headers.
	if tableWidth >= 104 {
		kindW := 11
		nsW := min(20, max(12, tableWidth/7))
		readyW := 7
		restartsW := 8
		statusW := min(18, max(14, tableWidth/7))
		ageW := 6
		// Each column renders with 1 leading + 1 trailing space (7 * 2 = 14).
		nameW := max(12, tableWidth-kindW-nsW-readyW-restartsW-statusW-ageW-14)
		return []tableColumnSpec{
			{id: "kind", title: "KIND", width: kindW},
			{id: "namespace", title: "NAMESPACE", width: nsW},
			{id: "name", title: "NAME", width: nameW},
			{id: "ready", title: "READY", width: readyW},
			{id: "restarts", title: "RESTARTS", width: restartsW},
			{id: "status", title: "STATUS", width: statusW},
			{id: "age", title: "AGE", width: ageW},
		}
	}
	// Medium width (e.g. 140-col terminal with AI drawer open): compact operator headers.
	if tableWidth >= 82 {
		kindW := 8
		nsW := min(14, max(8, tableWidth/7))
		readyW := 5
		restartsW := 4
		statusW := min(16, max(12, tableWidth/5))
		ageW := 5
		nameW := max(10, tableWidth-kindW-nsW-readyW-restartsW-statusW-ageW-14)
		return []tableColumnSpec{
			{id: "kind", title: "KIND", width: kindW},
			{id: "namespace", title: "NS", width: nsW},
			{id: "name", title: "NAME", width: nameW},
			{id: "ready", title: "READY", width: readyW},
			{id: "restarts", title: "RST", width: restartsW},
			{id: "status", title: "STATUS", width: statusW},
			{id: "age", title: "AGE", width: ageW},
		}
	}
	// Compact terminals (65..81 cols): keep the core 4 columns readable.
	kindW := min(10, max(4, tableWidth/9))
	nsW := min(12, max(6, tableWidth/8))
	statusW := min(16, max(10, tableWidth/4))
	nameW := max(1, tableWidth-kindW-nsW-statusW-8)
	return []tableColumnSpec{
		{id: "kind", title: "KIND", width: kindW},
		{id: "namespace", title: "NAMESPACE", width: nsW},
		{id: "name", title: "NAME", width: nameW},
		{id: "status", title: "STATUS", width: statusW},
	}
}

func resourceRowCells(r core.Resource, specs []tableColumnSpec, now time.Time) []string {
	ns := r.Ref.Namespace
	if ns == "" {
		ns = "—"
	}
	cells := make([]string, len(specs))
	for i, s := range specs {
		switch s.id {
		case "kind":
			cells[i] = oneLine(r.Ref.Kind, 80)
		case "namespace":
			cells[i] = oneLine(ns, 80)
		case "name":
			cells[i] = oneLine(r.Ref.Name, 253)
		case "ready":
			cells[i] = formatReady(r)
		case "restarts":
			cells[i] = formatRestarts(r)
		case "status":
			cells[i] = oneLine(r.Status, 100)
		case "age":
			cells[i] = formatResourceAge(r, now)
		}
	}
	return cells
}

func formatReady(r core.Resource) string {
	switch r.Ref.Kind {
	case "pods":
		containers, ok := r.Details["containers"].([]any)
		if !ok || len(containers) == 0 {
			return "—"
		}
		ready, total, known := 0, 0, 0
		for _, item := range containers {
			c, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if kind, _ := c["kind"].(string); kind == "init" {
				continue
			}
			total++
			if val, ok := c["ready"].(bool); ok {
				known++
				if val {
					ready++
				}
			}
		}
		if total == 0 || known == 0 {
			return "—"
		}
		if known < total {
			return strconv.Itoa(ready) + "/" + strconv.Itoa(known) + "*"
		}
		return strconv.Itoa(ready) + "/" + strconv.Itoa(total)
	case "deployments", "replicasets", "statefulsets", "daemonsets":
		ready, rok := asInt(r.Details["ready_replicas"])
		desired, dok := asInt(r.Details["desired_replicas"])
		if !rok || !dok {
			return "—"
		}
		return strconv.Itoa(ready) + "/" + strconv.Itoa(desired)
	case "jobs":
		succeeded, sok := asInt(r.Details["succeeded"])
		completions, cok := asInt(r.Details["completions"])
		if !sok || !cok {
			return "—"
		}
		return strconv.Itoa(succeeded) + "/" + strconv.Itoa(completions)
	case "endpointslices":
		ready, rok := asInt(r.Details["ready_count_sampled"])
		total, tok := asInt(r.Details["endpoint_count"])
		if !rok || !tok {
			return "—"
		}
		return strconv.Itoa(ready) + "/" + strconv.Itoa(total)
	default:
		return "—"
	}
}

func formatRestarts(r core.Resource) string {
	if r.Ref.Kind != "pods" {
		return "—"
	}
	containers, ok := r.Details["containers"].([]any)
	if !ok || len(containers) == 0 {
		return "—"
	}
	restarts, total, known := 0, 0, 0
	for _, item := range containers {
		c, ok := item.(map[string]any)
		if !ok {
			continue
		}
		total++
		if count, ok := asInt(c["restart_count"]); ok {
			known++
			restarts += count
		}
	}
	if total == 0 || known == 0 {
		return "—"
	}
	if known < total {
		return strconv.Itoa(restarts) + "+"
	}
	return strconv.Itoa(restarts)
}

func formatResourceAge(r core.Resource, now time.Time) string {
	if r.Ref.Kind == "events" {
		for _, key := range [3]string{"last_timestamp", "event_time", "created_at"} {
			raw, ok := r.Details[key].(string)
			if !ok || strings.TrimSpace(raw) == "" {
				continue
			}
			ts, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				continue
			}
			return formatDurationAge(now.Sub(ts))
		}
		return "—"
	}
	raw, ok := r.Details["created_at"].(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return "—"
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return "—"
	}
	return formatDurationAge(now.Sub(ts))
}

func formatDurationAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d.Seconds())) + "s"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + "m"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h"
	case d < 365*24*time.Hour:
		return strconv.Itoa(int(d.Hours()/24)) + "d"
	default:
		return strconv.Itoa(int(d.Hours()/(24*365))) + "y"
	}
}

func asInt(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case int32:
		return int(v), true
	case int64:
		return int(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return int(v), true
	default:
		return 0, false
	}
}

func statusColor(status string) lipgloss.Color {
	lower := strings.ToLower(status)
	switch {
	case strings.Contains(lower, "crash") || strings.Contains(lower, "oom") ||
		strings.Contains(lower, "err") || strings.Contains(lower, "fail") ||
		strings.Contains(lower, "backoff") || strings.Contains(lower, "unavailable") ||
		strings.Contains(lower, "degraded") || strings.Contains(lower, "notready"):
		return lipgloss.Color("#f87171")
	case strings.Contains(lower, "warn") || strings.Contains(lower, "pending") ||
		strings.Contains(lower, "progressing") || strings.Contains(lower, "terminating") ||
		strings.Contains(lower, "scaledtozero"):
		return lipgloss.Color("#e3b66c")
	case lower == "running" || lower == "ready" || lower == "available" || lower == "normal" || lower == "complete" || lower == "bound":
		return lime
	default:
		return textColor
	}
}
