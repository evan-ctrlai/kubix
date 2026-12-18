package egress_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/kube"
	"github.com/evan-ctrlai/kubix/internal/mcp"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

// canaryRegistry holds unique sentinel substrings planted across Kubernetes
// resource specs, annotations, labels, events, and container logs. Every output
// channel (JSON bundle, Markdown default/verbose, MCP collect/read_citation,
// and Prose rendering) must emit ZERO of these sentinels.
type canaryRegistry struct {
	podEnv             string
	podEnvFrom         string
	podCommand         string
	podArgs            string
	podLastApplied     string
	deployEnvCmd       string
	deployLastApplied  string
	jobEnvCmd          string
	jobLastApplied     string
	nestedJSONPassword string
	nestedJSONToken    string
	escapedInnerQuote  string
	privateKeyKV       string
	signedURLSig       string
	ansiAWS            string // 16-char uppercase alphanum suffix for AKIA...
	ansiGitHub         string // 20-char alphanum suffix for ghp_...
	ansiBearer         string
	controlSplitMapKey string
	malformedUTF8Token string
}

func newCanaryRegistry() canaryRegistry {
	return canaryRegistry{
		podEnv:             "KUBIX_CANARY_POD_ENV_01",
		podEnvFrom:         "KUBIX_CANARY_POD_ENVFROM_02",
		podCommand:         "KUBIX_CANARY_POD_CMD_03",
		podArgs:            "KUBIX_CANARY_POD_ARGS_04",
		podLastApplied:     "KUBIX_CANARY_POD_LASTAPPLIED_05",
		deployEnvCmd:       "KUBIX_CANARY_DEPLOY_SPEC_06",
		deployLastApplied:  "KUBIX_CANARY_DEPLOY_ANN_07",
		jobEnvCmd:          "KUBIX_CANARY_JOB_SPEC_08",
		jobLastApplied:     "KUBIX_CANARY_JOB_ANN_09",
		nestedJSONPassword: "KUBIX_CANARY_NESTED_JSON_10",
		nestedJSONToken:    "KUBIX_CANARY_NESTED_TOKEN_11",
		escapedInnerQuote:  "KUBIX_CANARY_ESC_QUOTE_12",
		privateKeyKV:       "KUBIX_CANARY_PRIVKEY_13",
		signedURLSig:       "KUBIX_CANARY_SIGNED_URL_14",
		ansiAWS:            "KUBIXCANARY00015",
		ansiGitHub:         "KUBIXCANARYGH0000016",
		ansiBearer:         "KUBIX_CANARY_ANSI_BEARER_17",
		controlSplitMapKey: "KUBIX_CANARY_CTRL_KEY_18",
		malformedUTF8Token: "KUBIX_CANARY_BADUTF8_19",
	}
}

func (c canaryRegistry) all() []struct {
	name  string
	value string
} {
	return []struct {
		name  string
		value string
	}{
		{"podEnv", c.podEnv},
		{"podEnvFrom", c.podEnvFrom},
		{"podCommand", c.podCommand},
		{"podArgs", c.podArgs},
		{"podLastApplied", c.podLastApplied},
		{"deployEnvCmd", c.deployEnvCmd},
		{"deployLastApplied", c.deployLastApplied},
		{"jobEnvCmd", c.jobEnvCmd},
		{"jobLastApplied", c.jobLastApplied},
		{"nestedJSONPassword", c.nestedJSONPassword},
		{"nestedJSONToken", c.nestedJSONToken},
		{"escapedInnerQuote", c.escapedInnerQuote},
		{"privateKeyKV", c.privateKeyKV},
		{"signedURLSig", c.signedURLSig},
		{"ansiAWS", c.ansiAWS},
		{"ansiGitHub", c.ansiGitHub},
		{"ansiBearer", c.ansiBearer},
		{"controlSplitMapKey", c.controlSplitMapKey},
		{"malformedUTF8Token", c.malformedUTF8Token},
	}
}

func (c canaryRegistry) assertZeroLeaks(t *testing.T, channel, output string) {
	t.Helper()
	for _, entry := range c.all() {
		if strings.Contains(output, entry.value) {
			t.Errorf("egress leak in %s: canary %s (%q) survived in output:\n%s", channel, entry.name, entry.value, snippetAround(output, entry.value))
		}
	}
}

func assertNoControlChars(t *testing.T, channel, output string) {
	t.Helper()
	for i, r := range output {
		if r == '\x1b' || (r < 32 && r != '\n' && r != '\t') || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			t.Errorf("control character U+%04X survived in %s at byte offset %d", r, channel, i)
			return
		}
	}
}

func snippetAround(haystack, needle string) string {
	idx := strings.Index(haystack, needle)
	if idx < 0 {
		return ""
	}
	start := max(idx-120, 0)
	end := min(idx+len(needle)+120, len(haystack))
	return haystack[start:end]
}

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func controllerRef(apiVersion, kind, name, uid string) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{
		APIVersion: apiVersion,
		Kind:       kind,
		Name:       name,
		UID:        types.UID(uid),
		Controller: &yes,
	}
}

func newEgressFixtureBackend(t *testing.T, canaries canaryRegistry) *kube.Backend {
	t.Helper()
	const ns = "payments"
	ts := metav1.NewTime(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	replicas := int32(1)
	completions := int32(1)
	backoff := int32(3)

	// Assemble synthetic cloud token shapes dynamically so static scanners do not
	// treat test fixtures as real credentials.
	awsKey := "AKIA" + canaries.ansiAWS
	ghToken := "ghp_" + canaries.ansiGitHub

	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "checkout-7d9b6-canary",
			Namespace:         ns,
			UID:               "uid-pod-canary",
			ResourceVersion:   "101",
			CreationTimestamp: ts,
			Labels: map[string]string{
				"app":           "checkout",
				"pass\x00word":  canaries.controlSplitMapKey,
				"tok\x1b[31men": canaries.controlSplitMapKey,
				"api_\x07key":   canaries.controlSplitMapKey,
			},
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"spec":{"containers":[{"env":[{"name":"MASTER_KEY","value":"` + canaries.podLastApplied + `"}]}]}}`,
			},
			OwnerReferences: []metav1.OwnerReference{controllerRef("apps/v1", "ReplicaSet", "checkout-7d9b6", "uid-rs-canary")},
		},
		Spec: corev1.PodSpec{
			NodeName:      "worker-01",
			RestartPolicy: corev1.RestartPolicyAlways,
			Containers: []corev1.Container{{
				Name:    "checkout",
				Image:   "registry.example.internal/checkout:2.4.0",
				Command: []string{"/bin/sh", "-c", "run --key=" + canaries.podCommand},
				Args:    []string{"--secret-arg=" + canaries.podArgs},
				Env: []corev1.EnvVar{
					{Name: "DB_PASSWORD", Value: canaries.podEnv},
				},
				EnvFrom: []corev1.EnvFromSource{
					{
						Prefix:    canaries.podEnvFrom + "_",
						SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: canaries.podEnvFrom}},
					},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "checkout",
				Ready:        false,
				RestartCount: 7,
				ContainerID:  "containerd://canary-checkout-7",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CrashLoopBackOff",
						Message: "back-off restarting failed container; url=https://s3.example.com/obj?a=1&X-Amz-Signature=" + canaries.signedURLSig,
					},
				},
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						ExitCode:   137,
						FinishedAt: ts,
					},
				},
			}},
		},
	}

	rs := &appsv1.ReplicaSet{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "checkout-7d9b6",
			Namespace:         ns,
			UID:               "uid-rs-canary",
			ResourceVersion:   "102",
			CreationTimestamp: ts,
			Labels:            map[string]string{"app": "checkout"},
			Annotations: map[string]string{
				"deployment.kubernetes.io/revision":                "4",
				"kubectl.kubernetes.io/last-applied-configuration": `{"secret":"` + canaries.deployLastApplied + `"}`,
			},
			OwnerReferences: []metav1.OwnerReference{controllerRef("apps/v1", "Deployment", "checkout", "uid-dep-canary")},
		},
		Spec: appsv1.ReplicaSetSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "checkout"}},
			Template: corev1.PodTemplateSpec{Spec: pod.Spec},
		},
		Status: appsv1.ReplicaSetStatus{Replicas: 1, ReadyReplicas: 0, AvailableReplicas: 0, ObservedGeneration: 1},
	}

	dep := &appsv1.Deployment{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "checkout",
			Namespace:         ns,
			UID:               "uid-dep-canary",
			Generation:        4,
			ResourceVersion:   "103",
			CreationTimestamp: ts,
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"spec":{"template":{"spec":{"containers":[{"env":[{"name":"DEPLOY_SECRET","value":"` + canaries.deployLastApplied + `"}]}]}}}}`,
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "checkout"}},
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:    "checkout",
						Image:   "registry.example.internal/checkout:2.4.0",
						Command: []string{"/app/checkout", "--token=" + canaries.deployEnvCmd},
						Args:    []string{"--dsn=postgres://u:" + canaries.deployEnvCmd + "@db/app"},
						Env:     []corev1.EnvVar{{Name: "DEPLOY_API_KEY", Value: canaries.deployEnvCmd}},
						EnvFrom: []corev1.EnvFromSource{{Prefix: canaries.deployEnvCmd, SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: canaries.deployEnvCmd}}}},
					}},
				},
			},
		},
		Status: appsv1.DeploymentStatus{
			Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 0, AvailableReplicas: 0, UnavailableReplicas: 1, ObservedGeneration: 4,
			Conditions: []appsv1.DeploymentCondition{
				{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded", Message: "ReplicaSet checkout-7d9b6 timed out"},
			},
		},
	}

	jobPod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "migrate-canary-01",
			Namespace:         ns,
			UID:               "uid-pod-job-canary",
			ResourceVersion:   "104",
			CreationTimestamp: ts,
			Labels:            map[string]string{"job-name": "migrate-canary"},
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"secret":"` + canaries.jobLastApplied + `"}`,
			},
			OwnerReferences: []metav1.OwnerReference{controllerRef("batch/v1", "Job", "migrate-canary", "uid-job-canary")},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:    "migrate",
				Image:   "registry.example.internal/migrate:1.0.0",
				Command: []string{"/bin/sh", "-c", "migrate " + canaries.jobEnvCmd},
				Args:    []string{"--secret=" + canaries.jobEnvCmd},
				Env:     []corev1.EnvVar{{Name: "JOB_SECRET", Value: canaries.jobEnvCmd}},
				EnvFrom: []corev1.EnvFromSource{{Prefix: canaries.jobEnvCmd, ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: canaries.jobEnvCmd}}}},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodFailed,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "migrate", Ready: false, RestartCount: 1, ContainerID: "containerd://migrate-1",
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1, FinishedAt: ts}},
			}},
		},
	}

	job := &batchv1.Job{
		TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "migrate-canary",
			Namespace:         ns,
			UID:               "uid-job-canary",
			ResourceVersion:   "105",
			CreationTimestamp: ts,
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"spec":{"template":{"spec":{"containers":[{"env":[{"name":"JOB_ANN_SECRET","value":"` + canaries.jobLastApplied + `"}]}]}}}}`,
			},
		},
		Spec: batchv1.JobSpec{
			Completions:  &completions,
			BackoffLimit: &backoff,
			Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "migrate-canary"}},
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:    "migrate",
						Image:   "registry.example.internal/migrate:1.0.0",
						Command: []string{"/app/migrate", "--key=" + canaries.jobEnvCmd},
						Args:    []string{"--token=" + canaries.jobEnvCmd},
						Env:     []corev1.EnvVar{{Name: "MIGRATE_KEY", Value: canaries.jobEnvCmd}},
						EnvFrom: []corev1.EnvFromSource{{Prefix: canaries.jobEnvCmd, SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: canaries.jobEnvCmd}}}},
					}},
				},
			},
		},
		Status: batchv1.JobStatus{
			Active: 0, Succeeded: 0, Failed: 1,
			Conditions: []batchv1.JobCondition{
				{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Reason: "BackoffLimitExceeded", Message: "Job reached backoff limit"},
			},
		},
	}

	events := &corev1.EventList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"},
		ListMeta: metav1.ListMeta{ResourceVersion: "106"},
		Items: []corev1.Event{
			{
				ObjectMeta:     metav1.ObjectMeta{Name: "ev-pod-1", Namespace: ns, UID: "uid-ev-1", CreationTimestamp: ts},
				InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: pod.Name, Namespace: ns, UID: pod.UID},
				Type:           "Warning",
				Reason:         "BackOff",
				Message:        "restarting failed container; private_key=" + canaries.privateKeyKV + " signed=https://bucket.s3.amazonaws.com/x?a=1&X-Amz-Signature=" + canaries.signedURLSig,
				Count:          7,
				LastTimestamp:  ts,
			},
			{
				ObjectMeta:     metav1.ObjectMeta{Name: "ev-dep-1", Namespace: ns, UID: "uid-ev-2", CreationTimestamp: ts},
				InvolvedObject: corev1.ObjectReference{Kind: "Deployment", Name: dep.Name, Namespace: ns, UID: dep.UID},
				Type:           "Warning",
				Reason:         "ProgressDeadlineExceeded",
				Message:        `rollout stalled {\"password\":\"` + canaries.nestedJSONPassword + `\",\"token\":\"` + canaries.nestedJSONToken + `\"}`,
				Count:          1,
				LastTimestamp:  ts,
			},
			{
				ObjectMeta:     metav1.ObjectMeta{Name: "ev-job-1", Namespace: ns, UID: "uid-ev-3", CreationTimestamp: ts},
				InvolvedObject: corev1.ObjectReference{Kind: "Job", Name: job.Name, Namespace: ns, UID: job.UID},
				Type:           "Warning",
				Reason:         "BackoffLimitExceeded",
				Message:        "job failed auth=\x1b7Bearer " + canaries.ansiBearer,
				Count:          1,
				LastTimestamp:  ts,
			},
		},
	}

	// Previous container logs pack every messy redaction edge case plus the
	// legitimate diagnostic line sandwiched between two ST-terminated OSC sequences.
	previousLogs := strings.Join([]string{
		`2026-12-17T12:00:01Z INFO nested={"payload":"{\"password\":\"secret ` + canaries.nestedJSONPassword + `\",\"token\":\"` + canaries.nestedJSONToken + `\"}"}`,
		`2026-12-17T12:00:02Z INFO quoted password="head\"` + canaries.escapedInnerQuote + `\"tail" token='a\'` + canaries.escapedInnerQuote + `\'b' nested={\"password\":\"in\\\"` + canaries.escapedInnerQuote + `\"}`,
		`2026-12-17T12:00:03Z INFO keydump private_key=` + canaries.privateKeyKV + ` status=init`,
		`2026-12-17T12:00:04Z INFO fetch https://artifacts.s3.amazonaws.com/bundle?a=1&X-Amz-Signature=` + canaries.signedURLSig + `&X-Amz-Expires=60`,
		"2026-12-17T12:00:05Z INFO ansi-csi \x1b[31m" + awsKey + "\x1b[0m osc-aws \x1b]0;aws\x1b\\" + awsKey + " esc2 \x1bM" + awsKey + " gh \x1bc" + ghToken + " osc \x1b]0;hdr\x07" + ghToken + " csi-auth \x1b[33mBearer " + canaries.ansiBearer + "\x1b[0m auth \x1b7Bearer " + canaries.ansiBearer,
		"2026-12-17T12:00:06Z INFO ctrl-split pass\x00word=" + canaries.controlSplitMapKey,
		"2026-12-17T12:00:07Z INFO raw-bytes \xfe token=" + canaries.malformedUTF8Token + " healthy-check=0",
		"2026-12-17T12:00:08Z \x1b]0;checkout-term\x1b\\FATAL: OOMKilled\x1b]8;;https://example.invalid\x1b\\",
	}, "\n") + "\n"

	// Current logs include an early malformed UTF-8 byte (\xfe) followed by real
	// diagnostic text and 80 long lines (~15.8 KiB raw, <= 100 lines) containing
	// password=x so redaction expansion pushes the payload strictly above 16 KiB
	// and exercises TruncateUTF8String's >maxBytes branch without line-count capping.
	paddingLine := "2026-12-17T12:00:12Z INFO padding-line password=x " + strings.Repeat("p", 145) + "\n"
	currentLogs := "2026-12-17T12:00:10Z INFO corrupt-prefix \xfe password=" + canaries.malformedUTF8Token + "\n" +
		"2026-12-17T12:00:11Z \x1b]0;title-a\x1b\\FATAL: OOMKilled\x1b]0;title-b\x07\n" +
		strings.Repeat(paddingLine, 80)

	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, obj any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(obj)
	}

	mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name+"/log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Query().Get("previous") == "true" {
			_, _ = io.WriteString(w, previousLogs)
			return
		}
		_, _ = io.WriteString(w, currentLogs)
	})
	mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, pod)
	})
	mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+jobPod.Name, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, jobPod)
	})
	mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods", func(w http.ResponseWriter, r *http.Request) {
		items := []corev1.Pod{*pod, *jobPod}
		if strings.Contains(r.URL.Query().Get("labelSelector"), "job-name=migrate-canary") {
			items = []corev1.Pod{*jobPod}
		} else if strings.Contains(r.URL.Query().Get("labelSelector"), "app=checkout") {
			items = []corev1.Pod{*pod}
		}
		writeJSON(w, &corev1.PodList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
			ListMeta: metav1.ListMeta{ResourceVersion: "110"},
			Items:    items,
		})
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/replicasets/"+rs.Name, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, rs)
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/replicasets", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, &appsv1.ReplicaSetList{
			TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSetList"},
			ListMeta: metav1.ListMeta{ResourceVersion: "111"},
			Items:    []appsv1.ReplicaSet{*rs},
		})
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/deployments/"+dep.Name, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, dep)
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/deployments", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, &appsv1.DeploymentList{
			TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DeploymentList"},
			ListMeta: metav1.ListMeta{ResourceVersion: "112"},
			Items:    []appsv1.Deployment{*dep},
		})
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/"+ns+"/jobs/"+job.Name, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, job)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/"+ns+"/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, &batchv1.JobList{
			TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "JobList"},
			ListMeta: metav1.ListMeta{ResourceVersion: "113"},
			Items:    []batchv1.Job{*job},
		})
	})
	mux.HandleFunc("/api/v1/namespaces/"+ns+"/events", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, events)
	})
	mux.HandleFunc("/api/v1/namespaces/"+ns+"/services", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, &corev1.ServiceList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceList"},
			ListMeta: metav1.ListMeta{ResourceVersion: "114"},
		})
	})
	mux.HandleFunc("/api/v1/nodes/worker-01", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, &corev1.Node{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
			ObjectMeta: metav1.ObjectMeta{Name: "worker-01", UID: "uid-node-1", ResourceVersion: "115"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		})
	})

	api, err := kubernetes.NewForConfig(&rest.Config{
		Host:      "http://kubix-egress.local",
		QPS:       1000,
		Burst:     1000,
		Transport: handlerRoundTripper{handler: mux},
	})
	if err != nil {
		t.Fatalf("failed to create kubernetes client: %v", err)
	}
	return kube.NewWithClient(api, "egress-cluster", ns)
}

func runMCPLines(t *testing.T, srv *mcp.Server, requests ...string) []map[string]any {
	t.Helper()
	var stdout, stderr bytes.Buffer
	in := strings.Join(requests, "\n") + "\n"
	if err := srv.Serve(context.Background(), strings.NewReader(in), &stdout, &stderr); err != nil {
		t.Fatalf("MCP Serve failed: %v (stderr=%s)", err, stderr.String())
	}
	rawLines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if strings.TrimSpace(stdout.String()) == "" {
		return nil
	}
	out := make([]map[string]any, 0, len(rawLines))
	for _, line := range rawLines {
		var msg map[string]any
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("invalid MCP JSON-RPC line %q: %v", line, err)
		}
		out = append(out, msg)
	}
	return out
}

func extractToolEnvelope(t *testing.T, rpcResp map[string]any) (string, map[string]any) {
	t.Helper()
	res, ok := rpcResp["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result in MCP response: %#v", rpcResp)
	}
	if res["isError"] != false {
		t.Fatalf("unexpected MCP tool error: %#v", res)
	}
	content, ok := res["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing content in MCP response: %#v", res)
	}
	item, ok := content[0].(map[string]any)
	if !ok {
		t.Fatalf("content[0] is not an object in MCP response: %#v", res)
	}
	text, ok := item["text"].(string)
	if !ok {
		t.Fatalf("content[0].text is not a string in MCP response: %#v", item)
	}
	var env map[string]any
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		t.Fatalf("MCP tool text is not valid JSON: %v\ntext=%s", err, text)
	}
	if env["untrusted_cluster_data"] != true {
		t.Fatalf("MCP tool response missing untrusted_cluster_data=true: %s", text)
	}
	return text, env
}

func TestEndToEndLeakCanaryEgress(t *testing.T) {
	canaries := newCanaryRegistry()
	backend := newEgressFixtureBackend(t, canaries)
	ctx := context.Background()

	// 1. Direct bundle collection + Markdown (default & verbose) across Pod, Deployment, Job, Namespace.
	targets := []struct {
		label            string
		ref              core.ResourceRef
		expectDiagnostic bool
	}{
		{
			label:            "pod",
			ref:              core.ResourceRef{Kind: "pods", Namespace: "payments", Name: "checkout-7d9b6-canary", UID: "uid-pod-canary"},
			expectDiagnostic: true,
		},
		{
			label: "deployment",
			ref:   core.ResourceRef{Kind: "deployments", Namespace: "payments", Name: "checkout", UID: "uid-dep-canary"},
		},
		{
			label: "job",
			ref:   core.ResourceRef{Kind: "jobs", Namespace: "payments", Name: "migrate-canary", UID: "uid-job-canary"},
		},
		{
			label: "namespace",
			ref:   core.ResourceRef{Kind: "namespace", Namespace: "payments", Name: "payments"},
		},
	}

	for _, tc := range targets {
		t.Run("bundle-"+tc.label, func(t *testing.T) {
			inv := backend.CollectInvestigation(ctx, tc.ref, "", nil)
			b := bundle.Build(inv, "0.3.0-egress", false)

			if b.SchemaVersion != bundle.SchemaVersion {
				t.Fatalf("schema_version = %q, want %q", b.SchemaVersion, bundle.SchemaVersion)
			}
			if !b.UntrustedClusterData {
				t.Fatalf("%s bundle missing UntrustedClusterData=true", tc.label)
			}

			rawJSON, err := bundle.RenderJSON(b)
			if err != nil {
				t.Fatalf("RenderJSON failed: %v", err)
			}
			jsonStr := string(rawJSON)
			if !strings.Contains(jsonStr, `"untrusted_cluster_data": true`) {
				t.Fatalf("%s bundle JSON missing untrusted_cluster_data: true", tc.label)
			}
			if !utf8.ValidString(jsonStr) {
				t.Fatalf("%s bundle JSON is not valid UTF-8", tc.label)
			}
			canaries.assertZeroLeaks(t, tc.label+" bundle JSON", jsonStr)

			mdDefault := bundle.RenderMarkdown(b, false)
			if !utf8.ValidString(mdDefault) {
				t.Fatalf("%s default Markdown is not valid UTF-8", tc.label)
			}
			canaries.assertZeroLeaks(t, tc.label+" default Markdown", mdDefault)
			assertNoControlChars(t, tc.label+" default Markdown", mdDefault)

			mdVerbose := bundle.RenderMarkdown(b, true)
			if !utf8.ValidString(mdVerbose) {
				t.Fatalf("%s verbose Markdown is not valid UTF-8", tc.label)
			}
			canaries.assertZeroLeaks(t, tc.label+" verbose Markdown", mdVerbose)
			assertNoControlChars(t, tc.label+" verbose Markdown", mdVerbose)

			if tc.expectDiagnostic {
				const (
					wantDiag             = "FATAL: OOMKilled"
					wantByteTruncateNote = "Redacted log text exceeded 16 KB; extra content was discarded"
				)
				if !strings.Contains(jsonStr, wantDiag) {
					t.Errorf("sandwiched diagnostic %q lost in bundle JSON", wantDiag)
				}
				if !strings.Contains(mdDefault, wantDiag) {
					t.Errorf("sandwiched diagnostic %q lost in default Markdown:\n%s", wantDiag, mdDefault)
				}
				if !strings.Contains(mdVerbose, wantDiag) {
					t.Errorf("sandwiched diagnostic %q lost in verbose Markdown:\n%s", wantDiag, mdVerbose)
				}
				// Verify BOTH previous and current log observations preserved the diagnostic
				// (current logs specifically mix early \xfe with >16 KiB expansion).
				var sawPrevDiag, sawCurrDiag, sawCurrByteTruncNote bool
				for _, obs := range b.Investigation.Observations {
					if obs.Source != "kubernetes/pods/log" {
						continue
					}
					if !utf8.ValidString(obs.Payload) {
						t.Errorf("log observation %q payload is not valid UTF-8", obs.Title)
					}
					if strings.Contains(obs.Title, "Previous") && strings.Contains(obs.Payload, wantDiag) {
						sawPrevDiag = true
					}
					if strings.Contains(obs.Title, "Current") {
						if strings.Contains(obs.Payload, wantDiag) {
							sawCurrDiag = true
						}
						for _, note := range obs.Notes {
							if note == wantByteTruncateNote {
								sawCurrByteTruncNote = true
							}
						}
					}
				}
				if !sawPrevDiag {
					t.Errorf("previous logs lost OSC-sandwiched diagnostic %q", wantDiag)
				}
				if !sawCurrDiag {
					t.Errorf("current logs lost diagnostic %q after malformed UTF-8 byte", wantDiag)
				}
				if !sawCurrByteTruncNote {
					t.Errorf("current logs did not exercise 16 KB byte-truncation branch (missing note %q)", wantByteTruncateNote)
				}
			}
		})
	}

	// 2. Direct bundle.Prose check for &-delimited signed URLs and ANSI CSI sequences.
	t.Run("bundle-prose", func(t *testing.T) {
		raw := "failed fetch https://artifacts.s3.amazonaws.com/bundle?a=1&X-Amz-Signature=" + canaries.signedURLSig + " \x1b[31mFATAL: OOMKilled\x1b[0m"
		got := bundle.Prose(raw, 2000)
		canaries.assertZeroLeaks(t, "bundle.Prose", got)
		assertNoControlChars(t, "bundle.Prose", got)
		if !strings.Contains(got, "FATAL: OOMKilled") {
			t.Errorf("bundle.Prose erased diagnostic: %q", got)
		}
		if strings.Contains(got, "31m") {
			t.Errorf("bundle.Prose left broken ANSI fragment: %q", got)
		}
	})

	// 3. Direct redact.Value check for control-split map keys (both normal and >100-key maps).
	t.Run("redact-control-split-keys", func(t *testing.T) {
		val := redact.Value(map[string]any{
			"pass\x00word":  canaries.controlSplitMapKey,
			"tok\x1b[31men": canaries.controlSplitMapKey,
			"api_\x07key":   canaries.controlSplitMapKey,
			"diag":          "\x1b]0;a\x1b\\FATAL: OOMKilled\x1b]0;b\x1b\\",
		}, 16000)
		raw, err := json.Marshal(val)
		if err != nil {
			t.Fatal(err)
		}
		canaries.assertZeroLeaks(t, "redact.Value control-split map", string(raw))
		if !strings.Contains(string(raw), "FATAL: OOMKilled") {
			t.Errorf("redact.Value lost OSC-sandwiched diagnostic: %s", string(raw))
		}

		large := make(map[string]any, 110)
		large["00_pass\x00word"] = canaries.controlSplitMapKey
		for i := 0; i < 109; i++ {
			large["z_"+string(rune('a'+i/26))+string(rune('a'+i%26))] = "ok"
		}
		largeRaw, err := json.Marshal(redact.Value(large, 16000))
		if err != nil {
			t.Fatal(err)
		}
		canaries.assertZeroLeaks(t, "redact.Value large (>100) control-split map", string(largeRaw))
	})

	// 4. Full MCP egress pipeline across all 5 read-only tools.
	t.Run("mcp-collect-and-read-citations", func(t *testing.T) {
		srv := mcp.NewServer(backend, "0.3.0-egress", false, 30*time.Second)

		resps := runMCPLines(t, srv,
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-canary","format":"json"}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-canary","format":"md","verbose":true}}}`,
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"deployment","name":"checkout","format":"json"}}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"job","name":"migrate-canary","format":"json"}}}`,
			`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"pods"}}}`,
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"deployments"}}}`,
			`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"jobs"}}}`,
			`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"events"}}}`,
			`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"kubix_get_resource","arguments":{"kind":"pods","name":"checkout-7d9b6-canary"}}}`,
			`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"kubix_get_resource","arguments":{"kind":"deployments","name":"checkout"}}}`,
			`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"kubix_get_resource","arguments":{"kind":"jobs","name":"migrate-canary"}}}`,
			`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"kubix_pod_logs","arguments":{"pod":"checkout-7d9b6-canary","container":"checkout","previous":true}}}`,
			`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"kubix_pod_logs","arguments":{"pod":"checkout-7d9b6-canary","container":"checkout","previous":false}}}`,
		)
		if len(resps) != 14 {
			t.Fatalf("expected 14 MCP responses, got %d", len(resps))
		}

		// Inspect Pod JSON bundle response and read every citation from it via kubix_read_citation.
		podJSONText, podJSONEnv := extractToolEnvelope(t, resps[1])
		canaries.assertZeroLeaks(t, "MCP kubix_collect_bundle(pod,json)", podJSONText)
		if !strings.Contains(podJSONText, "FATAL: OOMKilled") {
			t.Errorf("MCP pod JSON bundle lost diagnostic line")
		}

		podMDText, podMDEnv := extractToolEnvelope(t, resps[2])
		canaries.assertZeroLeaks(t, "MCP kubix_collect_bundle(pod,md,verbose)", podMDText)
		if mdStr, _ := podMDEnv["markdown"].(string); mdStr != "" {
			assertNoControlChars(t, "MCP kubix_collect_bundle(pod,md,verbose) markdown", mdStr)
		}
		if !strings.Contains(podMDText, "FATAL: OOMKilled") {
			t.Errorf("MCP pod verbose Markdown bundle lost diagnostic line")
		}

		depText, _ := extractToolEnvelope(t, resps[3])
		canaries.assertZeroLeaks(t, "MCP kubix_collect_bundle(deployment,json)", depText)

		jobText, _ := extractToolEnvelope(t, resps[4])
		canaries.assertZeroLeaks(t, "MCP kubix_collect_bundle(job,json)", jobText)

		mcpSurfaceChecks := []struct {
			idx      int
			label    string
			wantDiag bool
		}{
			{5, "MCP kubix_list_resources(pods)", false},
			{6, "MCP kubix_list_resources(deployments)", false},
			{7, "MCP kubix_list_resources(jobs)", false},
			{8, "MCP kubix_list_resources(events)", false},
			{9, "MCP kubix_get_resource(pod)", false},
			{10, "MCP kubix_get_resource(deployment)", false},
			{11, "MCP kubix_get_resource(job)", false},
			{12, "MCP kubix_pod_logs(previous)", true},
			{13, "MCP kubix_pod_logs(current)", true},
		}
		for _, tc := range mcpSurfaceChecks {
			text, _ := extractToolEnvelope(t, resps[tc.idx])
			canaries.assertZeroLeaks(t, tc.label, text)
			if tc.wantDiag && !strings.Contains(text, "FATAL: OOMKilled") {
				t.Errorf("%s lost diagnostic line %q", tc.label, "FATAL: OOMKilled")
			}
		}

		invID, _ := podJSONEnv["investigation_id"].(string)
		if invID == "" {
			t.Fatalf("missing investigation_id in MCP response")
		}

		// Gather all citation IDs from the returned bundle and inspect each via kubix_read_citation.
		bundleMap, _ := podJSONEnv["bundle"].(map[string]any)
		invMap, _ := bundleMap["investigation"].(map[string]any)
		citations, _ := invMap["citations"].([]any)
		if len(citations) == 0 {
			t.Fatalf("expected citations in MCP pod bundle")
		}

		citReqs := make([]string, 0, len(citations))
		for i, rawCit := range citations {
			cm, _ := rawCit.(map[string]any)
			cid, _ := cm["id"].(string)
			reqBytes, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      100 + i,
				"method":  "tools/call",
				"params": map[string]any{
					"name": "kubix_read_citation",
					"arguments": map[string]any{
						"investigation_id": invID,
						"citation_id":      cid,
					},
				},
			})
			citReqs = append(citReqs, string(reqBytes))
		}

		citResps := runMCPLines(t, srv, citReqs...)
		if len(citResps) != len(citReqs) {
			t.Fatalf("expected %d citation responses, got %d", len(citReqs), len(citResps))
		}
		sawDiagCitation := false
		for _, cr := range citResps {
			text, _ := extractToolEnvelope(t, cr)
			canaries.assertZeroLeaks(t, "MCP kubix_read_citation", text)
			if strings.Contains(text, "FATAL: OOMKilled") {
				sawDiagCitation = true
			}
		}
		if !sawDiagCitation {
			t.Errorf("none of the MCP kubix_read_citation excerpts contained %q", "FATAL: OOMKilled")
		}
	})
}
