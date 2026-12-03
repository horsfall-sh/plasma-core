package main

// The pre-flip gates of the A-167 cut (order dd94303abd77 and red-keep's cut
// review): A-151 §5 gates 2, 4, 6 and 7. Rehearse and gates 1, 3 and 5 are
// deferred to v1.2.1, so the tool refuses any run they would cover.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// Declares is the author's statement about what the run does. The driver cannot
// verify any of it; reviewers must. Pointers, so that silence is not "no".
type Declares struct {
	RotatesKey  *bool `json:"rotates_key"`
	ClonesStore *bool `json:"clones_store"`
	// An extra refusal beside gate 6's read, never a substitute for it.
	AdminKeyHeld   *bool `json:"admin_key_on_bus"`
	AdminThreshold *int  `json:"admin_threshold"`
}

// Agent is one sidecar journal for gate 4.
type Agent struct {
	Name        string `json:"name"`
	Namespace   string `json:"namespace"`
	Pod         string `json:"pod"`
	JournalPath string `json:"journal_path"`
	// Self-reported: journal items at delivery >= 4, and the message it came in.
	AtRisk    *int   `json:"items_at_delivery_4"`
	ReportMsg string `json:"report_msg"`
}

func refuseDeferred(d *Declares) error {
	if d == nil || d.RotatesKey == nil || d.ClonesStore == nil || d.AdminKeyHeld == nil || d.AdminThreshold == nil {
		return errors.New("refused: the run file must declare rotates_key, clones_store, admin_key_on_bus and admin_threshold")
	}
	switch {
	case *d.RotatesKey:
		return errors.New("refused: the run rotates a key; gate 5 (drain before rotate) is deferred to v1.2.1")
	case *d.ClonesStore:
		return errors.New("refused: the run clones a store; rehearse and gates 1 and 3 are deferred to v1.2.1")
	case *d.AdminKeyHeld && *d.AdminThreshold < 2:
		return errors.New("refused: the run file declares an admin key on the target bus at threshold below 2")
	}
	return nil
}

// volume passes only when the mount that holds the journal path, the longest one
// in any container, is a PersistentVolumeClaim in every container that has it.
func volume(a Agent, rd Read) Result {
	res := Result{Name: "gate4:volume:" + a.Name}
	var pod struct {
		Spec struct {
			Containers []struct {
				VolumeMounts []struct {
					Name      string `json:"name"`
					MountPath string `json:"mountPath"`
				} `json:"volumeMounts"`
			} `json:"containers"`
			Volumes []struct {
				Name  string    `json:"name"`
				Claim *struct{} `json:"persistentVolumeClaim"`
			} `json:"volumes"`
		} `json:"spec"`
	}
	if rd.Err != nil || json.Unmarshal([]byte(rd.Out), &pod) != nil || len(pod.Spec.Containers) == 0 {
		res.Read = fmt.Sprintf("pod spec not read: %v", rd.Err)
		return res
	}
	claim := map[string]bool{}
	for _, v := range pod.Spec.Volumes {
		claim[v.Name] = v.Claim != nil
	}
	want, found := path.Clean(a.JournalPath), 0
	res.Verdict = Pass
	for _, c := range pod.Spec.Containers {
		best, name := "", ""
		for _, m := range c.VolumeMounts {
			p := path.Clean(m.MountPath)
			if (want == p || strings.HasPrefix(want, strings.TrimSuffix(p, "/")+"/")) && len(p) > len(best) {
				best, name = p, m.Name
			}
		}
		if name == "" {
			continue
		}
		found++
		res.Read += fmt.Sprintf("%s on %s claim=%v;", best, name, claim[name])
		if !claim[name] {
			res.Verdict = Fail
		}
	}
	if found == 0 {
		res.Verdict, res.Read = Fail, "no mount holds "+want
	}
	return res
}

// coverage holds the agent list to the live pods. Sidecars are mostly processes
// inside agent containers, which no selector finds, so every pod of an agent
// namespace must be listed, as an agent or as having no sidecar. A namespace
// with no listed agent and a sidecar outside the cluster stay invisible.
func (d *Driver) coverage(ctx context.Context) []Result {
	known := map[string]bool{}
	for _, p := range d.Run.NoSidecar {
		known[p] = true
	}
	var namespaces []string
	for _, a := range d.Run.Agents {
		if !slices.Contains(namespaces, a.Namespace) {
			namespaces = append(namespaces, a.Namespace)
		}
		known[a.Namespace+"/"+a.Pod] = true
	}
	var out []Result
	for _, ns := range namespaces {
		res := Result{Name: "gate4:coverage:" + ns, Verdict: Fail}
		rd := d.Exec(ctx, "kubectl", "-n", ns, "--request-timeout=10s", "get", "pods", "-o", "name")
		pods := strings.Fields(rd.Out)
		var missing []string
		for _, p := range pods {
			if name := ns + "/" + strings.TrimPrefix(p, "pod/"); !known[name] {
				missing = append(missing, name)
			}
		}
		switch {
		case ns == "" || rd.Err != nil || len(pods) == 0:
			res.Read = fmt.Sprintf("pods not read: %v", rd.Err)
		case len(missing) > 0:
			res.Read = "not in the run file: " + strings.Join(missing, ", ")
		default:
			res.Verdict, res.Read = Pass, fmt.Sprintf("%d pods accounted for", len(pods))
		}
		out = append(out, res)
	}
	return out
}

// PreFlip returns every gate result, and an error unless all of them passed.
func (d *Driver) PreFlip(ctx context.Context, goID string) ([]Result, error) {
	if err := refuseDeferred(d.Run.Declares); err != nil {
		return nil, err
	}
	// Gate 2: the prediction is in the reviewed run file, so it predates the run.
	p := Result{Name: "gate2:prediction", Verdict: Fail, Read: d.Run.Prediction.Text}
	if strings.TrimSpace(d.Run.Prediction.Text) != "" && d.Run.Prediction.Msg != "" {
		p.Verdict = Pass
	}
	out := []Result{p}
	// Gate 4: no agent list means nothing was checked.
	if len(d.Run.Agents) == 0 {
		out = append(out, Result{Name: "gate4:agents", Verdict: Fail, Read: "no agent listed"})
	}
	for _, a := range d.Run.Agents {
		var rd Read
		if a.Namespace == "" || a.Pod == "" || !path.IsAbs(a.JournalPath) {
			rd = Read{Err: errors.New("namespace, pod and an absolute journal_path are required")}
		} else {
			rd = d.Exec(ctx, "kubectl", "-n", a.Namespace, "--request-timeout=10s", "get", "pod", a.Pod, "-o", "json")
		}
		self := Result{Name: "gate4:self-reported:" + a.Name, Read: "no report"}
		if a.AtRisk != nil && a.ReportMsg != "" {
			self.Verdict = verdict(*a.AtRisk == 0)
			self.Read = fmt.Sprintf("%d items, message %s", *a.AtRisk, a.ReportMsg)
		}
		out = append(out, volume(a, rd), self)
	}
	out = append(out, d.coverage(ctx)...)
	// Gate 6: read from the live backend pod. The target is compared with it in
	// Upgrade, once it runs and before the quiesce.
	t := Result{Name: "gate6:admins", Verdict: Fail}
	if slot, err := d.LiveSlot(ctx); err != nil {
		t.Read = "not read: " + err.Error()
	} else if in, err := d.PodInfo(ctx, slot); err != nil {
		t.Read = "not read: " + err.Error()
	} else if err := in.Trust.check(d.Run.AdminsPin); err != nil {
		t.Read = err.Error()
	} else {
		t.Verdict, t.Read = Pass, fmt.Sprintf("threshold %d of %d, seq %d", *in.AdminThreshold, len(in.Admins), *in.AdminsSeq)
	}
	out = append(out, t)
	// Gate 7.
	g := Result{Name: "gate7:go", Verdict: verdict(goID != ""), Read: goID}
	out = append(out, g)
	var bad []string
	for _, r := range out {
		if d.Log != nil {
			d.Log(r)
		}
		if r.Verdict != Pass {
			bad = append(bad, r.Name)
		}
	}
	if len(bad) > 0 {
		return out, fmt.Errorf("pre-flip gates not passed: %s", strings.Join(bad, ", "))
	}
	return out, nil
}
