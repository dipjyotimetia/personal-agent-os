package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// TemplatePin is a root-owned template rootfs and its pinned digest.
type TemplatePin struct {
	RootFS string           `json:"rootfs"`
	Digest contracts.Digest `json:"digest"`
}

// RunscConfig configures the gVisor runtime.
type RunscConfig struct {
	Binary      string                 // absolute path of runsc
	StateRoot   string                 // runsc --root (supervisor-owned, 0700)
	BundleRoot  string                 // per-instance OCI bundles (supervisor-owned, 0700)
	Platform    string                 // "systrap" (default) or "kvm"
	Templates   map[string]TemplatePin // template name -> pin
	StartWait   time.Duration          // default 20s
	StopTimeout time.Duration          // default 10s
	CgroupRoot  string                 // cgroup v2 mount, default /sys/fs/cgroup
}

// RunscRuntime runs fixed templates with gVisor runsc. Each instance's
// `runsc run` process is a child of the supervisor that receives SIGKILL
// if the supervisor dies (Linux parent-death signal), and runsc tears the
// sandbox down when that process dies, so a killed supervisor does not
// leave running sandboxes; restart reconciliation deletes the remains.
type RunscRuntime struct {
	cfg RunscConfig

	mu   sync.Mutex
	runs map[string]chan struct{} // instance -> closed when `runsc run` exits
}

// ErrTemplateUnknown is returned for a profile whose template is not pinned.
var ErrTemplateUnknown = errors.New("sandbox: template not pinned")

// NewRunsc verifies every pinned template digest and returns the runtime.
// Any mismatch fails closed (the supervisor must not start).
func NewRunsc(cfg RunscConfig) (*RunscRuntime, error) {
	if !filepath.IsAbs(cfg.Binary) || !filepath.IsAbs(cfg.StateRoot) || !filepath.IsAbs(cfg.BundleRoot) {
		return nil, ErrConfig
	}
	if cfg.Platform == "" {
		cfg.Platform = "systrap"
	}
	if cfg.Platform != "systrap" && cfg.Platform != "kvm" {
		return nil, ErrConfig
	}
	if cfg.StartWait <= 0 {
		cfg.StartWait = 20 * time.Second
	}
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = "/sys/fs/cgroup"
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = 10 * time.Second
	}
	r := &RunscRuntime{cfg: cfg, runs: map[string]chan struct{}{}}
	if err := r.VerifyTemplates(); err != nil {
		return nil, err
	}
	for _, d := range []string{cfg.StateRoot, cfg.BundleRoot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// VerifyTemplates recomputes every template digest against its pin.
func (r *RunscRuntime) VerifyTemplates() error {
	for name, pin := range r.cfg.Templates {
		got, err := TreeDigest(pin.RootFS)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrTemplateDigest, name, err)
		}
		if contracts.Digest(got) != pin.Digest {
			return fmt.Errorf("%w: %s", ErrTemplateDigest, name)
		}
	}
	return nil
}

func (r *RunscRuntime) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, r.cfg.Binary, append([]string{"--root=" + r.cfg.StateRoot}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"} // never inherit supervisor secrets
	return cmd
}

func validInstance(name string) bool {
	if !strings.HasPrefix(name, InstancePrefix) {
		return false
	}
	_, err := contracts.ParseUUID(strings.TrimPrefix(name, InstancePrefix))
	return err == nil
}

// Start writes the OCI bundle and starts `runsc run`.
func (r *RunscRuntime) Start(ctx context.Context, spec InstanceSpec) error {
	if !validInstance(spec.Instance) {
		return errSpec
	}
	pin, ok := r.cfg.Templates[spec.Profile.Template]
	if !ok || pin.Digest != spec.Profile.TemplateDigest {
		return ErrTemplateUnknown
	}
	oci, err := buildSpec(spec, pin.RootFS)
	if err != nil {
		return err
	}
	bundle := filepath.Join(r.cfg.BundleRoot, spec.Instance)
	if err := os.Mkdir(bundle, 0o700); err != nil {
		return err
	}
	if err := r.prepareCgroup(spec.Instance, spec.Quota); err != nil {
		return err
	}
	b, err := json.Marshal(oci)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), b, 0o600); err != nil {
		return err
	}
	args := append(runscGlobalArgs(r.cfg.StateRoot, r.cfg.Platform, spec.Profile), "run", "--bundle="+bundle, spec.Instance)
	cmd := exec.Command(r.cfg.Binary, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, io.Discard, io.Discard
	setParentDeath(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	r.mu.Lock()
	r.runs[spec.Instance] = done
	r.mu.Unlock()
	go func() { _ = cmd.Wait(); close(done) }()

	deadline := time.Now().Add(r.cfg.StartWait)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return errors.New("sandbox: runsc run exited during start")
		default:
		}
		// Only "running" counts: "created" means the init process has not
		// started yet and exec would fail.
		if st, ok, _ := r.state(ctx, spec.Instance); ok && st.Status == "running" {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("sandbox: start timed out")
}

type runscState struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Pid    int    `json:"pid"`
}

func (r *RunscRuntime) state(ctx context.Context, instance string) (runscState, bool, error) {
	var out, errb bytes.Buffer
	cmd := r.command(ctx, "state", instance)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if strings.Contains(errb.String(), "does not exist") || strings.Contains(errb.String(), "not found") {
			return runscState{}, false, nil
		}
		return runscState{}, false, fmt.Errorf("sandbox: runsc state failed")
	}
	var st runscState
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		return runscState{}, false, err
	}
	return st, true, nil
}

// Alive reports whether instance is running.
func (r *RunscRuntime) Alive(ctx context.Context, instance string) (bool, error) {
	if !validInstance(instance) {
		return false, errSpec
	}
	st, ok, err := r.state(ctx, instance)
	if err != nil || !ok {
		return false, err
	}
	return st.Status == "running" || st.Status == "created", nil
}

// Stop kills, waits and deletes the instance, then confirms it is gone.
func (r *RunscRuntime) Stop(ctx context.Context, instance string) error {
	if !validInstance(instance) {
		return errSpec
	}
	_ = r.command(ctx, "kill", "--all", instance, "KILL").Run()
	r.mu.Lock()
	done := r.runs[instance]
	r.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(r.cfg.StopTimeout):
		}
	}
	_ = r.command(ctx, "delete", "--force", instance).Run()
	deadline := time.Now().Add(r.cfg.StopTimeout)
	for {
		_, exists, err := r.state(ctx, instance)
		if err == nil && !exists {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("sandbox: termination not confirmed")
		}
		_ = r.command(ctx, "delete", "--force", instance).Run()
		time.Sleep(100 * time.Millisecond)
	}
	r.mu.Lock()
	delete(r.runs, instance)
	r.mu.Unlock()
	_ = os.RemoveAll(filepath.Join(r.cfg.BundleRoot, instance))
	r.removeCgroup(instance)
	return nil
}

// List returns managed instance names known to runsc.
func (r *RunscRuntime) List(ctx context.Context) ([]string, error) {
	var out bytes.Buffer
	cmd := r.command(ctx, "list", "--format=json")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("sandbox: runsc list failed")
	}
	var sts []runscState
	if s := strings.TrimSpace(out.String()); s != "" && s != "null" {
		if err := json.Unmarshal(out.Bytes(), &sts); err != nil {
			return nil, err
		}
	}
	var names []string
	for _, st := range sts {
		if validInstance(st.ID) {
			names = append(names, st.ID)
		}
	}
	return names, nil
}

// cappedBuffer keeps bytes while the shared budget lasts and records
// truncation; callers serialize writes (lockedWriter).
type cappedBuffer struct {
	buf       bytes.Buffer
	truncated bool
	shared    *int64 // remaining bytes shared by stdout and stderr
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	n := int64(len(p))
	left := *c.shared
	if left <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if n > left {
		c.buf.Write(p[:left])
		*c.shared = 0
		c.truncated = true
		return len(p), nil
	}
	c.buf.Write(p)
	*c.shared -= n
	return len(p), nil
}

// Exec runs req inside instance via `runsc exec --process`. Output is
// capped at q.OutputBytes (stdout+stderr); ctx bounds wall time. A timed
// out exec is reported TimedOut; the supervisor then stops the sandbox
// (processes left behind by a killed exec are not trusted to exit).
func (r *RunscRuntime) Exec(ctx context.Context, instance string, q Quota, req ExecRequest) (ExecResult, error) {
	if !validInstance(instance) || req.Validate() != nil {
		return ExecResult{}, errSpec
	}
	bundle := filepath.Join(r.cfg.BundleRoot, instance)
	f, err := os.CreateTemp(bundle, "exec-*.json")
	if err != nil {
		return ExecResult{}, err
	}
	procPath := f.Name()
	defer func() { _ = os.Remove(procPath) }()
	if err := json.NewEncoder(f).Encode(execProcess(q, req)); err != nil {
		_ = f.Close()
		return ExecResult{}, err
	}
	if err := f.Close(); err != nil {
		return ExecResult{}, err
	}
	remaining := q.OutputBytes
	stdout := &cappedBuffer{shared: &remaining}
	stderr := &cappedBuffer{shared: &remaining}
	var mu sync.Mutex
	cmd := r.command(ctx, "exec", "--process="+procPath, instance)
	cmd.Stdout, cmd.Stderr = lockedWriter{stdout, &mu}, lockedWriter{stderr, &mu}
	cmd.WaitDelay = 500 * time.Millisecond
	err = cmd.Run()
	res := ExecResult{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(), Truncated: stdout.truncated || stderr.truncated}
	if ctx.Err() != nil {
		res.TimedOut = true
		res.ExitCode = -1
		return res, nil
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	default:
		return res, err
	}
	return res, nil
}

// lockedWriter serializes writes of stdout/stderr so the shared output
// budget is updated consistently.
type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
