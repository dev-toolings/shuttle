package cli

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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/shell"
	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"
)

const builderVMName = "shuttle-bay-builder"
const builderVMOwner = "Shuttle Bay dedicated image builder and external HTTPS probe"

type bayController struct {
	Target    string `json:"target"`
	Node      string `json:"node"`
	Template  int    `json:"template"`
	VMID      int    `json:"vmid"`
	PublicKey string `json:"public_key"`
	Bootstrap string `json:"bootstrap,omitempty"`
	Terraform bool   `json:"terraform,omitempty"`
	dir       string
}

func readBayController(project string) (*bayController, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(base, "shuttle", "bay", "controllers")
	file, err := os.Open(filepath.Join(dir, project+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 16384 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil, errors.New("unsafe Bay workstation controller configuration")
	}
	c := &bayController{dir: dir}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(c); err != nil {
		return nil, err
	}
	templateValid := c.Terraform && c.Template == 0 || c.Template >= 100 && c.Template != c.VMID
	if decoder.Decode(new(any)) != io.EOF || !bay.ValidName(c.Target) || !bay.ValidName(c.Node) || !templateValid || c.VMID < 100 || !filepath.IsAbs(c.PublicKey) || (c.Bootstrap != "" && !filepath.IsAbs(c.Bootstrap)) {
		return nil, errors.New("invalid Bay workstation controller configuration")
	}
	return c, nil
}

func (c bayController) run(cmd *cobra.Command, req bay.Request) error {
	if req.Action == "up" {
		if err := c.ensureBuilder(cmd.Context()); err != nil {
			return err
		}
	}
	args := []string{"/usr/local/bin/shuttle", "bay", req.Action, "--project", req.Project}
	if req.Profile != "" {
		args = append(args, "--profile", req.Profile)
	}
	for _, repo := range sortedKeys(req.Refs) {
		args = append(args, "--ref", repo+"="+req.Refs[repo])
	}
	if req.Branch != "" {
		args = append(args, "--", req.Branch)
	}
	for i := range args {
		args[i] = shell.Escape(args[i])
	}
	remote := exec.CommandContext(cmd.Context(), "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "--", c.Target, strings.Join(args, " "))
	remote.Dir = c.dir
	remote.Stdout, remote.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
	return remote.Run()
}

type builderGuest struct {
	ID   int    `json:"vmid"`
	Name string `json:"name"`
	Node string `json:"node"`
	Type string `json:"type"`
}

type bayBuilderVM struct {
	Config struct {
		Name, Description, CPU, Tags string
		Memory                       json.Number
		Cores, Sockets               int
		Template                     int
	}
	Status struct{ Status string }
}

func (vm bayBuilderVM) tagged() bool {
	return slices.Contains(strings.Split(vm.Config.Tags, ";"), "shuttle-bay")
}

func (vm bayBuilderVM) hasExpectedResources() bool {
	v := vm.Config
	return v.Cores == 6 && v.Sockets <= 1 && v.Memory.String() == "12288" && v.CPU == "host"
}

func (c bayController) guestExists(guests []builderGuest) (bool, error) {
	exists := false
	for _, g := range guests {
		if g.ID != c.VMID && g.Name != builderVMName {
			continue
		}
		if exists || g.ID != c.VMID || g.Name != builderVMName || g.Node != c.Node || g.Type != "qemu" {
			return false, fmt.Errorf("Proxmox builder name or VMID %d already belongs to another guest", c.VMID)
		}
		exists = true
	}
	return exists, nil
}

func (c bayController) pve(ctx context.Context, args ...string) ([]byte, error) {
	call := exec.CommandContext(ctx, "pvecli", append([]string{"--node", c.Node}, args...)...)
	call.Dir = c.dir
	call.Stderr = os.Stderr
	return call.Output()
}

func (c bayController) builderExists(ctx context.Context) (bool, error) {
	body, err := c.pve(ctx, "cluster", "resources", "-o", "json")
	if err != nil {
		return false, err
	}
	var guests []builderGuest
	if err := json.Unmarshal(body, &guests); err != nil || guests == nil {
		return false, errors.New("invalid Proxmox guest inventory")
	}
	return c.guestExists(guests)
}

func (c bayController) showBuilder(ctx context.Context) (bayBuilderVM, error) {
	var vm bayBuilderVM
	body, err := c.pve(ctx, "vm", "show", strconv.Itoa(c.VMID), "-o", "json")
	if err != nil {
		return vm, err
	}
	if err := json.Unmarshal(body, &vm); err != nil {
		return vm, err
	}
	v := vm.Config
	if v.Name != builderVMName || strings.TrimSpace(v.Description) != builderVMOwner || v.Template != 0 {
		return vm, errors.New("Proxmox builder ownership mismatch")
	}
	return vm, nil
}

func (c bayController) cache(ctx context.Context, prune bool) ([]byte, error) {
	exists, err := c.builderExists(ctx)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("Proxmox Bay builder is absent")
	}
	vm, err := c.showBuilder(ctx)
	if err != nil {
		return nil, err
	}
	if vm.Status.Status != "running" || !vm.tagged() || !vm.hasExpectedResources() {
		return nil, errors.New("Proxmox Bay builder must be owned and running")
	}
	args := []string{"vm", "agent", "exec", strconv.Itoa(c.VMID), "--wait", "2m", "--",
		"/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "exec", "buildx_buildkit_shuttle-bay-builder0", "buildctl"}
	if prune {
		args = append(args, "prune", "--all")
	} else {
		args = append(args, "du")
	}
	return c.pve(ctx, args...)
}

// pvecli sends the entire key file to cloud-init. Parse it locally first and
// pass only the public key bytes, without personal comments or key options.
func (c bayController) cloudInitKey() (string, error) {
	file, err := os.Open(c.PublicKey)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil {
		return "", err
	}
	key, _, options, rest, err := gossh.ParseAuthorizedKey(data)
	if len(data) > 16384 || err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(data), []byte(key.Type()+" ")) {
		return "", errors.New("builder public_key must contain one plain SSH public key")
	}
	clean, err := os.CreateTemp(c.dir, ".cloud-init-*.pub")
	if err != nil {
		return "", err
	}
	_, err = clean.Write(gossh.MarshalAuthorizedKey(key))
	closeErr := clean.Close()
	if err := errors.Join(err, closeErr); err != nil {
		os.Remove(clean.Name())
		return "", err
	}
	return clean.Name(), nil
}

func (c bayController) ensureBuilder(ctx context.Context) error {
	// Serialize first creation across projects sharing this controller and VM.
	lock, err := os.OpenFile(filepath.Join(c.dir, "vm-"+strconv.Itoa(c.VMID)+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err != nil {
		return err
	}
	exists, err := c.builderExists(ctx)
	if err != nil {
		return err
	}
	id := strconv.Itoa(c.VMID)
	if c.Terraform && !exists {
		return fmt.Errorf("Proxmox builder VM %s is absent; apply its Terraform configuration", id)
	}
	var publicKey string
	if !c.Terraform {
		publicKey, err = c.cloudInitKey()
		if err != nil {
			return err
		}
		defer os.Remove(publicKey)
	}
	if !exists {
		if _, err := c.pve(ctx, "vm", "clone", strconv.Itoa(c.Template), "--newid", id, "--full", "--name", builderVMName, "--description", builderVMOwner, "--yes"); err != nil {
			return fmt.Errorf("create Proxmox builder: %w", err)
		}
	}
	vm, err := c.showBuilder(ctx)
	if err != nil {
		return err
	}
	if vm.Status.Status == "stopped" {
		if c.Terraform {
			return fmt.Errorf("Proxmox builder VM %s is stopped; apply its Terraform configuration", id)
		}
		if !vm.tagged() {
			_, err = c.pve(ctx, "vm", "set", id, "--cores", "6", "--set", "sockets=1", "--set", "cpu=host", "--memory", "12288", "--balloon", "4096", "--ci-user", "bayops", "--ssh-keys", publicKey, "--ipconfig0", "ip=dhcp", "--tags", "shuttle-bay,builder,probe", "--yes")
			if err != nil {
				return err
			}
		} else if !vm.hasExpectedResources() {
			return errors.New("stopped Proxmox builder has unexpected CPU or memory configuration")
		}
		if _, err = c.pve(ctx, "vm", "start", id, "--yes"); err != nil {
			return err
		}
	} else if vm.Status.Status != "running" || !vm.tagged() || !vm.hasExpectedResources() {
		return errors.New("Proxmox builder is not ready with 6 vCPU and 12288 MiB")
	}
	if c.Bootstrap != "" {
		call := exec.CommandContext(ctx, c.Bootstrap, c.Node, id, c.Target)
		call.Env = append(os.Environ(), "SHUTTLE_BAY_WORKER_PUBLIC_KEY="+c.PublicKey)
		call.Dir = c.dir
		call.Stdout, call.Stderr = os.Stderr, os.Stderr
		return call.Run()
	}
	return nil
}
