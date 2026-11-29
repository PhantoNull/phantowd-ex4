// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const trialManagementHost = "trial.example.invalid"

type trialManagement struct {
	peer, port, origin, certificate, scratch string
	login                                    []byte
}

func startTrialManagement(t *testing.T, peer string) trialManagement {
	t.Helper()
	api := os.Getenv("PHANTOWD_NETWORK_TRIAL_API")
	if !filepath.IsAbs(api) || os.Geteuid() == 0 {
		t.Fatal("expected an ordinary API binary and a non-root mapped user")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	t.Cleanup(cancel)
	command := func(args ...string) *exec.Cmd {
		fixed := []string{"--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs", api}
		return exec.CommandContext(ctx, "setpriv", append(fixed, args...)...)
	}
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	credentials := map[string]string{"username": "trial-admin", "password": rand.Text()}
	login, err := json.Marshal(credentials)
	if err != nil {
		t.Fatal(err)
	}
	stateGrant, err := os.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	provision := command("--provision-administrator")
	provision.ExtraFiles, provision.Stdin = []*os.File{stateGrant}, bytes.NewReader(login)
	provision.Stderr = os.Stderr
	runErr := provision.Run()
	closeErr := stateGrant.Close()
	if err := errors.Join(runErr, closeErr); err != nil {
		t.Fatal("could not provision the trial administrator", err)
	}
	certificate, key := createTrialManagementIdentity(t, root)
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	management := trialManagement{peer: peer, port: port, origin: "https://" + trialManagementHost + ":" + port,
		certificate: certificate, scratch: root, login: login}
	server := command()
	server.Stderr = os.Stderr
	server.Env = []string{
		"PATH=/usr/bin:/bin", "PHANTOWD_STATE_DIR=" + state,
		"PHANTOWD_LISTEN_ADDR=0.0.0.0:" + port, "PHANTOWD_PUBLIC_ORIGIN=" + management.origin,
		"PHANTOWD_TLS_CERT_FILE=" + certificate, "PHANTOWD_TLS_KEY_FILE=" + key,
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		signalErr := server.Process.Signal(syscall.SIGTERM)
		if err := errors.Join(signalErr, server.Wait()); err != nil {
			t.Errorf("trial management did not stop cleanly: %v", err)
		}
	})
	available := false
	for range 25 {
		if _, err := management.request("192.0.2.10", "/healthz", nil); err == nil {
			available = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !available {
		t.Fatal("trial management failed to start")
	}
	proc, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", server.Process.Pid))
	if err != nil || !strings.Contains(string(proc), "CapEff:\t0000000000000000\n") ||
		!strings.Contains(string(proc), "NoNewPrivs:\t1\n") {
		t.Fatal("trial management retained process privileges", err)
	}
	return management
}

func createTrialManagementIdentity(t *testing.T, root string) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{trialManagementHost},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key := filepath.Join(root, "certificate.pem"), filepath.Join(root, "key.pem")
	write := func(path, kind string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(certificate, "CERTIFICATE", der)
	write(key, "PRIVATE KEY", privateDER)
	return certificate, key
}

func (m trialManagement) request(address, path string, body []byte, options ...string) ([]byte, error) {
	args := []string{"-t", m.peer, "-n", "curl", "--fail", "--silent", "--show-error", "--max-time", "2",
		"--noproxy", "*", "--cacert", m.certificate, "--resolve", trialManagementHost + ":" + m.port + ":" + address}
	args = append(args, options...)
	cmd := exec.Command("nsenter", append(args, m.origin+path)...)
	cmd.Stdin = bytes.NewReader(body)
	cmd.Dir = m.scratch
	data, err := cmd.Output()
	var status *exec.ExitError
	if errors.As(err, &status) {
		return nil, fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(status.Stderr)))
	}
	return data, err
}

func (m trialManagement) probe(t *testing.T, address string) error {
	t.Helper()
	jarFile, err := os.CreateTemp(m.scratch, "cookies-")
	if err != nil {
		return err
	}
	defer os.Remove(jarFile.Name())
	if err := jarFile.Close(); err != nil {
		return err
	}
	// curl treats a cookie argument containing '=' as inline data. Use the
	// generated basename so a caller's scratch path cannot trigger that mode.
	cookies := filepath.Base(jarFile.Name())
	if _, err := m.request(address, "/api/v1/auth/login", m.login,
		"--header", "Origin: "+m.origin, "--header", "Content-Type: application/json",
		"--cookie-jar", cookies, "--data-binary", "@-"); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	jar, err := os.ReadFile(jarFile.Name())
	if err != nil || !bytes.Contains(jar, []byte("\t__Host-phantowd_session\t")) {
		return fmt.Errorf("login did not write a secure session cookie to the client journal: %v", err)
	}
	data, err := m.request(address, "/api/v1/system", nil, "--cookie", cookies)
	if err != nil {
		return fmt.Errorf("authenticated diagnostic: %w", err)
	}
	var view struct {
		Schema int `json:"schema_version"`
		UID    int `json:"effective_uid"`
	}
	if json.Unmarshal(data, &view) != nil || view.Schema != 1 || view.UID != os.Geteuid() {
		return errors.New("invalid authenticated diagnostic")
	}
	return nil
}
