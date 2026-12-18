package dc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/samba-conductor-containers/internal/envcfg"
)

func env(kv ...string) envcfg.Env { return envcfg.FromList(kv) }

func TestLoadConfig(t *testing.T) {
	c, confirm, err := Load(env("SC_MODE=provision", "SC_REALM=example.test", "SC_DOMAIN=example", "SC_HOSTNAME=DC1",
		"SC_HOST_IP=192.0.2.10", "SC_DNS_FORWARDERS=192.0.2.1 192.0.2.2", "SC_RESTORE_CONFIRM=example.test"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Realm != "EXAMPLE.TEST" || c.Domain != "EXAMPLE" || c.Hostname != "dc1" || c.FQDN() != "dc1.example.test" ||
		len(c.Forwarders) != 2 || c.NetworkMode != "bridge" || c.TLS != "self-signed" || !c.NTP || confirm != "EXAMPLE.TEST" {
		t.Fatalf("%+v %q", c, confirm)
	}
	for _, bad := range [][]string{
		{"SC_MODE=create"}, {"SC_REALM=single"}, {"SC_HOSTNAME=a_b"}, {"SC_HOST_IP=127.0.0.1"}, {"SC_HOST_IP=::1"},
		{"SC_DNS_FORWARDERS=127.0.0.11"}, {"SC_RPC_PORTS=49159-49152"}, {"SC_RPC_PORTS=80-90"}, {"SC_FUNCTION_LEVEL=2003"},
		{"SC_NETWORK_MODE=nat"}, {"SC_TLS=none"}, {"SC_TYPO=1"}, {"SC_ADMIN_PASSWORD=x"}, {"SC_JOIN_USER=a b"},
	} {
		if _, _, err := Load(env(bad...)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestRequireFirstBoot(t *testing.T) {
	c, _, _ := Load(env("SC_MODE=restore", "SC_REALM=example.test", "SC_HOSTNAME=dc3", "SC_HOST_IP=192.0.2.10"))
	if err := c.requireFirstBoot(""); err == nil || !strings.Contains(err.Error(), "SC_RESTORE_CONFIRM") {
		t.Fatalf("restore without confirmation: %v", err)
	}
	if err := c.requireFirstBoot("OTHER.TEST"); err == nil {
		t.Fatal("restore with the wrong realm confirmed")
	}
	if err := c.requireFirstBoot("EXAMPLE.TEST"); err != nil {
		t.Fatal(err)
	}
	c.Mode = "join"
	if err := c.requireFirstBoot(""); err == nil || !strings.Contains(err.Error(), "SC_JOIN_DC") {
		t.Fatalf("join without SC_JOIN_DC: %v", err)
	}
}

// TestRestoreArgs: a restore writes the SYSVOL ACLs into the attribute
// the image's Samba reads them from (the container has no CAP_SYS_ADMIN
// for Samba's default, security.NTACL).
func TestRestoreArgs(t *testing.T) {
	c, _, err := Load(env("SC_MODE=restore", "SC_REALM=example.test", "SC_HOSTNAME=dc3", "SC_HOST_IP=192.0.2.10",
		"SC_RESTORE_BACKUP=20261218T212739Z-dc1"))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(c.restoreArgs("/run/secrets/age-identity"), " ")
	want := "restore 20261218T212739Z-dc1 --config /etc/sc/restore/conductor-backup.toml --identity /run/secrets/age-identity " +
		"--target " + RestoreTarget + " --newservername DC3 --host-ip 192.0.2.10 --ntacl-xattr user.NTACL"
	if got != want {
		t.Fatalf("restore arguments:\n got %s\nwant %s", got, want)
	}
	if o := c.managedOptions(); o["acl_xattr:security_acl_name"] != NTACLXattr {
		t.Fatalf("the restore's attribute differs from smb.conf's: %q", o["acl_xattr:security_acl_name"])
	}
}

func TestManagedOptions(t *testing.T) {
	c, _, _ := Load(env("SC_REALM=example.test", "SC_HOST_IP=192.0.2.10", "SC_NETWORK_MODE=host"))
	o := c.managedOptions()
	if o["interfaces"] != "192.0.2.10 lo" || o["bind interfaces only"] != "yes" || o["acl_xattr:security_acl_name"] != "user.NTACL" {
		t.Fatalf("host mode: %v", o)
	}
	if o["dns update command"] != "/usr/sbin/samba_dnsupdate --use-samba-tool" {
		t.Fatalf("host mode DNS update: %q", o["dns update command"])
	}
	c.NetworkMode = "bridge"
	o = c.managedOptions()
	if o["dns update command"] != "/usr/sbin/samba_dnsupdate --use-samba-tool --current-ip=192.0.2.10" || o["interfaces"] != "" {
		t.Fatalf("bridge mode: %v", o)
	}
}

func TestApplyGlobal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "smb.conf")
	orig := "# Global parameters\n[global]\n\tinterfaces = 10.0.0.1 lo\n\tbind interfaces only = Yes\n\tnetbios name = DC1\n\tdns update command = /old --current-ip=1.2.3.4\n\tTLS Enabled = no\n\trealm = EXAMPLE.TEST\n\n[sysvol]\n\tpath = /var/lib/samba/sysvol\n\tread only = No\n"
	if err := os.WriteFile(p, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	set := map[string]string{"dns update command": "/new", "tls enabled": "yes"}
	if err := applyGlobal(p, set, "/etc/samba/sc-extra.conf"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	for _, want := range []string{"\tdns update command = /new\n", "\ttls enabled = yes\n", "\tnetbios name = DC1\n",
		"\tinclude = /etc/samba/sc-extra.conf\n", "[sysvol]\n\tpath = /var/lib/samba/sysvol\n"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "/old") || strings.Contains(s, "TLS Enabled = no") || strings.Contains(s, "interfaces") {
		t.Errorf("old values kept:\n%s", s)
	}
	if strings.Index(s, "include =") > strings.Index(s, "[sysvol]") {
		t.Errorf("include is not in [global]:\n%s", s)
	}
	// Idempotent.
	if err := applyGlobal(p, set, "/etc/samba/sc-extra.conf"); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(p)
	if string(b2) != s {
		t.Errorf("second run changed the file:\n%s", b2)
	}
	if v, _ := smbParam(p, "Netbios Name"); v != "DC1" {
		t.Errorf("smbParam = %q", v)
	}
}

func TestValidateExtra(t *testing.T) {
	if err := validateExtra("# comment\nlog level = 2\n; another\nldap server require strong auth = allow_sasl_over_tls\n"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"[homes]\npath = /x", "tls enabled = no", "Bind Interfaces Only = no", "include = /etc/x",
		"acl_xattr:security_acl_name = security.NTACL", "noequals", "log level = 1 \\"} {
		if err := validateExtra(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestUpgradeKind(t *testing.T) {
	v := func(s string) version {
		x, err := parseSambaVersion(s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	if got := v("Version 4.22.11-Debian-4.22.11+dfsg-0+deb13u1"); got != (version{4, 22, 11}) {
		t.Fatalf("parse: %v", got)
	}
	for _, c := range []struct{ was, now, want string }{
		{"4.22.11", "4.22.11", ""}, {"4.22.10", "4.22.11", "patch"}, {"4.21.9", "4.22.11", "minor"},
		{"4.22.11", "5.0.1", "minor"}, {"4.23.1", "4.22.11", "downgrade"}, {"4.22.12", "4.22.11", "downgrade"},
	} {
		if got := upgradeKind(v(c.was), v(c.now)); got != c.want {
			t.Errorf("%s -> %s = %q, want %q", c.was, c.now, got, c.want)
		}
	}
	if _, err := parseSambaVersion("no version"); err == nil {
		t.Error("garbage parsed")
	}
}

func TestRandomPassword(t *testing.T) {
	for i := 0; i < 50; i++ {
		p, err := randomPassword()
		if err != nil || len(p) != 24 || !strings.ContainsAny(p, "ABCDEFGHJKLMNPQRSTUVWXYZ") ||
			!strings.ContainsAny(p, "abcdefghijkmnopqrstuvwxyz") || !strings.ContainsAny(p, "23456789") || !strings.ContainsAny(p, "-_.+=@%") {
			t.Fatalf("%q %v", p, err)
		}
	}
}

func TestUnicodePwd(t *testing.T) {
	// base64(UTF-16LE("\"ab\""))
	if got := unicodePwd("ab"); got != "IgBhAGIAIgA=" {
		t.Fatalf("%s", got)
	}
}

func TestFirstNameserver(t *testing.T) {
	if got := firstNameserver("# x\nsearch a\nnameserver 127.0.0.1\nnameserver 10.0.0.1\n"); got != "127.0.0.1" {
		t.Fatal(got)
	}
	if got := firstNameserver("options edns0\n"); got != "" {
		t.Fatal(got)
	}
}

func TestDNSRelay(t *testing.T) {
	// An upstream that answers every UDP query with "pong" + the query.
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.Close() }()
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := up.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = up.WriteTo(append([]byte("pong:"), b[:n]...), from)
		}
	}()
	// The relay must listen on a port of its own here (53 needs root).
	upPort := up.LocalAddr().(*net.UDPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay, err := startDNSRelayPort(ctx, "127.0.0.1:0", "127.0.0.1", upPort)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	c, err := net.Dial("udp", relay.udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("q1")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, err := c.Read(b)
	if err != nil || string(b[:n]) != "pong:q1" {
		t.Fatalf("%q %v", b[:n], err)
	}
}

func TestInitialPasswordShownOnce(t *testing.T) {
	d := t.TempDir()
	tmpfs, legacy := filepath.Join(d, "run", "initial-admin-password"), filepath.Join(d, "initial-admin-password")
	if err := writeInitialPassword(tmpfs, "Sc-secret9"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(tmpfs); err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("mode: %v %v", fi, err)
	}
	if err := writeInitialPassword(tmpfs, "other"); err == nil {
		t.Fatal("an existing password file was replaced")
	}
	var out strings.Builder
	if err := showInitialPassword(&out, tmpfs, legacy); err != nil || out.String() != "Sc-secret9\n" {
		t.Fatalf("show: %q %v", out.String(), err)
	}
	if _, err := os.Stat(tmpfs); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the password is still there after it was shown")
	}
	out.Reset()
	if err := showInitialPassword(&out, tmpfs, legacy); err == nil || out.Len() != 0 {
		t.Fatal("shown twice")
	}
	if err := forgetInitialPassword(&out, tmpfs, legacy); err == nil {
		t.Fatal("forgot nothing without an error")
	}
}

func TestMoveLegacyInitialPassword(t *testing.T) {
	d := t.TempDir()
	tmpfs, legacy := filepath.Join(d, "run", "initial-admin-password"), filepath.Join(d, "initial-admin-password")
	if moved, err := moveLegacyInitialPassword(legacy, tmpfs); moved || err != nil {
		t.Fatalf("nothing to move: %v %v", moved, err)
	}
	if err := os.WriteFile(legacy, []byte("Sc-old9\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if moved, err := moveLegacyInitialPassword(legacy, tmpfs); !moved || err != nil {
		t.Fatalf("move: %v %v", moved, err)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the password is still on the volume")
	}
	b, err := os.ReadFile(tmpfs)
	if err != nil || string(b) != "Sc-old9\n" {
		t.Fatalf("tmpfs copy: %q %v", b, err)
	}
	var out strings.Builder
	if err := forgetInitialPassword(&out, tmpfs, legacy); err != nil {
		t.Fatal(err)
	}
}

func TestJoinChecks(t *testing.T) {
	out := "# record 1\ndn: \ncurrentTime: 20261116120000.0Z\ndnsHostName: DC1.Example.Test\n\n# returned 1 records\n"
	info, err := parseRootDSE(out, "EXAMPLE.TEST")
	if err != nil || info.HostName != "dc1.example.test" || info.CurrentTime.Format(time.RFC3339) != "2026-11-16T12:00:00Z" {
		t.Fatalf("%+v %v", info, err)
	}
	for _, bad := range []string{
		"currentTime: 20261116120000.0Z\n",
		"currentTime: 20261116120000.0Z\ndnsHostName: dc1.other.test\n",
		"currentTime: 20261116120000.0Z\ndnsHostName: 192.0.2.5\n",
		"currentTime: 20261116120000.0Z\ndnsHostName: dc1.example.test.evil\n",
		"dnsHostName: dc1.example.test\n",
	} {
		if _, err := parseRootDSE(bad, "EXAMPLE.TEST"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	c, _, _ := Load(env("SC_MODE=join", "SC_REALM=example.test", "SC_HOSTNAME=dc2", "SC_HOST_IP=192.0.2.10", "SC_JOIN_DC=192.0.2.5"))
	args := strings.Join(staleDCSearchArgs(c, info.HostName), " ")
	for _, want := range []string{"-H ldap://dc1.example.test ", "--use-kerberos=required", "--option=client ldap sasl wrapping=seal",
		`-U EXAMPLE.TEST\Administrator`, "-b DC=example,DC=test", "(sAMAccountName=DC2$)"} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in %s", want, args)
		}
	}
	for _, never := range []string{"-k no", "192.0.2.5", "ldaps", "%"} {
		if strings.Contains(args, never) {
			t.Errorf("%q in %s", never, args)
		}
	}
}
