//go:build windows

package winvpn

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// uniquePipe is a pipe name no other test, and no installed service, uses.
func uniquePipe() string {
	return fmt.Sprintf("SlipstreamTest-%d-%d", os.Getpid(), time.Now().UnixNano())
}

func TestHardenDLLSearch(t *testing.T) {
	if err := HardenDLLSearch(); err != nil {
		t.Fatalf("HardenDLLSearch: %v", err)
	}
}

func TestPipePathKeepsAFullPath(t *testing.T) {
	if got := PipePath("x"); got != `\\.\pipe\x` {
		t.Errorf("PipePath(x) = %q", got)
	}
	if got := PipePath(`\\.\pipe\y`); got != `\\.\pipe\y` {
		t.Errorf("PipePath of a path = %q", got)
	}
}

// The rule that matters: the user may read and write the pipe but not create
// another instance of it, and nobody else (Everyone, plain Users) is let in.
func TestPipeHasTheIntendedAccessRules(t *testing.T) {
	name := uniquePipe()
	l, err := ListenPipe(name)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	defer l.Close()
	go func() { // lets the client in
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			_, _ = c.Read(make([]byte, 1))
		}
	}()
	client, err := DialPipe(name, 5*time.Second)
	if err != nil {
		t.Fatalf("DialPipe: %v", err)
	}
	defer client.Close()

	// The rules are read through the handle of the connection: the pipe has no
	// free instance to open by its path while this one is in use.
	sd, err := windows.GetSecurityInfo(windows.Handle(client.(interface{ Fd() uintptr }).Fd()), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read the access rules of the pipe: %v", err)
	}
	rules := sd.String()
	if !strings.Contains(rules, "0x12019b;;;IU") {
		t.Errorf("rules %q: the interactive user does not have read and write without creating instances", rules)
	}
	for _, wrong := range []string{";;;WD)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(rules, wrong) {
			t.Errorf("rules %q let in more than intended (%s)", rules, wrong)
		}
	}
}

func TestPipeRefusesASecondServerWithTheSameName(t *testing.T) {
	name := uniquePipe()
	first, err := ListenPipe(name)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	defer first.Close()
	if second, err := ListenPipe(name); err == nil {
		second.Close()
		t.Fatal("a second server took the name of a running one")
	}
}

// The whole chain below the app: a real pipe, the server on it, a client that
// connects as the app will.
func TestPipeCarriesTheProtocol(t *testing.T) {
	name := uniquePipe()
	l, err := ListenPipe(name)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	srv, _, _, _ := newTestServer(t, nil)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()

	conn, err := DialPipe(name, 5*time.Second)
	if err != nil {
		t.Fatalf("DialPipe: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"id":1,"method":"status"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, `"state":"disconnected"`) {
		t.Fatalf("reply %q, %v", line, err)
	}

	_ = l.Close()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve ended with %v after a normal close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the pipe was closed")
	}
}

// openPair connects a client to a new pipe and returns the server's end.
func openPair(t *testing.T) (server net.Conn) {
	t.Helper()
	name := uniquePipe()
	l, err := ListenPipe(name)
	if err != nil {
		t.Fatalf("ListenPipe: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()
	client, err := DialPipe(name, 5*time.Second)
	if err != nil {
		t.Fatalf("DialPipe: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, ok := <-accepted
	if !ok {
		t.Fatal("Accept failed")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func TestImporterReadsAsTheClientAndWritesAsTheService(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, src, "geosite.dat", "the site base")
	writeFile(t, src, "geoip.dat", "the ip base")

	names, err := NewGeoImporter(dst).Import(openPair(t), src)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if strings.Join(names, ",") != "geoip.dat,geosite.dat" {
		t.Errorf("names = %v", names)
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "geosite.dat")); string(got) != "the site base" {
		t.Errorf("geosite.dat = %q", got)
	}
}

func TestImporterReportsWhatTheClientCannotOpen(t *testing.T) {
	if _, err := NewGeoImporter(t.TempDir()).Import(openPair(t), t.TempDir()); err == nil {
		t.Error("an empty folder was imported")
	}
}

func TestImporterNeedsAPipeConnection(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := NewGeoImporter(t.TempDir()).Import(a, t.TempDir()); err == nil {
		t.Error("a connection without a pipe handle was accepted")
	}
}

// After an import the thread has its own rights back: asking who it runs as
// gives the same account as before.
func TestImporterLeavesNoImpersonationBehind(t *testing.T) {
	user := func() string {
		tok := windows.GetCurrentProcessToken()
		u, err := tok.GetTokenUser()
		if err != nil {
			t.Fatal(err)
		}
		return u.User.Sid.String()
	}
	before := user()
	src := t.TempDir()
	writeFile(t, src, "geosite.dat", "x")
	if _, err := NewGeoImporter(t.TempDir()).Import(openPair(t), src); err != nil {
		t.Fatal(err)
	}
	if after := user(); after != before {
		t.Errorf("the process token changed from %s to %s", before, after)
	}
	// The thread's own token: opening it for the thread fails if the thread has
	// none of its own, i.e. when no impersonation is in place.
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err == nil {
		tok.Close()
		t.Error("the thread still has a token of its own: it is impersonating")
	}
}

func TestEnsureDirsMakesTheFolders(t *testing.T) {
	p := pathsUnder(filepath.Join(t.TempDir(), "Slipstream"))
	if err := EnsureDirs(p, false); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	for _, d := range []string{p.Root, p.Assets, p.Logs} {
		if info, err := os.Stat(d); err != nil || !info.IsDir() {
			t.Errorf("%s: %v", d, err)
		}
	}
}

func TestEnsureDirsHardensWhenAsked(t *testing.T) {
	p := pathsUnder(filepath.Join(t.TempDir(), "Slipstream"))
	t.Cleanup(func() { // give the folders back to the test, so that it can delete them
		for _, d := range []string{p.Logs, p.Assets, p.Root} {
			_ = applyDACL(d, "D:PAI(A;OICI;FA;;;WD)")
		}
	})
	if err := EnsureDirs(p, true); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}

	rules := func(path string) string {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("read the rules of %s: %v", path, err)
		}
		return sd.String()
	}
	assets := rules(p.Assets)
	if !strings.Contains(assets, ";;;SY)") || !strings.Contains(assets, ";;;BA)") || !strings.Contains(assets, ";;;BU)") {
		t.Errorf("assets rules %q: want the system, administrators and users", assets)
	}
	if strings.Contains(assets, ";;;WD)") {
		t.Errorf("assets rules %q: Everyone must not be there", assets)
	}
	if strings.Contains(assets, "FA;;;BU)") || strings.Contains(assets, "0x1f01ff;;;BU)") {
		t.Errorf("assets rules %q: users must only read", assets)
	}
	logs := rules(p.Logs)
	if strings.Contains(logs, ";;;BU)") || strings.Contains(logs, ";;;WD)") {
		t.Errorf("log rules %q: only the system and administrators may be there", logs)
	}
}
