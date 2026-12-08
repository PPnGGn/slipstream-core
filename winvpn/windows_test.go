//go:build windows

package winvpn

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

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

// The pipe of the installed service belongs to SYSTEM, and the app is an ordinary
// user at the PC: it gets exactly the rights of the rule for IU. The other tests
// here would not notice a client that asks for more than that, because the owner
// of a pipe made by a test is the user who runs it, who gets everything. One
// instance with pipeSDDL alone is what the pipe of the installed service looks
// like to that user. (Not a listener: it needs the right to make instances, which
// the rules withhold from the very account that runs this test.) As an
// administrator, which CI is, the test cannot fail.
func TestDialPipeAsksNoMoreThanAnOrdinaryUserIsGiven(t *testing.T) {
	name := uniquePipe()
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	path, err := windows.UTF16PtrFromString(PipePath(name))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := windows.CreateNamedPipe(path, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE, 1, 4096, 4096, 0, sa)
	if err != nil {
		t.Fatalf("create the pipe: %v", err)
	}
	defer windows.CloseHandle(instance)

	client, err := DialPipe(name, 3*time.Second)
	if err != nil {
		t.Fatalf("an ordinary user cannot open the pipe of the service: %v", err)
	}
	client.Close()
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
	return openPairWith(t, DialPipe)
}

func openPairForGeoImport(t *testing.T) (server net.Conn) {
	return openPairWith(t, DialPipeForGeoImport)
}

func openPairWith(t *testing.T, dial func(string, time.Duration) (net.Conn, error)) (server net.Conn) {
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
	client, err := dial(name, 5*time.Second)
	if err != nil {
		t.Fatalf("dial pipe: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, ok := <-accepted
	if !ok {
		t.Fatal("Accept failed")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

// The installed service turns the check on: a connection whose process cannot
// be found is refused rather than trusted. (A net.Pipe has no pipe handle to
// ask about.)
func TestConsoleUserOnlyRefusesWhatItCannotIdentify(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := consoleUserOnly(b); err == nil {
		t.Error("a connection with no pipe handle was let in")
	}
}

// The person at the console is let in: the client of this test runs in the
// session the test does, so the test can only speak for a console session of
// its own.
func TestConsoleUserOnlyLetsTheConsoleSessionIn(t *testing.T) {
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		t.Fatal(err)
	}
	if console := windows.WTSGetActiveConsoleSessionId(); console != session {
		t.Skipf("this process runs in session %d, the console is in session %d", session, console)
	}
	if err := consoleUserOnly(openPair(t)); err != nil {
		t.Errorf("the console session was refused: %v", err)
	}
}

func TestImporterReadsAsTheClientAndWritesAsTheService(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, src, "geosite.dat", "the site base")
	writeFile(t, src, "geoip.dat", "the ip base")

	names, err := NewGeoImporter(dst).Import(openPairForGeoImport(t), src)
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
	if _, err := NewGeoImporter(t.TempDir()).Import(openPairForGeoImport(t), t.TempDir()); err == nil {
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
	if _, err := NewGeoImporter(t.TempDir()).Import(openPairForGeoImport(t), src); err != nil {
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

// giveBack returns hardened folders to the test, so that it can use and delete
// them. It works because the test owns them, which is the very reason the
// service must not take over folders that someone else owns.
func giveBack(p Paths) {
	for _, d := range []string{p.Logs, p.Assets, p.Root} {
		_ = applyDACL(d, "D:PAI(A;OICI;FA;;;WD)")
	}
}

// foreignOwner makes ownerOf answer "someone else" for one path, as it would for
// a file another user planted: a test cannot give a file to another account.
func foreignOwner(t *testing.T, path string) {
	t.Helper()
	real := ownerOf
	t.Cleanup(func() { ownerOf = real })
	stranger, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	ownerOf = func(p string) (*windows.SID, error) {
		if p == path {
			return stranger, nil
		}
		return real(p)
	}
}

func setAside(t *testing.T, root string) []string {
	t.Helper()
	found, err := filepath.Glob(root + ".untrusted-*")
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// Any user may make folders in ProgramData. One who gets there before the service
// is installed stays the owner of what they made, and an owner can always give
// themselves the rights back: the service would read files as SYSTEM from a
// folder they steer. So a tree with anything of a stranger in it is put aside and
// a new one is made.
func TestEnsureDirsPutsAsideATreeSomeoneElseHadAHandIn(t *testing.T) {
	p := pathsUnder(filepath.Join(t.TempDir(), "Slipstream"))
	if err := os.MkdirAll(p.Assets, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.Assets, "geosite.dat", "planted")
	planted := filepath.Join(p.Assets, "geosite.dat")
	foreignOwner(t, planted)
	t.Cleanup(func() { giveBack(p) })

	if err := EnsureDirs(p, true); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if _, err := os.Lstat(planted); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the planted file is still where the service reads from (%v)", err)
	}
	aside := setAside(t, p.Root)
	if len(aside) != 1 {
		t.Fatalf("folders put aside: %v, want one", aside)
	}
	if got, err := os.ReadFile(filepath.Join(aside[0], "assets", "geosite.dat")); string(got) != "planted" {
		t.Errorf("what was there is not kept in %s: %q, %v", aside[0], got, err)
	}
}

// A junction in the place of the folder (any user can make one) would turn the
// access rules and the files of the service onto another folder of the PC.
func TestEnsureDirsDoesNotFollowAJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	p := pathsUnder(filepath.Join(base, "Slipstream"))
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", p.Root, target).CombinedOutput(); err != nil {
		t.Skipf("cannot make a junction: %v %s", err, out)
	}
	t.Cleanup(func() { giveBack(p); _ = applyDACL(target, "D:PAI(A;OICI;FA;;;WD)") })
	before, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}

	if err := EnsureDirs(p, true); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	after, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if before.String() != after.String() {
		t.Errorf("the rules of the folder the junction led to changed: %s -> %s", before, after)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("folders of the service were made behind the junction: %v", entries)
	}
	if info, err := os.Lstat(p.Root); err != nil || !info.IsDir() {
		t.Errorf("%s is not a folder of its own: %v, %v", p.Root, info, err)
	}
}

// The folders of the service itself stay, with what is in them, start after start.
func TestEnsureDirsKeepsItsOwnTree(t *testing.T) {
	p := pathsUnder(filepath.Join(t.TempDir(), "Slipstream"))
	t.Cleanup(func() { giveBack(p) })
	if err := EnsureDirs(p, true); err != nil {
		t.Fatalf("first: %v", err)
	}
	giveBack(p)
	writeFile(t, p.Assets, "geoip.dat", "mine")
	if err := EnsureDirs(p, true); err != nil {
		t.Fatalf("second: %v", err)
	}
	giveBack(p)
	if got, err := os.ReadFile(filepath.Join(p.Assets, "geoip.dat")); string(got) != "mine" {
		t.Errorf("geoip.dat = %q, %v", got, err)
	}
	if aside := setAside(t, p.Root); len(aside) != 0 {
		t.Errorf("the service put its own folder aside: %v", aside)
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
