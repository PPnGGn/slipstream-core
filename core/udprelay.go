package core

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	tunlog "github.com/xjasonlyu/tun2socks/v2/log"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// udpRelayBuffer is the size of the buffer a UDP session reads datagrams into.
// tun2socks' own relay allocates 64 KB, the largest possible datagram, for each
// of the two directions of every session, which with a hundred sessions in a
// busy moment is 12 MB of a Network Extension's 50. Datagrams that arrive over
// a 1500-byte tunnel are far smaller, and so are nearly all that come back:
// DNS answers (EDNS: 4 KB at most), QUIC (about 1.3 KB). A datagram that fills
// the buffer may have been cut and is dropped.
const udpRelayBuffer = 8 << 10

// dnsUDPTimeout caps idle lifetime for single-shot DNS (port 53) flows so a
// page load with dozens of DNS queries releases its buffers and goroutines
// promptly instead of holding them for the full QUIC/UDP timeout. Declared as
// a var so tests can shorten it.
var dnsUDPTimeout = 5 * time.Second

var udpActiveSessions atomic.Int64

var udpBuffers = sync.Pool{New: func() any {
	b := make([]byte, udpRelayBuffer)
	return &b
}}

// transportHandler is what the stack hands the connections it terminates to.
// TCP goes to tun2socks' tunnel as it is; UDP goes to relayUDP, the same as the
// tunnel's own relay except for the size of its buffers, concurrency cap, and
// single-timer watchdog.
type transportHandler struct {
	tunnel *tunnel.Tunnel
	gen    uint64
}

func (h transportHandler) HandleTCP(c adapter.TCPConn) { h.tunnel.HandleTCP(c) }

func (h transportHandler) HandleUDP(c adapter.UDPConn) {
	go relayUDPWithGen(c, h.tunnel.Proxy(), statistic.DefaultManager, UDPTimeout(), h.gen)
}

// relayUDP carries one UDP session of the app, uc, through the proxy until it
// has been idle for timeout, and closes both ends. It follows tun2socks'
// tunnel.handleUDPConn.
func relayUDP(uc adapter.UDPConn, p proxy.Proxy, manager *statistic.Manager, timeout time.Duration) {
	relayUDPWithGen(uc, p, manager, timeout, 0)
}

func relayUDPWithGen(uc adapter.UDPConn, p proxy.Proxy, manager *statistic.Manager, timeout time.Duration, expectedGen uint64) {
	if capLimit := int64(maxUDPSessions); capLimit > 0 {
		if udpActiveSessions.Add(1) > capLimit {
			udpActiveSessions.Add(-1)
			tunlog.Warnf("[UDP] %d sessions are open, refusing one more", capLimit)
			_ = uc.Close()
			return
		}
		defer udpActiveSessions.Add(-1)
	}

	id := uc.ID()
	md := &M.Metadata{
		Network: M.UDP,
		SrcIP:   addrOf(id.RemoteAddress),
		SrcPort: id.RemotePort,
		DstIP:   addrOf(id.LocalAddress),
		DstPort: id.LocalPort,
	}

	if md.DstPort == 53 && timeout > dnsUDPTimeout {
		timeout = dnsUDPTimeout
	}

	pc, err := p.DialUDP(md)
	if err != nil {
		_ = uc.Close()
		tunlog.Warnf("[UDP] dial %s: %v", md.DestinationAddress(), err)
		return
	}
	// If the session stopped or rotated while DialUDP was in flight, close
	// immediately instead of holding a stale xrayProxy alive for timeout.
	if expectedGen != 0 && sessionGen.Load() != expectedGen {
		_ = pc.Close()
		_ = uc.Close()
		return
	}
	md.MidIP, md.MidPort = addrPortOf(pc.LocalAddr())

	pc = statistic.NewUDPTracker(pc, md, manager)

	var remote net.Addr
	if udpAddr := md.UDPAddr(); udpAddr != nil {
		remote = udpAddr
	} else {
		remote = md.Addr()
	}
	pc = &symmetricNATConn{
		PacketConn: pc,
		src:        md.SourceAddress(),
		dst:        md.DestinationAddress(),
		dstAddr:    netip.AddrPortFrom(md.DstIP.Unmap(), md.DstPort),
	}

	tunlog.Infof("[UDP] %s <-> %s", md.SourceAddress(), md.DestinationAddress())

	// Single-owner teardown closes both sides exactly once, unblocking both
	// ReadFrom and any stalled WriteTo immediately.
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = pc.Close()
			_ = uc.Close()
		})
	}
	defer closeBoth()

	// One atomic timestamp + one AfterFunc watchdog per session replaces two
	// SetReadDeadline calls (mutex + timer.Reset) on every single datagram and
	// also aborts a blocked WriteTo if the session goes idle.
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	var (
		wdMu      sync.Mutex
		wdStopped bool
		wdTimer   *time.Timer
	)
	if timeout > 0 {
		var checkIdle func()
		checkIdle = func() {
			wdMu.Lock()
			if wdStopped {
				wdMu.Unlock()
				return
			}
			remaining := timeout - time.Since(time.Unix(0, lastActive.Load()))
			if remaining > 0 {
				wdTimer.Reset(remaining)
				wdMu.Unlock()
				return
			}
			wdStopped = true
			wdMu.Unlock()
			closeBoth()
		}
		wdMu.Lock()
		wdTimer = time.AfterFunc(timeout, checkIdle)
		wdMu.Unlock()
		defer func() {
			wdMu.Lock()
			wdStopped = true
			wdTimer.Stop()
			wdMu.Unlock()
		}()
	}

	// Run one direction in a child goroutine and the other inline in relayUDP
	// (2 goroutines total per session instead of 3).
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer closeBoth()
		copyDatagrams(uc, pc, nil, &lastActive)
	}()
	copyDatagrams(pc, uc, remote, &lastActive)
	closeBoth()
	wg.Wait()
}

// copyDatagrams moves datagrams from src to dst (to is the address to send them
// to, nil when dst knows it) until closed or failing, touching lastActive on
// every datagram.
func copyDatagrams(dst, src net.PacketConn, to net.Addr, lastActive *atomic.Int64) {
	bp := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(bp)
	buf := *bp

	for {
		n, _, err := src.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if !(errors.As(err, &ne) && ne.Timeout()) && err != io.EOF && !errors.Is(err, net.ErrClosed) {
				tunlog.Debugf("[UDP] copy data: %v", err)
			}
			return
		}
		lastActive.Store(time.Now().UnixNano())
		if n == len(buf) {
			tunlog.Debugf("[UDP] drop a datagram of %d bytes or more", n)
			continue
		}
		if _, err := dst.WriteTo(buf[:n], to); err != nil {
			if !errors.Is(err, net.ErrClosed) {
				tunlog.Debugf("[UDP] copy data: %v", err)
			}
			return
		}
		lastActive.Store(time.Now().UnixNano())
	}
}

// symmetricNATConn drops the datagrams that do not come from the address the
// session was opened to.
type symmetricNATConn struct {
	net.PacketConn
	src     string
	dst     string
	dstAddr netip.AddrPort
}

func (c *symmetricNATConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, from, err
		}
		if from != nil && !c.matchesDst(from) {
			tunlog.Debugf("[UDP] symmetric NAT %s->%s: drop packet from %s", c.src, c.dst, from)
			continue
		}
		return n, from, nil
	}
}

func (c *symmetricNATConn) matchesDst(from net.Addr) bool {
	if c.dstAddr.IsValid() {
		addr, port := addrPortOf(from)
		if addr.IsValid() {
			return addr.Unmap() == c.dstAddr.Addr() && port == c.dstAddr.Port()
		}
	}
	return from.String() == c.dst
}

func addrOf(a tcpip.Address) netip.Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return ip
}

func addrPortOf(a net.Addr) (netip.Addr, uint16) {
	if a == nil {
		return netip.Addr{}, 0
	}
	if v, ok := a.(interface{ AddrPort() netip.AddrPort }); ok {
		ap := v.AddrPort()
		return ap.Addr(), ap.Port()
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, 0
	}
	return ap.Addr(), ap.Port()
}
