package core

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// fakePacketFlow hands out inbound packets one per ReadPacket, keeps what is
// written, and blocks once it runs out until close() is called, as the app's
// bridge does.
type fakePacketFlow struct {
	mu      sync.Mutex
	in      [][]byte
	written [][]byte
	once    sync.Once
	unblock chan struct{}
}

func (f *fakePacketFlow) Read([]byte) (int, error)    { return 0, io.EOF }
func (f *fakePacketFlow) Write(b []byte) (int, error) { return len(b), nil }

func (f *fakePacketFlow) close() { f.once.Do(func() { close(f.unblock) }) }

func (f *fakePacketFlow) ReadPacket() ([]byte, error) {
	f.mu.Lock()
	if len(f.in) > 0 {
		out := f.in[0]
		f.in = f.in[1:]
		f.mu.Unlock()
		return out, nil
	}
	f.mu.Unlock()
	<-f.unblock
	return nil, io.EOF
}

func (f *fakePacketFlow) WritePacketOwned(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written = append(f.written, p)
	return nil
}

type capturingDispatcher struct {
	mu      sync.Mutex
	packets [][]byte
	protos  []tcpip.NetworkProtocolNumber
	got     chan struct{}
}

func (d *capturingDispatcher) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.mu.Lock()
	d.protos = append(d.protos, proto)
	var flat []byte
	for _, s := range pkt.AsSlices() {
		flat = append(flat, s...)
	}
	d.packets = append(d.packets, flat)
	d.mu.Unlock()
	select {
	case d.got <- struct{}{}:
	default:
	}
}

func (*capturingDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func TestIOSLinkEndpointInboundOutboundAndClose(t *testing.T) {
	p1 := []byte{0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4} // IPv4
	p2 := []byte{0x60, 0x00, 0x00, 0x00, 5, 6, 7, 8} // IPv6
	flow := &fakePacketFlow{
		in:      [][]byte{p1, p2},
		unblock: make(chan struct{}),
	}

	ep, err := newIOSLinkEndpoint(flow, defaultMTU)
	if err != nil {
		t.Fatalf("newIOSLinkEndpoint: %v", err)
	}
	if ep.Capabilities()&stack.CapabilityRXChecksumOffload == 0 {
		t.Error("iosLinkEndpoint missing CapabilityRXChecksumOffload")
	}
	if ep.Capabilities()&stack.CapabilityTXChecksumOffload != 0 {
		t.Error("iosLinkEndpoint must NEVER enable TX checksum offload")
	}

	disp := &capturingDispatcher{got: make(chan struct{}, 4)}
	ep.Attach(disp)

	deadline := time.Now().Add(2 * time.Second)
	for {
		disp.mu.Lock()
		n := len(disp.packets)
		disp.mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("received %d packets, want 2", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	disp.mu.Lock()
	if disp.protos[0] != header.IPv4ProtocolNumber || !bytes.Equal(disp.packets[0], p1) {
		t.Errorf("packet 0 = proto %v data %x, want IPv4 %x", disp.protos[0], disp.packets[0], p1)
	}
	if disp.protos[1] != header.IPv6ProtocolNumber || !bytes.Equal(disp.packets[1], p2) {
		t.Errorf("packet 1 = proto %v data %x, want IPv6 %x", disp.protos[1], disp.packets[1], p2)
	}
	disp.mu.Unlock()

	// Enqueue two outbound packets and verify they reach the flow one by one.
	var list stack.PacketBufferList
	for _, raw := range [][]byte{p1, p2} {
		list.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		}))
	}
	if _, err := ep.WritePackets(list); err != nil {
		t.Fatalf("WritePackets: %v", err)
	}
	list.DecRef()

	deadline = time.Now().Add(2 * time.Second)
	var outPkts [][]byte
	for len(outPkts) < 2 && time.Now().Before(deadline) {
		flow.mu.Lock()
		outPkts = append(outPkts, flow.written...)
		flow.written = nil
		flow.mu.Unlock()
		if len(outPkts) < 2 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if len(outPkts) != 2 || !bytes.Equal(outPkts[0], p1) || !bytes.Equal(outPkts[1], p2) {
		t.Fatalf("outbound packets = %x, want [%x, %x]", outPkts, p1, p2)
	}

	// The app's bridge makes the blocked read fail before Stop closes the
	// endpoint; after both, the endpoint's goroutines are done.
	flow.close()
	ep.Close()
	waitDone := make(chan struct{})
	go func() { ep.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("iosLinkEndpoint.Wait did not finish after Close()")
	}
}

type ownedBenchFlow struct {
	pkt []byte
}

func (f *ownedBenchFlow) Read([]byte) (int, error)        { return 0, io.EOF }
func (f *ownedBenchFlow) Write(b []byte) (int, error)     { return len(b), nil }
func (f *ownedBenchFlow) WritePacketOwned(p []byte) error { _ = p; return nil }

func BenchmarkIOSLinkEndpointWritePacket(b *testing.B) {
	flow := &ownedBenchFlow{}
	ep, err := newIOSLinkEndpoint(flow, defaultMTU)
	if err != nil {
		b.Fatal(err)
	}
	defer ep.Close()
	payload := make([]byte, 1400)
	payload[0] = 0x45

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(payload),
		})
		_ = ep.writePacket(pkt)
	}
}
