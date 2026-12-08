package core

import (
	"bytes"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type fakeBatchAndCloseFlow struct {
	mu       sync.Mutex
	inFrames [][]byte
	written  [][]byte
	closed   atomic.Bool
	unblock  chan struct{}
}

func (f *fakeBatchAndCloseFlow) Read([]byte) (int, error)    { return 0, io.EOF }
func (f *fakeBatchAndCloseFlow) Write(b []byte) (int, error) { return len(b), nil }
func (f *fakeBatchAndCloseFlow) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		close(f.unblock)
	}
	return nil
}

func (f *fakeBatchAndCloseFlow) ReadPackets() ([]byte, error) {
	f.mu.Lock()
	if len(f.inFrames) > 0 {
		out := f.inFrames[0]
		f.inFrames = f.inFrames[1:]
		f.mu.Unlock()
		return out, nil
	}
	f.mu.Unlock()
	<-f.unblock
	return nil, io.EOF
}

func (f *fakeBatchAndCloseFlow) WritePackets(framed []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written = append(f.written, append([]byte(nil), framed...))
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

func framePackets(pkts ...[]byte) []byte {
	var buf bytes.Buffer
	var hdr [2]byte
	for _, p := range pkts {
		binary.BigEndian.PutUint16(hdr[:], uint16(len(p)))
		buf.Write(hdr[:])
		buf.Write(p)
	}
	return buf.Bytes()
}

func TestIOSLinkEndpointBatchInboundOutboundAndClose(t *testing.T) {
	p1 := []byte{0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4} // IPv4
	p2 := []byte{0x60, 0x00, 0x00, 0x00, 5, 6, 7, 8} // IPv6
	flow := &fakeBatchAndCloseFlow{
		inFrames: [][]byte{framePackets(p1, p2)},
		unblock:  make(chan struct{}),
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

	// Enqueue two outbound packets and verify they arrive framed.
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
		for _, f := range flow.written {
			outPkts = append(outPkts, unframePackets(f)...)
		}
		flow.written = nil
		flow.mu.Unlock()
		if len(outPkts) < 2 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if len(outPkts) != 2 || !bytes.Equal(outPkts[0], p1) || !bytes.Equal(outPkts[1], p2) {
		t.Fatalf("outbound packets = %x, want [%x, %x]", outPkts, p1, p2)
	}

	// Closing the endpoint must invoke flow.Close() so dispatchLoop unblocks immediately.
	ep.Close()
	waitDone := make(chan struct{})
	go func() { ep.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("iosLinkEndpoint.Wait did not finish after Close()")
	}
	if !flow.closed.Load() {
		t.Error("iosLinkEndpoint.Close did not close Closeable flow")
	}
}

func unframePackets(framed []byte) [][]byte {
	var out [][]byte
	for len(framed) >= 2 {
		n := int(binary.BigEndian.Uint16(framed[:2]))
		framed = framed[2:]
		if n == 0 || n > len(framed) {
			break
		}
		out = append(out, append([]byte(nil), framed[:n]...))
		framed = framed[n:]
	}
	return out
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
