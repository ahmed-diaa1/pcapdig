package main

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func testPacket(t *testing.T) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{10, 0, 0, 5}, DstIP: net.IP{10, 0, 0, 53}}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	udp.SetNetworkLayerForChecksum(ip)
	dns := &layers.DNS{ID: 1, RD: true, Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, dns); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func captureBytes(t *testing.T, ng bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	p := testPacket(t)
	ci := p.Metadata().CaptureInfo
	ci.CaptureLength = len(p.Data())
	ci.Length = len(p.Data())
	ci.Timestamp = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

	if ng {
		w, err := pcapgo.NewNgWriter(&buf, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.WritePacket(ci, p.Data()); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(ci, p.Data()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOpenCaptureReadsBothFormats(t *testing.T) {
	for _, ng := range []bool{false, true} {
		name := "pcap"
		if ng {
			name = "pcapng"
		}
		src, err := openCapture(bytes.NewReader(captureBytes(t, ng)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		summary := summarise(src, 5)
		if summary.Packets != 1 {
			t.Errorf("%s: packets = %d", name, summary.Packets)
		}
		if len(summary.DNSQueries) != 1 || summary.DNSQueries[0].Value != "example.com" {
			t.Errorf("%s: dns = %+v", name, summary.DNSQueries)
		}
	}
}

func TestOpenCaptureRejectsGarbage(t *testing.T) {
	if _, err := openCapture(bytes.NewReader([]byte("this is not a capture at all"))); err == nil {
		t.Fatal("expected an error")
	}
}
