package analysis

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func writeCapture(t *testing.T, packets []gopacket.Packet) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, p := range packets {
		ci := p.Metadata().CaptureInfo
		ci.CaptureLength = len(p.Data())
		ci.Length = len(p.Data())
		if err := w.WritePacket(ci, p.Data()); err != nil {
			t.Fatal(err)
		}
	}
	return bytes.NewReader(buf.Bytes())
}

func readCapture(t *testing.T, r *bytes.Reader, top int) Summary {
	t.Helper()
	reader, err := pcapgo.NewReader(r)
	if err != nil {
		t.Fatal(err)
	}
	acc := New()
	src := gopacket.NewPacketSource(reader, reader.LinkType())
	for p := range src.Packets() {
		acc.AddPacket(p)
	}
	return acc.Finish(top)
}

func dnsQueryPacket(t *testing.T, qname string) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{10, 0, 0, 5}, DstIP: net.IP{10, 0, 0, 53}}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	dns := &layers.DNS{ID: 1, RD: true, Questions: []layers.DNSQuestion{{Name: []byte(qname), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, dns); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func tcpPacket(t *testing.T, dstPort int, payload []byte) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{10, 0, 0, 5}, DstIP: net.IP{10, 0, 0, 80}}
	tcp := &layers.TCP{SrcPort: 41000, DstPort: layers.TCPPort(dstPort), Seq: 1, PSH: true, ACK: true, Window: 1024}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// clientHello builds the smallest ClientHello that carries an SNI extension.
func clientHello(sni string) []byte {
	var ext bytes.Buffer
	name := []byte(sni)
	var sn bytes.Buffer
	binary.Write(&sn, binary.BigEndian, uint16(len(name)+3))
	sn.WriteByte(0)
	binary.Write(&sn, binary.BigEndian, uint16(len(name)))
	sn.Write(name)
	binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	binary.Write(&ext, binary.BigEndian, uint16(sn.Len()))
	ext.Write(sn.Bytes())

	var body bytes.Buffer
	binary.Write(&body, binary.BigEndian, uint16(0x0303))
	body.Write(make([]byte, 32))
	body.WriteByte(0) // session id length
	binary.Write(&body, binary.BigEndian, uint16(2))
	binary.Write(&body, binary.BigEndian, uint16(0x002f)) // TLS_RSA_WITH_AES_128_CBC_SHA
	body.WriteByte(1)
	body.WriteByte(0) // null compression
	binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	hs.Write([]byte{byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestDNSQueriesAreCounted(t *testing.T) {
	r := writeCapture(t, []gopacket.Packet{
		dnsQueryPacket(t, "example.com"),
		dnsQueryPacket(t, "example.com"),
		dnsQueryPacket(t, "api.example.com"),
	})
	s := readCapture(t, r, 10)
	if len(s.DNSQueries) != 2 {
		t.Fatalf("queries = %+v", s.DNSQueries)
	}
	if s.DNSQueries[0].Value != "example.com" || s.DNSQueries[0].Count != 2 {
		t.Errorf("top query = %+v", s.DNSQueries[0])
	}
}

func TestSNIIsExtracted(t *testing.T) {
	r := writeCapture(t, []gopacket.Packet{
		tcpPacket(t, 443, clientHello("mail.example.com")),
		tcpPacket(t, 443, clientHello("mail.example.com")),
		tcpPacket(t, 443, clientHello("cdn.example.net")),
	})
	s := readCapture(t, r, 10)
	if len(s.SNI) != 2 {
		t.Fatalf("server names = %+v", s.SNI)
	}
	if s.SNI[0].Value != "mail.example.com" || s.SNI[0].Count != 2 {
		t.Errorf("top server name = %+v", s.SNI[0])
	}
}

func TestHTTPHostAndCleartextLogin(t *testing.T) {
	req := []byte("POST /login HTTP/1.1\r\nHost: intranet.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=b")
	r := writeCapture(t, []gopacket.Packet{tcpPacket(t, 80, req)})
	s := readCapture(t, r, 10)
	if len(s.HTTPHosts) != 1 || s.HTTPHosts[0].Value != "intranet.example.com" {
		t.Fatalf("http hosts = %+v", s.HTTPHosts)
	}
	if len(s.Cleartext) != 1 || s.Cleartext[0] != "10.0.0.80" {
		t.Errorf("cleartext = %+v", s.Cleartext)
	}
}

func TestTalkersRankedByBytes(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 500)
	r := writeCapture(t, []gopacket.Packet{
		tcpPacket(t, 80, big),
		tcpPacket(t, 80, []byte("small")),
	})
	s := readCapture(t, r, 10)
	if len(s.Talkers) < 2 {
		t.Fatalf("talkers = %+v", s.Talkers)
	}
	// The sender carries the bulk of a one-way flow, so it is the top talker;
	// the receiver is second.
	if s.Talkers[0].Address != "10.0.0.5" || s.Talkers[1].Address != "10.0.0.80" {
		t.Errorf("talker order = %+v", s.Talkers)
	}
	if s.Packets != 2 {
		t.Errorf("packets = %d", s.Packets)
	}
}

func TestClientHelloWithoutSNIIsIgnored(t *testing.T) {
	b := clientHello("example.com")
	// Corrupt the record length so the parser cannot trust the frame.
	b[3], b[4] = 0xff, 0xff
	if got := clientHelloSNI(b); got != "" {
		t.Errorf("got %q from a truncated hello", got)
	}
	if got := clientHelloSNI([]byte("GET / HTTP/1.1\r\n")); got != "" {
		t.Errorf("got %q from plain HTTP", got)
	}
}
