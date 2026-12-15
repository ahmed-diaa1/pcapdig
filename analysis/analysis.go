// Package analysis turns a packet capture into the handful of facts someone
// needs in the first five minutes: who talked to whom, what was looked up, what
// was asked for by name, and what was said in the clear.
package analysis

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Counter is one name or port and how often it appeared.
type Counter struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// Talker is one address and the volume it moved.
type Talker struct {
	Address string `json:"address"`
	Bytes   int64  `json:"bytes"`
	Packets int    `json:"packets"`
	Sent    int64  `json:"sent_bytes"`
	Recv    int64  `json:"received_bytes"`
}

// Summary is the report.
type Summary struct {
	Packets    int       `json:"packets"`
	Bytes      int64     `json:"bytes"`
	First      time.Time `json:"first_packet"`
	Last       time.Time `json:"last_packet"`
	Talkers    []Talker  `json:"top_talkers"`
	DNSQueries []Counter `json:"dns_queries"`
	NXDomain   []Counter `json:"dns_nxdomain"`
	SNI        []Counter `json:"tls_server_names"`
	HTTPHosts  []Counter `json:"http_hosts"`
	Services   []Counter `json:"service_ports"`
	Cleartext  []string  `json:"cleartext_credentials,omitempty"`
	Undecoded  int       `json:"undecoded_packets"`
}

type accumulator struct {
	s       Summary
	talkers map[string]*Talker
	dns     map[string]int
	nx      map[string]int
	sni     map[string]int
	http    map[string]int
	ports   map[string]int
	clear   map[string]struct{}
}

// New returns an empty accumulator.
func New() *accumulator {
	return &accumulator{
		talkers: map[string]*Talker{},
		dns:     map[string]int{},
		nx:      map[string]int{},
		sni:     map[string]int{},
		http:    map[string]int{},
		ports:   map[string]int{},
		clear:   map[string]struct{}{},
	}
}

// AddPacket folds one decoded packet into the report.
func (a *accumulator) AddPacket(p gopacket.Packet) {
	meta := p.Metadata()
	a.s.Packets++
	a.s.Bytes += int64(len(p.Data()))
	if a.s.First.IsZero() || meta.Timestamp.Before(a.s.First) {
		a.s.First = meta.Timestamp
	}
	if meta.Timestamp.After(a.s.Last) {
		a.s.Last = meta.Timestamp
	}

	var src, dst string
	if ip4, ok := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		src, dst = ip4.SrcIP.String(), ip4.DstIP.String()
	} else if ip6, ok := p.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		src, dst = ip6.SrcIP.String(), ip6.DstIP.String()
	} else {
		a.s.Undecoded++
		return
	}
	n := int64(len(p.Data()))
	a.talker(src).Sent += n
	a.talker(src).Packets++
	a.talker(dst).Recv += n
	a.talker(dst).Packets++

	if udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
		a.ports[fmt.Sprint(servicePort(uint16(udp.SrcPort), uint16(udp.DstPort)))]++
		if dns, ok := p.Layer(layers.LayerTypeDNS).(*layers.DNS); ok {
			a.addDNS(dns)
		}
	}
	if tcp, ok := p.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
		a.ports[fmt.Sprint(servicePort(uint16(tcp.SrcPort), uint16(tcp.DstPort)))]++
		payload := tcp.Payload
		if len(payload) == 0 {
			if app := p.ApplicationLayer(); app != nil {
				payload = app.Payload()
			}
		}
		if len(payload) > 0 {
			if name := clientHelloSNI(payload); name != "" {
				a.sni[name]++
			} else if host := httpHost(payload); host != "" {
				a.http[host]++
				if looksLikeCredentials(payload) {
					a.clear[dst] = struct{}{}
				}
			}
		}
	}
}

// servicePort picks the well-known side of a conversation. Counting the
// destination port only would list the client's ephemeral port every time a
// server replies, which is noise in a triage report.
func servicePort(src, dst uint16) uint16 {
	if dst < src {
		return dst
	}
	return src
}

func (a *accumulator) talker(addr string) *Talker {
	t := a.talkers[addr]
	if t == nil {
		t = &Talker{Address: addr}
		a.talkers[addr] = t
	}
	return t
}

func (a *accumulator) addDNS(d *layers.DNS) {
	if len(d.Questions) == 0 {
		return
	}
	name := strings.ToLower(strings.TrimSuffix(string(d.Questions[0].Name), "."))
	if name == "" {
		return
	}
	if d.QR {
		if d.ResponseCode == layers.DNSResponseCodeNXDomain {
			a.nx[name]++
		}
		return
	}
	a.dns[name]++
}

// Finish sorts everything and keeps the top n of each list.
func (a *accumulator) Finish(top int) Summary {
	if top <= 0 {
		top = 10
	}
	for _, t := range a.talkers {
		t.Bytes = t.Sent + t.Recv
		a.s.Talkers = append(a.s.Talkers, *t)
	}
	sort.Slice(a.s.Talkers, func(i, j int) bool {
		if a.s.Talkers[i].Bytes != a.s.Talkers[j].Bytes {
			return a.s.Talkers[i].Bytes > a.s.Talkers[j].Bytes
		}
		return a.s.Talkers[i].Address < a.s.Talkers[j].Address
	})
	if len(a.s.Talkers) > top {
		a.s.Talkers = a.s.Talkers[:top]
	}

	a.s.DNSQueries = topCounters(a.dns, top)
	a.s.NXDomain = topCounters(a.nx, top)
	a.s.SNI = topCounters(a.sni, top)
	a.s.HTTPHosts = topCounters(a.http, top)
	a.s.Services = topCounters(a.ports, top)
	for c := range a.clear {
		a.s.Cleartext = append(a.s.Cleartext, c)
	}
	sort.Strings(a.s.Cleartext)
	return a.s
}

func topCounters(m map[string]int, top int) []Counter {
	out := make([]Counter, 0, len(m))
	for k, v := range m {
		out = append(out, Counter{Value: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > top {
		out = out[:top]
	}
	return out
}

// clientHelloSNI pulls the server name out of a TLS ClientHello. The layout is
// fixed by RFC 8446 and the field we want is the first entry of the
// server_name extension, so a hand-written parser is shorter than the decoder.
func clientHelloSNI(b []byte) string {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(b[3:5]))
	if len(b) < 5+recordLen || recordLen < 4 {
		return ""
	}
	h := b[5 : 5+recordLen]
	if h[0] != 0x01 { // handshake type: client hello
		return ""
	}
	body := h[4:]
	if len(body) < 34 {
		return ""
	}
	i := 34 // version + random
	if i >= len(body) {
		return ""
	}
	sidLen := int(body[i])
	i += 1 + sidLen
	if i+2 > len(body) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(body[i:]))
	i += 2 + csLen
	if i >= len(body) {
		return ""
	}
	compLen := int(body[i])
	i += 1 + compLen
	if i+2 > len(body) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(body[i:]))
	i += 2
	end := i + extLen
	if end > len(body) {
		end = len(body)
	}
	for i+4 <= end {
		etype := binary.BigEndian.Uint16(body[i:])
		elen := int(binary.BigEndian.Uint16(body[i+2:]))
		i += 4
		if i+elen > end {
			return ""
		}
		if etype == 0x0000 { // server_name
			data := body[i : i+elen]
			if len(data) < 5 {
				return ""
			}
			nameLen := int(binary.BigEndian.Uint16(data[3:5]))
			if 5+nameLen > len(data) {
				return ""
			}
			return strings.ToLower(string(data[5 : 5+nameLen]))
		}
		i += elen
	}
	return ""
}

// httpHost returns the Host header of a plaintext HTTP request.
func httpHost(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	head := string(b)
	if !strings.HasPrefix(head, "GET ") && !strings.HasPrefix(head, "POST ") &&
		!strings.HasPrefix(head, "HEAD ") && !strings.HasPrefix(head, "PUT ") {
		return ""
	}
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head = head[:i]
	}
	for _, line := range strings.Split(head, "\r\n") {
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			return strings.ToLower(strings.TrimSpace(line[5:]))
		}
	}
	return ""
}

// looksLikeCredentials is deliberately crude: it looks for a form post or a
// basic auth header, which is all a triage report needs to say "look here".
func looksLikeCredentials(b []byte) bool {
	raw := string(b)
	head := raw
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head = head[:i]
	}
	if strings.Contains(strings.ToLower(head), "authorization: basic ") {
		return true
	}
	// A form post keeps its fields in the body, not the headers, so the body
	// has to be looked at separately.
	return strings.HasPrefix(raw, "POST ") && strings.Contains(strings.ToLower(raw), "password=")
}
