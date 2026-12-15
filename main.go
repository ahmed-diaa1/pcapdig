// pcapdig turns a packet capture into the first page of a triage note.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"

	"github.com/ahmed-diaa1/pcapdig/analysis"
)

func main() {
	var (
		file    = flag.String("f", "", "capture file to read (pcap or pcapng); standard input when empty")
		jsonOut = flag.Bool("json", false, "print the report as JSON")
		top     = flag.Int("top", 10, "how many entries to keep in each list")
	)
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "usage: pcapdig -f capture.pcap\n\n")
		fmt.Fprintf(out, "Summarises a capture: who moved the most traffic, which names were looked up,\n")
		fmt.Fprintf(out, "which TLS server names and HTTP hosts were asked for, and where a password\n")
		fmt.Fprintf(out, "went over plain HTTP. Reads standard input when -f is not given.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	var in *os.File
	if *file == "" {
		in = os.Stdin
	} else {
		f, err := os.Open(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pcapdig: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		in = f
	}

	src, err := openCapture(in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pcapdig: %v\n", err)
		os.Exit(1)
	}
	summary := summarise(src, *top)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			fmt.Fprintf(os.Stderr, "pcapdig: %v\n", err)
			os.Exit(1)
		}
		return
	}
	printText(summary)
}

// openCapture picks the reader from the file magic. Peeking works on a pipe as
// well as a file, which is what "tcpdump -w - | pcapdig" needs, and it avoids
// reading the whole capture into memory just to find out what it is.
func openCapture(in io.Reader) (*gopacket.PacketSource, error) {
	buffered := bufio.NewReaderSize(in, 1<<16)
	magic, err := buffered.Peek(4)
	if err != nil {
		return nil, err
	}
	if magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a {
		ng, err := pcapgo.NewNgReader(buffered, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, fmt.Errorf("reading pcapng: %w", err)
		}
		return gopacket.NewPacketSource(ng, ng.LinkType()), nil
	}
	reader, err := pcapgo.NewReader(buffered)
	if err != nil {
		return nil, fmt.Errorf("%w (expected a pcap or pcapng file)", err)
	}
	return gopacket.NewPacketSource(reader, reader.LinkType()), nil
}

// summarise reads every packet in the capture into one report.
func summarise(src *gopacket.PacketSource, top int) analysis.Summary {
	acc := analysis.New()
	src.NoCopy = true
	for p := range src.Packets() {
		acc.AddPacket(p)
	}
	return acc.Finish(top)
}

func printText(s analysis.Summary) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "packets\t%d\n", s.Packets)
	fmt.Fprintf(tw, "bytes\t%d\n", s.Bytes)
	if !s.First.IsZero() {
		fmt.Fprintf(tw, "window\t%s to %s\n", s.First.Format("2006-01-02 15:04:05"), s.Last.Format("2006-01-02 15:04:05"))
	}
	if s.Undecoded > 0 {
		fmt.Fprintf(tw, "not IP\t%d\n", s.Undecoded)
	}
	tw.Flush()

	section := func(title string, rows []analysis.Counter) {
		if len(rows) == 0 {
			return
		}
		fmt.Printf("\n%s\n", title)
		for _, r := range rows {
			fmt.Printf("  %-45s %d\n", r.Value, r.Count)
		}
	}

	if len(s.Talkers) > 0 {
		fmt.Printf("\nTop talkers\n")
		for _, t := range s.Talkers {
			fmt.Printf("  %-45s %10d bytes  %d packets\n", t.Address, t.Bytes, t.Packets)
		}
	}
	section("DNS queries", s.DNSQueries)
	section("DNS names that do not exist", s.NXDomain)
	section("TLS server names", s.SNI)
	section("HTTP hosts", s.HTTPHosts)
	section("Service ports", s.Services)
	if len(s.Cleartext) > 0 {
		fmt.Printf("\nCredentials over plain HTTP, look here first\n")
		for _, c := range s.Cleartext {
			fmt.Printf("  %s\n", strings.TrimSpace(c))
		}
	}
}
