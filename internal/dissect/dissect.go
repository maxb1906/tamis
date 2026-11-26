// Package dissect produit la vue « champ par champ » d'un paquet décodé,
// pour la GUI (pédagogie) et le rapport. Seuls les en-têtes et les champs
// de métadonnées sont décrits : aucune charge utile n'est recopiée.
package dissect

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/detect"
)

// Field est un champ décodé.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Layer est une couche décodée.
type Layer struct {
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

func mac(m [6]byte) string { return detect.MACString(m) }

func hexs(v uint64, digits int) string { return fmt.Sprintf("0x%0*x", digits, v) }

// Packet décrit les couches d'une trame. link est un LINKTYPE_*.
func Packet(link int, data []byte) []Layer {
	var f decode.Frame
	err := f.Decode(link, data)
	var out []Layer
	add := func(name string, fields ...Field) { out = append(out, Layer{Name: name, Fields: fields}) }
	F := func(n, v string) Field { return Field{n, v} }

	if f.HasEth {
		e := f.Eth
		l := []Field{F("Destination", mac(e.Dst)), F("Source", mac(e.Src)), F("EtherType", hexs(uint64(e.EtherType), 4))}
		if f.VLAN != 0 {
			l = append(l, F("VLAN (802.1Q)", fmt.Sprint(f.VLAN)))
		}
		add("Ethernet II", l...)
	}
	if f.HasARP {
		a := f.ARP
		op := "request"
		if a.Op == decode.ARPReply {
			op = "reply"
		}
		if a.IsGratuitous() {
			op += " (gratuitous)"
		}
		add("ARP",
			F("Opcode", fmt.Sprintf("%d (%s)", a.Op, op)),
			F("Sender MAC", mac(a.SenderMAC)), F("Sender IP", netip.AddrFrom4(a.SenderIP).String()),
			F("Target MAC", mac(a.TargetMAC)), F("Target IP", netip.AddrFrom4(a.TargetIP).String()))
	}
	switch f.IPVersion {
	case 4:
		ip := f.IPv4
		add("IPv4",
			F("Version / IHL", fmt.Sprintf("4 / %d (%d B)", ip.IHL, int(ip.IHL)*4)),
			F("DSCP/ECN", hexs(uint64(ip.TOS), 2)),
			F("Total Length", fmt.Sprint(ip.Length)),
			F("Identification", hexs(uint64(ip.ID), 4)),
			F("Flags", flags4(ip.Flags)),
			F("Fragment Offset", fmt.Sprint(int(ip.FragOffset)*8)),
			F("TTL", fmt.Sprint(ip.TTL)),
			F("Protocol", protoName(ip.Protocol)),
			F("Checksum", hexs(uint64(ip.Checksum), 4)),
			F("Source", f.Src.String()), F("Destination", f.Dst.String()))
	case 6:
		ip := f.IPv6
		l := []Field{
			F("Traffic Class", hexs(uint64(ip.TrafficClass), 2)),
			F("Flow Label", hexs(uint64(ip.FlowLabel), 5)),
			F("Payload Length", fmt.Sprint(ip.PayloadLength)),
			F("Next Header", protoName(ip.NextHeader)),
			F("Hop Limit", fmt.Sprint(ip.HopLimit)),
			F("Source", f.Src.String()), F("Destination", f.Dst.String()),
		}
		if ip.ExtHeaders > 0 {
			l = append(l, F("Extension headers", fmt.Sprint(ip.ExtHeaders)))
		}
		if ip.HasFragment {
			l = append(l, F("Fragment", fmt.Sprintf("offset %d, M=%v, id %s", int(ip.FragOffset)*8, ip.MoreFragments, hexs(uint64(ip.FragID), 8))))
		}
		l = append(l, F("Upper protocol", protoName(ip.Protocol)))
		add("IPv6", l...)
	}
	if f.HasTCP {
		t := f.TCP
		add("TCP",
			F("Source Port", fmt.Sprint(t.SrcPort)), F("Destination Port", fmt.Sprint(t.DstPort)),
			F("Sequence", fmt.Sprint(t.Seq)), F("Acknowledgment", fmt.Sprint(t.Ack)),
			F("Header Length", fmt.Sprintf("%d B", int(t.DataOffset)*4)),
			F("Flags", tcpFlags(t.Flags)), F("Window", fmt.Sprint(t.Window)),
			F("Payload length", fmt.Sprintf("%d B", len(t.Payload))))
	}
	if f.HasUDP {
		u := f.UDP
		add("UDP",
			F("Source Port", fmt.Sprint(u.SrcPort)), F("Destination Port", fmt.Sprint(u.DstPort)),
			F("Length", fmt.Sprint(u.Length)))
	}
	if f.HasICMPv6 {
		add("ICMPv6", F("Type", fmt.Sprint(f.ICMPv6.Type)), F("Code", fmt.Sprint(f.ICMPv6.Code)),
			F("Checksum", hexs(uint64(f.ICMPv6.Checksum), 4)))
		var n decode.NDP
		if n.Decode(&f.ICMPv6) == nil {
			out = append(out, ndpLayer(&n))
		}
	}
	out = append(out, application(&f)...)
	if err != nil {
		add("!", F("Decode error", errName(err)))
	}
	return out
}

func application(f *decode.Frame) []Layer {
	var out []Layer
	sp, dp := f.SrcPort(), f.DstPort()
	is := func(p uint16) bool { return sp == p || dp == p }
	switch {
	case f.HasUDP && (is(53) || is(5353) || is(5355) || is(137)):
		fam, name := detect.NameDNS, "DNS"
		switch {
		case is(5353):
			fam, name = detect.NameMDNS, "mDNS"
		case is(5355):
			fam, name = detect.NameLLMNR, "LLMNR"
		case is(137):
			fam, name = detect.NameNBNS, "NBT-NS"
		}
		d := new(decode.DNS)
		if d.Decode(f.Payload) == nil {
			out = append(out, dnsLayer(name, fam, d))
		}
	case f.HasTCP && is(53):
		d := new(decode.DNS)
		if d.DecodeTCP(f.Payload) == nil {
			out = append(out, dnsLayer("DNS (TCP)", detect.NameDNS, d))
		}
	case f.HasUDP && (is(546) || is(547)):
		var d decode.DHCPv6
		if d.Decode(f.Payload) == nil {
			l := Layer{Name: "DHCPv6", Fields: []Field{{"Message", fmt.Sprint(d.MsgType)}, {"Transaction", hexs(uint64(d.TransactionID), 6)}}}
			if len(d.ServerID) > 0 {
				l.Fields = append(l.Fields, Field{"Server DUID", fmt.Sprintf("%x", d.ServerID)})
			}
			for i := 0; i < d.NDNS; i++ {
				l.Fields = append(l.Fields, Field{"DNS server", netip.AddrFrom16(d.DNSServers[i]).String()})
			}
			out = append(out, l)
		}
	case f.HasUDP && (is(67) || is(68)):
		var d decode.DHCP
		if d.Decode(f.Payload) == nil {
			l := Layer{Name: "DHCP", Fields: []Field{{"Op", fmt.Sprint(d.Op)}, {"Message type", fmt.Sprint(d.MsgType)}, {"Client MAC", mac(d.ClientHW)}}}
			if len(d.Hostname) > 0 {
				l.Fields = append(l.Fields, Field{"Hostname", detect.SafeName(d.Hostname)})
			}
			out = append(out, l)
		}
	case f.HasUDP && is(1900):
		var s decode.SSDP
		if s.Decode(f.Payload) == nil {
			out = append(out, Layer{Name: "SSDP", Fields: []Field{{"Method", detect.SafeName(s.Method)}, {"Target", detect.SafeName(s.Target)}, {"Server", detect.SafeName(s.Server)}}})
		}
	case f.HasTCP && len(f.Payload) > 0:
		scratch := make([]byte, decode.MaxTLSHandshake)
		hs, rv, st := decode.ExtractHandshake(f.Payload, scratch)
		if st == decode.TLSComplete {
			var h decode.TLSHello
			if h.Decode(hs, rv) == nil {
				out = append(out, tlsLayer(&h))
			}
		}
	}
	return out
}

func dnsLayer(name, fam string, d *decode.DNS) Layer {
	kind := "query"
	if d.QR {
		kind = "response"
	}
	l := Layer{Name: name, Fields: []Field{
		{"Transaction ID", hexs(uint64(d.ID), 4)},
		{"Flags", fmt.Sprintf("%s (QR=%v AA=%v TC=%v RD=%v RA=%v)", hexs(uint64(d.Flags), 4), d.QR, d.AA, d.TC, d.RD, d.RA)},
		{"Type", kind}, {"RCODE", detect.RCodeName(d.RCode)},
		{"Counts", fmt.Sprintf("QD=%d AN=%d NS=%d AR=%d", d.QDCount, d.ANCount, d.NSCount, d.ARCount)},
	}}
	var nb [16]byte
	for i := 0; i < d.NQuestions; i++ {
		q := d.Questions[i]
		n := detect.SafeName(d.Name(q.Name))
		if fam == detect.NameNBNS {
			if dn, sfx, ok := decode.NetBIOSName(d.Name(q.Name), nb[:]); ok {
				n = fmt.Sprintf("%s <%02x>", detect.SafeName(dn), sfx)
			}
		}
		l.Fields = append(l.Fields, Field{"Question", fmt.Sprintf("%s %s class %d", n, detect.DNSTypeName(q.Type), q.Class&0x7fff)})
	}
	for i := 0; i < d.NRecords; i++ {
		r := &d.Records[i]
		sec := [...]string{"", "Answer", "Authority", "Additional"}[r.Section]
		l.Fields = append(l.Fields, Field{sec, fmt.Sprintf("%s TTL %d : %s", detect.SafeName(d.Name(r.Name)), r.TTL, detect.RecordString(fam, d, r))})
	}
	return l
}

func tlsLayer(h *decode.TLSHello) Layer {
	name := "TLS ClientHello"
	if h.Type == decode.TLSServerHello {
		name = "TLS ServerHello"
	}
	l := Layer{Name: name, Fields: []Field{
		{"Record version", fmt.Sprintf("%s (%s)", hexs(uint64(h.RecordVersion), 4), decode.VersionName(h.RecordVersion))},
		{"legacy_version", fmt.Sprintf("%s (%s)", hexs(uint64(h.LegacyVersion), 4), decode.VersionName(h.LegacyVersion))},
	}}
	add := func(n, v string) { l.Fields = append(l.Fields, Field{n, v}) }
	if h.Type == decode.TLSClientHello {
		add("Max version (supported_versions)", decode.VersionName(h.MaxVersion()))
		var cs []string
		for i := 0; i < h.NumCiphers() && i < 40; i++ {
			c := h.Cipher(i)
			n := decode.CipherName(c)
			if n == "" {
				n = hexs(uint64(c), 4)
				if decode.IsGREASE(c) {
					n += " (GREASE)"
				}
			}
			cs = append(cs, n)
		}
		add("Cipher suites", fmt.Sprintf("%d : %s", h.NumCiphers(), strings.Join(cs, ", ")))
		if len(h.SNI) > 0 {
			add("SNI", detect.SafeName(h.SNI))
		}
		if a := h.FirstALPN(); len(a) > 0 {
			add("ALPN", detect.SafeName(a))
		}
		var buf [decode.JA4Len]byte
		add("JA4", string(h.JA4(buf[:0], false)))
		var j3 [32]byte
		add("JA3", string(h.JA3(j3[:0])))
		if h.HasECH {
			add("ECH", "✓")
		}
	} else {
		add("Negotiated version", decode.VersionName(h.NegotiatedVersion()))
		n := decode.CipherName(h.CipherSuite)
		if n == "" {
			n = hexs(uint64(h.CipherSuite), 4)
		}
		add("Cipher suite", n)
		if a := h.FirstALPN(); len(a) > 0 {
			add("ALPN", detect.SafeName(a))
		}
	}
	var ext []string
	for i := 0; i < h.NExt; i++ {
		ext = append(ext, fmt.Sprint(h.ExtTypes[i]))
	}
	add("Extensions", strings.Join(ext, ", "))
	return l
}

func ndpLayer(n *decode.NDP) Layer {
	names := map[uint8]string{133: "Router Solicitation", 134: "Router Advertisement", 135: "Neighbor Solicitation", 136: "Neighbor Advertisement", 137: "Redirect"}
	l := Layer{Name: "NDP " + names[n.Type]}
	add := func(k, v string) { l.Fields = append(l.Fields, Field{k, v}) }
	if n.Type == decode.ICMPv6RouterAdvertisement {
		add("Router lifetime", fmt.Sprintf("%d s", n.RouterLifetime))
		add("Flags", fmt.Sprintf("M=%v O=%v prf=%d", n.Managed, n.Other, n.Preference))
		for i := 0; i < n.NPrefixes; i++ {
			p := n.Prefixes[i]
			add("Prefix", netip.PrefixFrom(netip.AddrFrom16(p.Prefix), int(p.Length)).String())
		}
		if n.HasRDNSS {
			add("RDNSS", netip.AddrFrom16(n.RDNSS).String())
		}
	}
	if n.Type == decode.ICMPv6NeighborSolicitation || n.Type == decode.ICMPv6NeighborAdvertisment {
		add("Target", netip.AddrFrom16(n.Target).String())
	}
	if n.HasSourceLL {
		add("Source link-layer", mac(n.SourceLL))
	}
	if n.HasTargetLL {
		add("Target link-layer", mac(n.TargetLL))
	}
	return l
}

func flags4(f uint8) string {
	var s []string
	if f&0x2 != 0 {
		s = append(s, "DF")
	}
	if f&0x1 != 0 {
		s = append(s, "MF")
	}
	if len(s) == 0 {
		return "—"
	}
	return strings.Join(s, ", ")
}

func tcpFlags(f uint16) string {
	names := []struct {
		bit uint16
		n   string
	}{{0x02, "SYN"}, {0x10, "ACK"}, {0x08, "PSH"}, {0x01, "FIN"}, {0x04, "RST"}, {0x20, "URG"}, {0x40, "ECE"}, {0x80, "CWR"}}
	var s []string
	for _, x := range names {
		if f&x.bit != 0 {
			s = append(s, x.n)
		}
	}
	return strings.Join(s, ", ")
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "1 (ICMP)"
	case 6:
		return "6 (TCP)"
	case 17:
		return "17 (UDP)"
	case 58:
		return "58 (ICMPv6)"
	case 0:
		return "0 (Hop-by-Hop)"
	case 44:
		return "44 (Fragment)"
	case 60:
		return "60 (Destination Options)"
	}
	return fmt.Sprint(p)
}

func errName(err error) string {
	switch err {
	case decode.ErrTruncated:
		return "truncated"
	case decode.ErrMalformed:
		return "malformed"
	case decode.ErrUnsupported:
		return "unsupported"
	}
	return "error"
}
