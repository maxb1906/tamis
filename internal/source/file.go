package source

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"sync/atomic"
	"time"
)

// Formats de fichier reconnus.
const (
	magicPcapUS    = 0xa1b2c3d4
	magicPcapNS    = 0xa1b23c4d
	pcapngSHB      = 0x0a0d0d0a
	pcapngIDB      = 0x00000001
	pcapngSPB      = 0x00000003
	pcapngEPB      = 0x00000006
	pcapngByteOrd  = 0x1a2b3c4d
	maxBlockLength = 16 << 20
)

var errFormat = errors.New("format de capture non reconnu (pcap ou pcapng attendu)")

// FileSource rejoue un fichier pcap ou pcapng. Elle sert de source de test
// pour tout le pipeline sur la devbox Linux.
type FileSource struct {
	path     string
	f        io.ReadCloser
	r        *bufio.Reader
	ng       bool
	order    binary.ByteOrder
	received atomic.Uint64

	// pcap
	link LinkType
	nano bool

	// pcapng : une entrée par interface déclarée dans la section courante
	ifaces []ngIface
	block  []byte
}

type ngIface struct {
	link LinkType
	res  uint64 // unités par seconde
}

// OpenFile ouvre un fichier de capture.
func OpenFile(path string) (*FileSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	s, err := NewReader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s : %w", path, err)
	}
	s.path = path
	return s, nil
}

// NewReader lit une capture depuis r (fermé par Close s'il implémente io.Closer).
func NewReader(r io.Reader) (*FileSource, error) {
	s := &FileSource{r: bufio.NewReaderSize(r, 256<<10), block: make([]byte, 0, 64<<10)}
	if c, ok := r.(io.ReadCloser); ok {
		s.f = c
	}
	head, err := s.r.Peek(4)
	if err != nil {
		return nil, errFormat
	}
	le := binary.LittleEndian.Uint32(head)
	be := binary.BigEndian.Uint32(head)
	switch {
	case le == pcapngSHB:
		s.ng = true
		return s, nil // le SHB est lu par le premier ReadPacket
	case le == magicPcapUS || le == magicPcapNS:
		s.order = binary.LittleEndian
		s.nano = le == magicPcapNS
	case be == magicPcapUS || be == magicPcapNS:
		s.order = binary.BigEndian
		s.nano = be == magicPcapNS
	default:
		return nil, errFormat
	}
	var gh [24]byte
	if _, err := io.ReadFull(s.r, gh[:]); err != nil {
		return nil, errFormat
	}
	s.link = LinkType(s.order.Uint32(gh[20:24]) & 0xffff)
	return s, nil
}

// Info implémente Source.
func (s *FileSource) Info() Info {
	return Info{Backend: "file", Interface: s.path, Layer2: true}
}

// Stats implémente Source.
func (s *FileSource) Stats() Stats { return Stats{Received: s.received.Load()} }

// Close implémente Source.
func (s *FileSource) Close() error {
	if s.f != nil {
		return s.f.Close()
	}
	return nil
}

// ReadPacket implémente Source.
func (s *FileSource) ReadPacket(p *Packet) error {
	if s.ng {
		return s.readNG(p)
	}
	var h [16]byte
	if _, err := io.ReadFull(s.r, h[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			return io.EOF
		}
		return err
	}
	sec := s.order.Uint32(h[0:4])
	frac := s.order.Uint32(h[4:8])
	incl := s.order.Uint32(h[8:12])
	orig := s.order.Uint32(h[12:16])
	if incl > maxBlockLength {
		return fmt.Errorf("pcap : enregistrement de %d octets, fichier corrompu", incl)
	}
	if p.Buf == nil {
		p.Buf = make([]byte, MaxSnap)
	}
	n := int(incl)
	if n > len(p.Buf) {
		// trame plus grande que MaxSnap : on tronque et on saute le reste
		if _, err := io.ReadFull(s.r, p.Buf); err != nil {
			return io.EOF
		}
		if _, err := s.r.Discard(n - len(p.Buf)); err != nil {
			return io.EOF
		}
		n = len(p.Buf)
	} else if _, err := io.ReadFull(s.r, p.Buf[:n]); err != nil {
		return io.EOF
	}
	ns := int64(frac)
	if !s.nano {
		ns *= 1000
	}
	p.Time = time.Unix(int64(sec), ns)
	p.Link = s.link
	p.Data = p.Buf[:n]
	p.Length = int(orig)
	if p.Length < n {
		p.Length = n
	}
	s.received.Add(1)
	return nil
}

func (s *FileSource) readNG(p *Packet) error {
	for {
		btype, body, err := s.nextBlock()
		if err != nil {
			return err
		}
		switch btype {
		case pcapngSHB:
			s.ifaces = s.ifaces[:0]
		case pcapngIDB:
			if len(body) < 8 {
				return errors.New("pcapng : IDB tronqué")
			}
			ifc := ngIface{link: LinkType(s.order.Uint16(body[0:2])), res: 1_000_000}
			parseIDBOptions(body[8:], s.order, &ifc)
			s.ifaces = append(s.ifaces, ifc)
		case pcapngEPB:
			if len(body) < 20 {
				return errors.New("pcapng : EPB tronqué")
			}
			id := s.order.Uint32(body[0:4])
			if int(id) >= len(s.ifaces) {
				return fmt.Errorf("pcapng : interface %d inconnue", id)
			}
			ifc := s.ifaces[id]
			ts := uint64(s.order.Uint32(body[4:8]))<<32 | uint64(s.order.Uint32(body[8:12]))
			capLen := s.order.Uint32(body[12:16])
			origLen := s.order.Uint32(body[16:20])
			data := body[20:]
			if uint64(capLen) > uint64(len(data)) {
				return errors.New("pcapng : EPB incohérent")
			}
			p.Fill(tsToTime(ts, ifc.res), ifc.link, int(origLen), data[:capLen])
			s.received.Add(1)
			return nil
		case pcapngSPB:
			if len(body) < 4 || len(s.ifaces) == 0 {
				continue
			}
			origLen := s.order.Uint32(body[0:4])
			data := body[4:]
			if uint64(origLen) < uint64(len(data)) {
				data = data[:origLen]
			}
			p.Fill(time.Time{}, s.ifaces[0].link, int(origLen), data)
			s.received.Add(1)
			return nil
		}
	}
}

// nextBlock lit un bloc pcapng et renvoie son type et son corps (sans
// en-tête ni longueur finale). Le corps est valide jusqu'au bloc suivant.
func (s *FileSource) nextBlock() (uint32, []byte, error) {
	var h [8]byte
	if _, err := io.ReadFull(s.r, h[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			return 0, nil, io.EOF
		}
		return 0, nil, err
	}
	if binary.LittleEndian.Uint32(h[0:4]) == pcapngSHB {
		// l'ordre des octets est donné par le magic qui suit la longueur
		bom, err := s.r.Peek(4)
		if err != nil {
			return 0, nil, io.EOF
		}
		switch {
		case binary.LittleEndian.Uint32(bom) == pcapngByteOrd:
			s.order = binary.LittleEndian
		case binary.BigEndian.Uint32(bom) == pcapngByteOrd:
			s.order = binary.BigEndian
		default:
			return 0, nil, errors.New("pcapng : byte-order magic invalide")
		}
	}
	if s.order == nil {
		return 0, nil, errFormat
	}
	btype := s.order.Uint32(h[0:4])
	blen := s.order.Uint32(h[4:8])
	if blen < 12 || blen > maxBlockLength || blen%4 != 0 {
		return 0, nil, fmt.Errorf("pcapng : longueur de bloc invalide (%d)", blen)
	}
	need := int(blen) - 8
	if cap(s.block) < need {
		s.block = make([]byte, need)
	}
	buf := s.block[:need]
	if _, err := io.ReadFull(s.r, buf); err != nil {
		return 0, nil, io.EOF
	}
	if s.order.Uint32(buf[need-4:]) != blen {
		return 0, nil, errors.New("pcapng : longueur finale de bloc incohérente")
	}
	return btype, buf[:need-4], nil
}

func parseIDBOptions(opts []byte, order binary.ByteOrder, ifc *ngIface) {
	for len(opts) >= 4 {
		code := order.Uint16(opts[0:2])
		l := int(order.Uint16(opts[2:4]))
		opts = opts[4:]
		if code == 0 || l > len(opts) {
			return
		}
		if code == 9 && l >= 1 { // if_tsresol
			v := opts[0]
			var res uint64 = 1
			if v&0x80 != 0 {
				exp := v & 0x7f
				if exp > 63 {
					exp = 63
				}
				res = 1 << exp
			} else {
				exp := v
				if exp > 19 {
					exp = 19
				}
				for i := uint8(0); i < exp; i++ {
					res *= 10
				}
			}
			ifc.res = res
		}
		pad := (l + 3) &^ 3
		if pad > len(opts) {
			return
		}
		opts = opts[pad:]
	}
}

func tsToTime(ts, res uint64) time.Time {
	if res == 0 {
		res = 1_000_000
	}
	sec := ts / res
	hi, lo := bits.Mul64(ts%res, 1_000_000_000)
	ns, _ := bits.Div64(hi, lo, res) // hi < res car ts%res < res
	return time.Unix(int64(sec), int64(ns))
}
