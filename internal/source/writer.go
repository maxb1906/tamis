package source

import (
	"bufio"
	"encoding/binary"
	"io"
	"time"
)

// PcapngWriter écrit des trames au format pcapng (une interface par type de
// lien rencontré). Il sert au pcapng « de preuve » des alertes et au
// générateur de captures de test.
type PcapngWriter struct {
	w      *bufio.Writer
	c      io.Closer
	ifaces map[LinkType]uint32
	buf    []byte
	err    error
}

// NewPcapngWriter écrit l'en-tête de section et renvoie l'écrivain.
func NewPcapngWriter(w io.Writer, application string) (*PcapngWriter, error) {
	pw := &PcapngWriter{w: bufio.NewWriterSize(w, 64<<10), ifaces: map[LinkType]uint32{}}
	if c, ok := w.(io.Closer); ok {
		pw.c = c
	}
	// SHB : magic d'ordre, version 1.0, longueur de section inconnue (-1)
	body := make([]byte, 0, 64)
	body = binary.LittleEndian.AppendUint32(body, pcapngByteOrd)
	body = binary.LittleEndian.AppendUint16(body, 1)
	body = binary.LittleEndian.AppendUint16(body, 0)
	body = binary.LittleEndian.AppendUint64(body, ^uint64(0))
	body = appendOption(body, 4, []byte(application)) // shb_userappl
	body = appendOption(body, 0, nil)
	pw.writeBlock(pcapngSHB, body)
	return pw, pw.err
}

func appendOption(b []byte, code uint16, val []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, code)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(val)))
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func (pw *PcapngWriter) writeBlock(btype uint32, body []byte) {
	if pw.err != nil {
		return
	}
	total := uint32(12 + len(body))
	var h [8]byte
	binary.LittleEndian.PutUint32(h[0:4], btype)
	binary.LittleEndian.PutUint32(h[4:8], total)
	if _, pw.err = pw.w.Write(h[:]); pw.err != nil {
		return
	}
	if _, pw.err = pw.w.Write(body); pw.err != nil {
		return
	}
	_, pw.err = pw.w.Write(h[4:8])
}

func (pw *PcapngWriter) iface(link LinkType) uint32 {
	if id, ok := pw.ifaces[link]; ok {
		return id
	}
	id := uint32(len(pw.ifaces))
	pw.ifaces[link] = id
	body := make([]byte, 0, 32)
	body = binary.LittleEndian.AppendUint16(body, uint16(link))
	body = binary.LittleEndian.AppendUint16(body, 0)
	body = binary.LittleEndian.AppendUint32(body, 0) // snaplen illimité
	body = appendOption(body, 9, []byte{9})          // if_tsresol = 10^-9
	body = appendOption(body, 0, nil)
	pw.writeBlock(pcapngIDB, body)
	return id
}

// WritePacket ajoute une trame (Enhanced Packet Block). comment est
// facultatif (option opt_comment, visible dans Wireshark).
func (pw *PcapngWriter) WritePacket(t time.Time, link LinkType, origLen int, data []byte, comment string) error {
	id := pw.iface(link)
	ts := uint64(t.UnixNano())
	if t.IsZero() {
		ts = 0
	}
	b := pw.buf[:0]
	b = binary.LittleEndian.AppendUint32(b, id)
	b = binary.LittleEndian.AppendUint32(b, uint32(ts>>32))
	b = binary.LittleEndian.AppendUint32(b, uint32(ts))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	if origLen < len(data) {
		origLen = len(data)
	}
	b = binary.LittleEndian.AppendUint32(b, uint32(origLen))
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	if comment != "" {
		if len(comment) > 60000 {
			comment = comment[:60000]
		}
		b = appendOption(b, 1, []byte(comment))
		b = appendOption(b, 0, nil)
	}
	pw.buf = b
	pw.writeBlock(pcapngEPB, b)
	return pw.err
}

// Flush vide le tampon d'écriture.
func (pw *PcapngWriter) Flush() error {
	if pw.err != nil {
		return pw.err
	}
	return pw.w.Flush()
}

// Close vide le tampon et ferme la destination si possible.
func (pw *PcapngWriter) Close() error {
	err := pw.Flush()
	if pw.c != nil {
		if cerr := pw.c.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// PcapWriter écrit au format pcap classique (microsecondes), utile pour
// les outils qui ne lisent pas pcapng.
type PcapWriter struct {
	w    *bufio.Writer
	c    io.Closer
	link LinkType
}

// NewPcapWriter écrit l'en-tête global.
func NewPcapWriter(w io.Writer, link LinkType) (*PcapWriter, error) {
	pw := &PcapWriter{w: bufio.NewWriter(w), link: link}
	if c, ok := w.(io.Closer); ok {
		pw.c = c
	}
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], magicPcapUS)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], MaxSnap)
	binary.LittleEndian.PutUint32(gh[20:24], uint32(link))
	_, err := pw.w.Write(gh[:])
	return pw, err
}

// WritePacket ajoute un enregistrement.
func (pw *PcapWriter) WritePacket(t time.Time, data []byte) error {
	var h [16]byte
	binary.LittleEndian.PutUint32(h[0:4], uint32(t.Unix()))
	binary.LittleEndian.PutUint32(h[4:8], uint32(t.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(h[8:12], uint32(len(data)))
	binary.LittleEndian.PutUint32(h[12:16], uint32(len(data)))
	if _, err := pw.w.Write(h[:]); err != nil {
		return err
	}
	_, err := pw.w.Write(data)
	return err
}

// Close vide et ferme.
func (pw *PcapWriter) Close() error {
	err := pw.w.Flush()
	if pw.c != nil {
		if cerr := pw.c.Close(); err == nil {
			err = cerr
		}
	}
	return err
}
