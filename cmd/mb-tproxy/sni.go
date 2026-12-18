package main

import "encoding/binary"

// extractTLSSNI parses a TLS ClientHello record and returns the SNI hostname, if present.
func extractTLSSNI(b []byte) string {
	// TLS record header: type(1)=0x16, version(2), length(2)
	if len(b) < 5 || b[0] != 0x16 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	end := 5 + recLen
	if end > len(b) {
		end = len(b)
	}
	// Handshake header: type(1)=0x01 ClientHello, len(3), client_version(2), random(32)
	if end < 44 || b[5] != 0x01 {
		return ""
	}
	pos := 43
	// Session ID
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos+2 > end {
		return ""
	}
	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > end {
		return ""
	}
	// Compression methods
	cmLen := int(b[pos])
	pos += 1 + cmLen
	if pos+2 > end {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		extEnd = end
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(b[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := b[p]
				nameLen := int(binary.BigEndian.Uint16(b[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					return ""
				}
				if nameType == 0x00 {
					return string(b[p : p+nameLen])
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}
