package keytab

import "encoding/binary"

const (
	FileFormatVersion1 uint16 = 0x501
	FileFormatVersion2 uint16 = 0x502
)

// orderForVersion returns the integer byte order for a keytab file format version.
// Version 1 uses native byte order (little-endian on common hosts); version 2 is
// always big-endian. The 2-byte file format version header itself is always
// big-endian.
func orderForVersion(version uint16) binary.ByteOrder {
	if version == FileFormatVersion1 {
		return binary.LittleEndian
	}
	return binary.BigEndian
}

func includesRealmInComponentCount(version uint16) bool {
	return version == FileFormatVersion1
}

func hasNameTypeField(version uint16) bool {
	return version != FileFormatVersion1
}
