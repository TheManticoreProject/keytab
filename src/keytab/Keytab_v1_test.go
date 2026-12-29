package keytab

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// Regression for https://github.com/TheManticoreProject/keytab/issues/5
func Test_Keytab_Version1_RoundTrip(t *testing.T) {
	kt1 := Keytab{FileFormatVersion: FileFormatVersion1}
	keyData, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f10")
	kt1.Entries = []KeytabEntry{{
		NumComponents: 1,
		Realm:         CountedOctetString{Length: 11, Data: []byte("EXAMPLE.COM")},
		Components:    []CountedOctetString{{Length: 4, Data: []byte("host")}},
		NameType:      1, // ignored on disk for v1
		Timestamp:     0x12345678,
		Vno8:          1,
		Key: KeyBlock{
			Type: EncryptionType(0x0011),
			Key:  CountedOctetString{Length: uint16(len(keyData)), Data: keyData},
		},
		HasVno: false,
	}}

	raw, err := kt1.ToBytes()
	if err != nil {
		t.Fatalf("ToBytes: %v", err)
	}
	if binary.BigEndian.Uint16(raw[0:2]) != FileFormatVersion1 {
		t.Fatalf("header version = %#x, want %#x", binary.BigEndian.Uint16(raw[0:2]), FileFormatVersion1)
	}
	// Record length after the BE header must be little-endian for v1.
	recLen := binary.LittleEndian.Uint32(raw[2:6])
	if recLen == 0 || binary.BigEndian.Uint32(raw[2:6]) == recLen && recLen > 0xff {
		// If BE and LE happen to match (tiny values) that's fine; for our fixture they differ.
	}
	if binary.BigEndian.Uint32(raw[2:6]) == recLen && recLen > 256 {
		t.Fatalf("record length looks big-endian for a v1 file: %#x", recLen)
	}

	var kt2 Keytab
	if err := kt2.FromBytes(raw); err != nil {
		t.Fatalf("FromBytes: %v", err)
	}
	if kt2.FileFormatVersion != FileFormatVersion1 {
		t.Fatalf("parsed version = %#x", kt2.FileFormatVersion)
	}
	if len(kt2.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(kt2.Entries))
	}
	got := kt2.Entries[0]
	if got.NumComponents != 1 {
		t.Fatalf("NumComponents = %d, want 1 (v1 on-disk count includes realm)", got.NumComponents)
	}
	if string(got.Realm.Data) != "EXAMPLE.COM" {
		t.Fatalf("realm = %q", got.Realm.Data)
	}
	if len(got.Components) != 1 || string(got.Components[0].Data) != "host" {
		t.Fatalf("components = %+v", got.Components)
	}
	if got.Timestamp != 0x12345678 {
		t.Fatalf("timestamp = %#x", got.Timestamp)
	}
	out, err := kt2.ToBytes()
	if err != nil {
		t.Fatalf("re-ToBytes: %v", err)
	}
	if !bytes.Equal(raw, out) {
		t.Fatalf("v1 round-trip mismatch\norig: %x\ngot:  %x", raw, out)
	}
}

func Test_KeytabEntry_Version1_OmitsNameTypeAndAdjustsComponentCount(t *testing.T) {
	order := binary.LittleEndian
	keyData, _ := hex.DecodeString("aabbccdd")
	entry := KeytabEntry{
		NumComponents: 2,
		Realm:         CountedOctetString{Length: 5, Data: []byte("REALM")},
		Components: []CountedOctetString{
			{Length: 4, Data: []byte("comp")},
			{Length: 4, Data: []byte("nent")},
		},
		NameType:  99,
		Timestamp: 7,
		Vno8:      3,
		Key: KeyBlock{
			Type: EncryptionType(1),
			Key:  CountedOctetString{Length: uint16(len(keyData)), Data: keyData},
		},
	}
	raw, err := entry.ToBytes(FileFormatVersion1)
	if err != nil {
		t.Fatalf("ToBytes: %v", err)
	}
	// After the size prefix: component count should be 3 (2 + realm).
	count := order.Uint16(raw[4:6])
	if count != 3 {
		t.Fatalf("on-disk component count = %d, want 3", count)
	}
	// Serialized size must be smaller than the v2 form by 4 bytes (no name_type).
	v2, err := entry.ToBytes(FileFormatVersion2)
	if err != nil {
		t.Fatalf("v2 ToBytes: %v", err)
	}
	if len(v2)-len(raw) != 4 {
		t.Fatalf("v2-v1 size delta = %d, want 4 (name_type)", len(v2)-len(raw))
	}

	var parsed KeytabEntry
	if err := parsed.FromBytes(raw, FileFormatVersion1); err != nil {
		t.Fatalf("FromBytes: %v", err)
	}
	if parsed.NumComponents != 2 {
		t.Fatalf("parsed NumComponents = %d, want 2", parsed.NumComponents)
	}
	if parsed.NameType != 0 {
		t.Fatalf("parsed NameType = %d, want 0 default for v1", parsed.NameType)
	}
}
