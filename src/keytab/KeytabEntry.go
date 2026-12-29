package keytab

import (
	"fmt"
	"strings"
	"time"
)

// KeytabEntry represents a single entry in a keytab file.
type KeytabEntry struct {
	Size          uint32
	NumComponents uint16
	Realm         CountedOctetString
	Components    []CountedOctetString
	NameType      uint32
	Timestamp     uint32
	Vno8          uint8
	Key           KeyBlock
	Vno           uint32
	// HasVno indicates whether the optional 32-bit key version number (Vno)
	// extension is present in this entry. It controls whether Vno is serialized
	// by ToBytes, so that entries read without the extension round-trip unchanged.
	HasVno bool
	// Internal
	RawBytes     []byte
	RawBytesSize uint32
}

// FromBytes parses a byte array into a KeytabEntry.
//
// Parameters:
//   - data ([]byte): The byte array to parse into a KeytabEntry.
//
// Returns:
//   - error: An error if the parsing fails.
func (k *KeytabEntry) FromBytes(data []byte, version uint16) error {
	order := orderForVersion(version)
	k.RawBytesSize = 0
	k.RawBytes = data

	// Size
	if len(data) < 4 {
		return fmt.Errorf("data too short to read keytab entry size: need 4 bytes, have %d", len(data))
	}
	k.Size = order.Uint32(data[0:4])
	data = data[4:]
	if uint32(len(data)) < k.Size {
		return fmt.Errorf("keytab entry size %d exceeds available data: have %d bytes", k.Size, len(data))
	}
	data = data[:k.Size]
	k.RawBytesSize += 4

	// NumComponents (v1 count includes the realm)
	if len(data) < 2 {
		return fmt.Errorf("data too short to read number of components: need 2 bytes, have %d", len(data))
	}
	rawComponentCount := order.Uint16(data[0:2])
	data = data[2:]
	k.RawBytesSize += 2
	if includesRealmInComponentCount(version) {
		if rawComponentCount < 1 {
			return fmt.Errorf("invalid version 1 component count %d (must include realm)", rawComponentCount)
		}
		k.NumComponents = rawComponentCount - 1
	} else {
		k.NumComponents = rawComponentCount
	}

	// Realm
	k.Realm = CountedOctetString{}
	if err := k.Realm.FromBytes(data, order); err != nil {
		return err
	}
	data = data[k.Realm.RawBytesSize:]
	k.RawBytesSize += k.Realm.RawBytesSize

	// Components
	k.Components = make([]CountedOctetString, 0, k.NumComponents)
	for i := uint16(0); i < k.NumComponents; i++ {
		component := CountedOctetString{}
		if err := component.FromBytes(data, order); err != nil {
			return err
		}
		k.Components = append(k.Components, component)
		data = data[component.RawBytesSize:]
		k.RawBytesSize += component.RawBytesSize
	}

	// NameType (omitted in version 1)
	if hasNameTypeField(version) {
		if len(data) < 4 {
			return fmt.Errorf("data too short to read name type: need 4 bytes, have %d", len(data))
		}
		k.NameType = order.Uint32(data[0:4])
		data = data[4:]
		k.RawBytesSize += 4
	} else {
		k.NameType = 0
	}

	// Timestamp
	if len(data) < 4 {
		return fmt.Errorf("data too short to read timestamp: need 4 bytes, have %d", len(data))
	}
	k.Timestamp = order.Uint32(data[0:4])
	data = data[4:]
	k.RawBytesSize += 4

	// Vno8
	if len(data) < 1 {
		return fmt.Errorf("data too short to read vno8: need 1 byte, have %d", len(data))
	}
	k.Vno8 = data[0]
	data = data[1:]
	k.RawBytesSize += 1

	// Key
	if err := k.Key.FromBytes(data, order); err != nil {
		return err
	}
	data = data[k.Key.RawBytesSize:]
	k.RawBytesSize += k.Key.RawBytesSize

	// Vno
	// The 32-bit key version number is an optional extension: it is present only
	// when at least 4 bytes remain in the entry record. When present it supersedes
	// the 8-bit Vno8 value.
	if len(data) >= 4 {
		k.Vno = order.Uint32(data[0:4])
		k.HasVno = true
		k.RawBytesSize += 4
	} else {
		k.Vno = 0
		k.HasVno = false
	}

	k.RawBytes = k.RawBytes[:k.RawBytesSize]

	return nil
}

// ToBytes converts a KeytabEntry to a byte array.
//
// Returns:
//   - []byte: The byte array representation of the KeytabEntry.
//   - error: An error if the conversion fails.
func (k *KeytabEntry) ToBytes(version uint16) ([]byte, error) {
	order := orderForVersion(version)
	data := make([]byte, 0)

	buffer4 := make([]byte, 4)
	buffer2 := make([]byte, 2)

	// Add the number of components (v1 includes realm in the on-disk count)
	onDiskCount := k.NumComponents
	if includesRealmInComponentCount(version) {
		onDiskCount = k.NumComponents + 1
	}
	order.PutUint16(buffer2, onDiskCount)
	data = append(data, buffer2...)

	// Add the realm
	realmBytes, err := k.Realm.ToBytes(order)
	if err != nil {
		return nil, err
	}
	data = append(data, realmBytes...)

	// Add the components
	for _, component := range k.Components {
		componentBytes, err := component.ToBytes(order)
		if err != nil {
			return nil, err
		}
		data = append(data, componentBytes...)
	}

	// Add the name type (omitted in version 1)
	if hasNameTypeField(version) {
		order.PutUint32(buffer4, k.NameType)
		data = append(data, buffer4...)
	}

	// Add the timestamp
	order.PutUint32(buffer4, k.Timestamp)
	data = append(data, buffer4...)

	// Add the vno8
	data = append(data, k.Vno8)

	// Add the key
	keyBytes, err := k.Key.ToBytes(order)
	if err != nil {
		return nil, err
	}
	data = append(data, keyBytes...)

	// Add the vno only when the optional 32-bit key version number extension is
	// present, so that entries read without it round-trip to the same bytes.
	if k.HasVno {
		order.PutUint32(buffer4, k.Vno)
		data = append(data, buffer4...)
	}

	// At the start of the data, add the size of the entry
	order.PutUint32(buffer4, uint32(len(data)))
	data = append(buffer4, data...)

	return data, nil
}

// UpdateSize updates the size of the KeytabEntry.
//
// Returns:
//   - error: An error if the update fails.
func (k *KeytabEntry) UpdateSize(version uint16) error {
	bytes, err := k.ToBytes(version)
	if err != nil {
		return err
	}

	// We remove the first 4 bytes because they are the size of the entry
	k.Size = uint32(len(bytes) - 4)

	return nil
}

// Describe prints a detailed description of the KeytabEntry struct,
// including its attributes formatted with indentation for clarity.
//
// Parameters:
//   - indent (int): The indentation level for formatting the output. Each level increases
//     the indentation depth, allowing for a hierarchical display of the entry's components.
func (k *KeytabEntry) Describe(indent, id int) {
	indentPrompt := strings.Repeat(" │ ", indent)
	fmt.Printf("%s<KeytabEntry #%d>\n", indentPrompt, id)
	fmt.Printf("%s │ \x1b[93mSize\x1b[0m          : \x1b[96m0x%08x\x1b[0m (\x1b[94m%d\x1b[0m)\n", indentPrompt, k.Size, k.Size)
	fmt.Printf("%s │ \x1b[93mNumComponents\x1b[0m : \x1b[96m0x%04x\x1b[0m (\x1b[94m%d\x1b[0m)\n", indentPrompt, k.NumComponents, k.NumComponents)
	fmt.Printf("%s │ \x1b[93mRealm\x1b[0m         : \x1b[96m%s\x1b[0m\n", indentPrompt, k.Realm.Data)

	fmt.Printf("%s │ \x1b[93mComponents\x1b[0m    : \n", indentPrompt)
	for i, component := range k.Components {
		component.Describe(indent+2, i)
		fmt.Printf("%s │  └─\n", indentPrompt)
	}

	fmt.Printf("%s │ \x1b[93mNameType\x1b[0m      : \x1b[96m0x%08x\x1b[0m (\x1b[94m%d\x1b[0m)\n", indentPrompt, k.NameType, k.NameType)
	fmt.Printf("%s │ \x1b[93mTimestamp\x1b[0m     : \x1b[96m0x%08x\x1b[0m (\x1b[94m%s\x1b[0m)\n", indentPrompt, k.Timestamp, time.Unix(int64(k.Timestamp), 0).Format(time.RFC3339))
	fmt.Printf("%s │ \x1b[93mVno8\x1b[0m          : \x1b[96m0x%02x\x1b[0m (\x1b[94m%d\x1b[0m)\n", indentPrompt, k.Vno8, k.Vno8)
	fmt.Printf("%s │ \x1b[93mKey\x1b[0m           : \n", indentPrompt)
	k.Key.Describe(indent + 2)
	fmt.Printf("%s │ \x1b[93mVno\x1b[0m           : \x1b[96m0x%08x\x1b[0m (\x1b[94m%d\x1b[0m)\n", indentPrompt, k.Vno, k.Vno)
	fmt.Printf("%s └─\n", indentPrompt)
}

// Equal checks if two KeytabEntry structs are equal.
//
// Parameters:
//   - k2 (KeytabEntry): The KeytabEntry to compare to.
//
// Returns:
//   - bool: True if the KeytabEntry structs are equal, false otherwise.
func (k *KeytabEntry) Equal(k2 KeytabEntry) bool {
	return k.Size == k2.Size &&
		k.NumComponents == k2.NumComponents &&
		k.Realm.Equal(k2.Realm) &&
		k.NameType == k2.NameType &&
		k.Timestamp == k2.Timestamp &&
		k.Vno8 == k2.Vno8 &&
		k.Key.Equal(k2.Key) &&
		k.Vno == k2.Vno
}
