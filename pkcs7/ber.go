package pkcs7

import (
	"bytes"
	"errors"
)

// maxBERNestingDepth bounds the constructed-element nesting accepted by
// readObject: at most this many constructed elements may enclose a
// primitive value. Real CMS structures are shallow, and the limit keeps
// attacker-controlled recursion depth and total decoding work bounded.
const maxBERNestingDepth = 64

var errBERNestingDepth = errors.New("ber2der: BER nesting depth exceeds limit")

type asn1Object interface {
	EncodeTo(writer *bytes.Buffer) error
	encodedLength() int
	isCanonical() bool
}

type asn1Structured struct {
	tagBytes []byte
	content  []asn1Object
	// length is the DER-encoded length of content, computed while parsing.
	length int
	// canonical reports whether re-encoding this object reproduces the
	// original bytes exactly (not whether it is strictly DER, e.g. tag bytes
	// are copied verbatim).
	canonical bool
}

func (s asn1Structured) encodedLength() int {
	return len(s.tagBytes) + encodedLengthSize(s.length) + s.length
}

func (s asn1Structured) isCanonical() bool {
	return s.canonical
}

func (s asn1Structured) EncodeTo(out *bytes.Buffer) error {
	out.Write(s.tagBytes)
	if err := encodeLength(out, s.length); err != nil {
		return err
	}
	for _, obj := range s.content {
		if err := obj.EncodeTo(out); err != nil {
			return err
		}
	}
	return nil
}

type asn1Primitive struct {
	tagBytes []byte
	content  []byte
	// canonical reports whether re-encoding this object reproduces the
	// original bytes exactly.
	canonical bool
}

func (p asn1Primitive) encodedLength() int {
	return len(p.tagBytes) + encodedLengthSize(len(p.content)) + len(p.content)
}

func (p asn1Primitive) isCanonical() bool {
	return p.canonical
}

func (p asn1Primitive) EncodeTo(out *bytes.Buffer) error {
	_, err := out.Write(p.tagBytes)
	if err != nil {
		return err
	}
	if err = encodeLength(out, len(p.content)); err != nil {
		return err
	}
	out.Write(p.content)
	return nil
}

func ber2der(ber []byte) ([]byte, error) {
	if len(ber) == 0 {
		return nil, errors.New("ber2der: input ber is empty")
	}

	obj, offset, err := readObject(ber, 0, 0)
	if err != nil {
		return nil, err
	}
	if offset < len(ber) {
		return nil, errors.New("ber2der: trailing data after the top-level element")
	}
	if obj.isCanonical() {
		// Already canonical DER: re-encoding would reproduce the input bytes.
		return ber, nil
	}
	out := new(bytes.Buffer)
	out.Grow(obj.encodedLength())
	if err := obj.EncodeTo(out); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}

// encodedLengthSize returns the size of a DER length encoding for length.
func encodedLengthSize(length int) int {
	if length >= 128 {
		return 1 + lengthLength(length)
	}
	return 1
}

// encodes the lengths that are longer than 127 into string of bytes
func marshalLongLength(out *bytes.Buffer, i int) (err error) {
	n := lengthLength(i)

	for ; n > 0; n-- {
		err = out.WriteByte(byte(i >> uint((n-1)*8)))
		if err != nil {
			return
		}
	}

	return nil
}

// computes the byte length of an encoded length value
func lengthLength(i int) (numBytes int) {
	numBytes = 1
	for i > 255 {
		numBytes++
		i >>= 8
	}
	return
}

// encodes the length in DER format
// If the length fits in 7 bits, the value is encoded directly.
//
// Otherwise, the number of bytes to encode the length is first determined.
// This number is likely to be 4 or less for a 32bit length. This number is
// added to 0x80. The length is encoded in big endian encoding follow after
//
// Examples:
//
//	length | byte 1 | bytes n
//	0      | 0x00   | -
//	120    | 0x78   | -
//	200    | 0x81   | 0xC8
//	500    | 0x82   | 0x01 0xF4
func encodeLength(out *bytes.Buffer, length int) (err error) {
	if length >= 128 {
		l := lengthLength(length)
		err = out.WriteByte(0x80 | byte(l))
		if err != nil {
			return
		}
		err = marshalLongLength(out, length)
		if err != nil {
			return
		}
	} else {
		err = out.WriteByte(byte(length))
		if err != nil {
			return
		}
	}
	return
}

func readObject(ber []byte, offset, depth int) (asn1Object, int, error) {
	if depth > maxBERNestingDepth {
		return nil, 0, errBERNestingDepth
	}
	berLen := len(ber)
	if offset >= berLen {
		return nil, 0, errors.New("ber2der: offset is after end of ber data")
	}
	tagStart := offset
	b := ber[offset]
	offset++
	if offset >= berLen {
		return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
	}
	tag := b & 0x1F // last 5 bits
	if tag == 0x1F {
		tag = 0
		for offset < berLen && ber[offset] >= 0x80 {
			tag = tag<<7 + ber[offset] - 0x80
			offset++
			if offset >= berLen {
				return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
			}
		}
		if offset >= berLen {
			return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
		}
		// jvehent 20170227: this doesn't appear to be used anywhere...
		//tag = tag*128 + ber[offset] - 0x80
		offset++
		if offset > berLen {
			return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
		}
	}
	tagEnd := offset

	kind := b & 0x20
	if kind == 0 {
		debugprint("--> Primitive\n")
	} else {
		debugprint("--> Constructed\n")
	}
	// read length
	var length int
	if offset >= berLen {
		return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
	}
	l := ber[offset]
	offset++
	if offset > berLen {
		return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
	}
	indefinite := false
	lengthCanonical := true
	if l > 0x80 {
		numberOfBytes := (int)(l & 0x7F)
		if numberOfBytes > 4 { // int is only guaranteed to be 32bit
			return nil, 0, errors.New("ber2der: BER tag length too long")
		}
		if offset+numberOfBytes > berLen {
			return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
		}
		if numberOfBytes == 4 && (int)(ber[offset]) > 0x7F {
			return nil, 0, errors.New("ber2der: BER tag length is negative")
		}
		if (int)(ber[offset]) == 0x0 {
			return nil, 0, errors.New("ber2der: BER tag length has leading zero")
		}
		debugprint("--> (compute length) indicator byte: %x\n", l)
		debugprint("--> (compute length) length bytes: % X\n", ber[offset:offset+numberOfBytes])
		for i := 0; i < numberOfBytes; i++ {
			length = length<<8 + (int)(ber[offset])
			offset++
			if offset > berLen {
				return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
			}
		}
		if length < 128 || numberOfBytes != lengthLength(length) {
			lengthCanonical = false
		}
	} else if l == 0x80 {
		indefinite = true
		lengthCanonical = false
	} else {
		length = (int)(l)
	}
	if length < 0 {
		return nil, 0, errors.New("ber2der: invalid negative value found in BER tag length")
	}
	//fmt.Printf("--> length        : %d\n", length)
	// Check the remaining length before adding so offset+length cannot
	// overflow on 32-bit platforms where length may be up to 0x7FFFFFFF.
	if length > berLen-offset {
		return nil, 0, errors.New("ber2der: BER tag length is more than available data")
	}
	contentEnd := offset + length
	debugprint("--> content start : %d\n", offset)
	debugprint("--> content end   : %d\n", contentEnd)
	debugprint("--> content       : % X\n", ber[offset:contentEnd])
	var obj asn1Object
	if indefinite && kind == 0 {
		return nil, 0, errors.New("ber2der: Indefinite form tag must have constructed encoding")
	}
	if kind == 0 {
		obj = asn1Primitive{
			tagBytes:  ber[tagStart:tagEnd],
			content:   ber[offset:contentEnd],
			canonical: lengthCanonical,
		}
	} else {
		var subObjects []asn1Object
		contentLength := 0
		allCanonical := true
		for {
			if indefinite {
				// The end-of-contents octets belong to this element, not to
				// its content, so they must be checked before reading a
				// child. An indefinite-length element with no children is
				// just tag, 0x80 and the terminator.
				terminated, err := isIndefiniteTermination(ber, offset)
				if err != nil {
					return nil, 0, err
				}
				if terminated {
					offset += 2
					break
				}
			} else if offset >= contentEnd {
				break
			}
			var subObj asn1Object
			var err error
			subObj, offset, err = readObject(ber, offset, depth+1)
			if err != nil {
				return nil, 0, err
			}
			subObjects = append(subObjects, subObj)
			contentLength += subObj.encodedLength()
			if !subObj.isCanonical() {
				allCanonical = false
			}
		}
		obj = asn1Structured{
			tagBytes:  ber[tagStart:tagEnd],
			content:   subObjects,
			length:    contentLength,
			canonical: !indefinite && lengthCanonical && allCanonical && offset == contentEnd && contentLength == length,
		}
	}

	// Apply indefinite form length with 0x0000 terminator.
	if indefinite {
		contentEnd = offset
	}

	return obj, contentEnd, nil
}

func isIndefiniteTermination(ber []byte, offset int) (bool, error) {
	if len(ber)-offset < 2 {
		return false, errors.New("ber2der: Invalid BER format")
	}

	return ber[offset] == 0x0 && ber[offset+1] == 0x0, nil
}

func debugprint(format string, a ...any) {
	//fmt.Printf(format, a)
}
