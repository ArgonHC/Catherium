package webauthn

import (
	"errors"
	"fmt"
)

// A minimal CBOR (RFC 8949) decoder for the structures WebAuthn uses:
// attestation objects and COSE keys. It supports definite lengths only,
// limits nesting and refuses trailing garbage where asked.

var errCBOR = errors.New("invalid CBOR data")

type cborDecoder struct {
	b     []byte
	pos   int
	depth int
}

// decodeCBOR decodes one item and returns it and the number of bytes used.
// Maps become map[any]any with int64 or string keys.
func decodeCBOR(b []byte) (any, int, error) {
	d := &cborDecoder{b: b}
	v, err := d.item()
	return v, d.pos, err
}

func (d *cborDecoder) head() (major byte, arg uint64, err error) {
	if d.pos >= len(d.b) {
		return 0, 0, errCBOR
	}
	ib := d.b[d.pos]
	d.pos++
	major, info := ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info <= 27:
		n := 1 << (info - 24)
		if d.pos+n > len(d.b) {
			return 0, 0, errCBOR
		}
		var v uint64
		for _, c := range d.b[d.pos : d.pos+n] {
			v = v<<8 | uint64(c)
		}
		d.pos += n
		return major, v, nil
	}
	return 0, 0, fmt.Errorf("%w: indefinite lengths are not supported", errCBOR)
}

func (d *cborDecoder) item() (any, error) {
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > 16 {
		return nil, errCBOR
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > 1<<63-1 {
			return nil, errCBOR
		}
		return int64(arg), nil
	case 1:
		if arg > 1<<63-1 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2, 3:
		if arg > uint64(len(d.b)-d.pos) {
			return nil, errCBOR
		}
		v := d.b[d.pos : d.pos+int(arg)]
		d.pos += int(arg)
		if major == 3 {
			return string(v), nil
		}
		return append([]byte(nil), v...), nil
	case 4:
		if arg > uint64(len(d.b)-d.pos) {
			return nil, errCBOR
		}
		out := make([]any, 0, arg)
		for range arg {
			v, err := d.item()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > uint64(len(d.b)-d.pos) {
			return nil, errCBOR
		}
		out := make(map[any]any, arg)
		for range arg {
			k, err := d.item()
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, errCBOR
			}
			v, err := d.item()
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 6: // tag: return the tagged item
		return d.item()
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		}
		return nil, fmt.Errorf("%w: unsupported simple value", errCBOR)
	}
	return nil, errCBOR
}
