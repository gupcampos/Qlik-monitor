package main

// Autenticação NTLMv2 (login do Windows) implementada só com a biblioteca padrão.

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	nfUnicode    = 0x00000001
	nfOEM        = 0x00000002
	nfReqTarget  = 0x00000004
	nfNTLM       = 0x00000200
	nfAlwaysSign = 0x00008000
	nfExtSec     = 0x00080000
	nf128        = 0x20000000
	nf56         = 0x80000000
	nfKeyExch    = 0x40000000
	nfVersion    = 0x02000000
)

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

func ntlmNegotiate() []byte {
	b := make([]byte, 32)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], nfUnicode|nfOEM|nfReqTarget|nfNTLM|nfAlwaysSign|nfExtSec|nf128|nf56)
	binary.LittleEndian.PutUint32(b[20:], 32)
	binary.LittleEndian.PutUint32(b[28:], 32)
	return b
}

func splitUser(user string) (domain, name string) {
	if i := strings.Index(user, `\`); i >= 0 {
		return user[:i], user[i+1:]
	}
	return "", user
}

func ntowfv2(user, pass, domain string) []byte {
	nt := md4sum(utf16le(pass))
	h := hmac.New(md5.New, nt[:])
	h.Write(utf16le(strings.ToUpper(user) + domain))
	return h.Sum(nil)
}

func ntv2temp(ts, cc, tinfo []byte) []byte {
	t := []byte{1, 1, 0, 0, 0, 0, 0, 0}
	t = append(t, ts...)
	t = append(t, cc...)
	t = append(t, 0, 0, 0, 0)
	t = append(t, tinfo...)
	t = append(t, 0, 0, 0, 0)
	return t
}

func ntProof(ntowf, srvChal, temp []byte) []byte {
	m := hmac.New(md5.New, ntowf)
	m.Write(srvChal)
	m.Write(temp)
	return m.Sum(nil)
}

func ntlmAuthenticate(challenge []byte, user, pass string) ([]byte, error) {
	if len(challenge) < 32 || string(challenge[:8]) != "NTLMSSP\x00" || binary.LittleEndian.Uint32(challenge[8:]) != 2 {
		return nil, errors.New("desafio NTLM inválido")
	}
	flags := binary.LittleEndian.Uint32(challenge[20:])
	srvChal := challenge[24:32]
	var tinfo []byte
	if len(challenge) >= 48 {
		l := int(binary.LittleEndian.Uint16(challenge[40:]))
		off := int(binary.LittleEndian.Uint32(challenge[44:]))
		if l > 0 && off+l <= len(challenge) {
			tinfo = challenge[off : off+l]
		}
	}
	domain, name := splitUser(user)
	ntowf := ntowfv2(name, pass, domain)

	var ts []byte
	hasTS := false
	for p := 0; p+4 <= len(tinfo); {
		id := binary.LittleEndian.Uint16(tinfo[p:])
		l := int(binary.LittleEndian.Uint16(tinfo[p+2:]))
		if id == 0 {
			break
		}
		if id == 7 && l == 8 && p+12 <= len(tinfo) {
			ts = tinfo[p+4 : p+12]
			hasTS = true
		}
		p += 4 + l
	}
	if ts == nil {
		ts = make([]byte, 8)
		binary.LittleEndian.PutUint64(ts, uint64(time.Now().UnixNano()/100)+116444736000000000)
	}
	cc := make([]byte, 8)
	rand.Read(cc)
	temp := ntv2temp(ts, cc, tinfo)
	proof := ntProof(ntowf, srvChal, temp)
	ntResp := append(append([]byte{}, proof...), temp...)
	var lmResp []byte
	if hasTS {
		lmResp = make([]byte, 24)
	} else {
		m := hmac.New(md5.New, ntowf)
		m.Write(srvChal)
		m.Write(cc)
		lmResp = append(m.Sum(nil), cc...)
	}

	payload := [][]byte{lmResp, ntResp, utf16le(domain), utf16le(name), {}, {}}
	b := make([]byte, 64)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 3)
	off := 64
	for i, p := range payload {
		pos := 12 + i*8
		binary.LittleEndian.PutUint16(b[pos:], uint16(len(p)))
		binary.LittleEndian.PutUint16(b[pos+2:], uint16(len(p)))
		binary.LittleEndian.PutUint32(b[pos+4:], uint32(off))
		off += len(p)
	}
	binary.LittleEndian.PutUint32(b[60:], flags&^(nfKeyExch|nfVersion))
	for _, p := range payload {
		b = append(b, p...)
	}
	return b, nil
}

// md4sum: MD4 (RFC 1320), usado só para o hash da senha no NTLM.
func md4sum(msg []byte) [16]byte {
	a0, b0, c0, d0 := uint32(0x67452301), uint32(0xefcdab89), uint32(0x98badcfe), uint32(0x10325476)
	ml := uint64(len(msg)) * 8
	m := append([]byte{}, msg...)
	m = append(m, 0x80)
	for len(m)%64 != 56 {
		m = append(m, 0)
	}
	lb := make([]byte, 8)
	binary.LittleEndian.PutUint64(lb, ml)
	m = append(m, lb...)
	rl := func(x uint32, s uint) uint32 { return x<<s | x>>(32-s) }
	F := func(x, y, z uint32) uint32 { return x&y | ^x&z }
	G := func(x, y, z uint32) uint32 { return x&y | x&z | y&z }
	H := func(x, y, z uint32) uint32 { return x ^ y ^ z }
	type rnd struct {
		f   func(x, y, z uint32) uint32
		k   uint32
		s   [4]uint
		ord [16]int
	}
	rounds := []rnd{
		{F, 0, [4]uint{3, 7, 11, 19}, [16]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},
		{G, 0x5A827999, [4]uint{3, 5, 9, 13}, [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}},
		{H, 0x6ED9EBA1, [4]uint{3, 9, 11, 15}, [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}},
	}
	for i := 0; i < len(m); i += 64 {
		var X [16]uint32
		for j := 0; j < 16; j++ {
			X[j] = binary.LittleEndian.Uint32(m[i+j*4:])
		}
		a, b, c, d := a0, b0, c0, d0
		for _, r := range rounds {
			for k := 0; k < 16; k++ {
				x := X[r.ord[k]] + r.k
				switch k % 4 {
				case 0:
					a = rl(a+r.f(b, c, d)+x, r.s[0])
				case 1:
					d = rl(d+r.f(a, b, c)+x, r.s[1])
				case 2:
					c = rl(c+r.f(d, a, b)+x, r.s[2])
				case 3:
					b = rl(b+r.f(c, d, a)+x, r.s[3])
				}
			}
		}
		a0 += a
		b0 += b
		c0 += c
		d0 += d
	}
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:], a0)
	binary.LittleEndian.PutUint32(out[4:], b0)
	binary.LittleEndian.PutUint32(out[8:], c0)
	binary.LittleEndian.PutUint32(out[12:], d0)
	return out
}
