package pqc

import (
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

// JA3 and Hello let `underseal check --tls` (and tools/build.sh, for dist/JA3) show this client's own TLS hello:
// TLS 1.3, offering one post-quantum hybrid alone, X25519MLKEM768 (JA3 groups field 4588) first and, if the server
// refuses it, a second hello with SecP384r1MLKEM1024 alone (4589). Never a classical group.

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// JA3 is the JA3 string of one TLS record holding a ClientHello (GREASE dropped, as JA3 does; tools/check.py
// --tls computes the same).
func JA3(b []byte) (out string, err error) {
	defer func() {
		if recover() != nil {
			out, err = "", errors.New("not a ClientHello record")
		}
	}()
	if b[0] != 22 || b[5] != 1 {
		return "", errors.New("not a ClientHello record")
	}
	p := b[9:] // record header (5) + handshake header (4)
	ver := binary.BigEndian.Uint16(p)
	p = p[2+32:]
	p = p[1+int(p[0]):]
	cl := int(binary.BigEndian.Uint16(p))
	var cs []string
	for i := 0; i < cl; i += 2 {
		if v := binary.BigEndian.Uint16(p[2+i:]); !grease(v) {
			cs = append(cs, fmt.Sprint(v))
		}
	}
	p = p[2+cl:]
	p = p[1+int(p[0]):]
	el := int(binary.BigEndian.Uint16(p))
	p = p[2 : 2+el]
	var ex, gr, pf []string
	for len(p) >= 4 {
		t := binary.BigEndian.Uint16(p)
		l := int(binary.BigEndian.Uint16(p[2:]))
		d := p[4 : 4+l]
		if !grease(t) {
			ex = append(ex, fmt.Sprint(t))
		}
		if t == 10 {
			n := int(binary.BigEndian.Uint16(d))
			for i := 0; i < n; i += 2 {
				if v := binary.BigEndian.Uint16(d[2+i:]); !grease(v) {
					gr = append(gr, fmt.Sprint(v))
				}
			}
		}
		if t == 11 {
			for i := 0; i < int(d[0]); i++ {
				pf = append(pf, fmt.Sprint(d[1+i]))
			}
		}
		p = p[4+l:]
	}
	return fmt.Sprintf("%d,%s,%s,%s,%s", ver, strings.Join(cs, "-"), strings.Join(ex, "-"), strings.Join(gr, "-"), strings.Join(pf, "-")), nil
}

// JA3Hash is the MD5 of a JA3 string, as the load balancer forwards it.
func JA3Hash(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

// PQOnly: the JA3 string offers exactly one group, one of Groups (4589 or 4588), over TLS 1.3 (supported_versions
// and key_share sent).
func PQOnly(s string) bool {
	f := strings.Split(s, ",")
	if len(f) != 5 || !slices.ContainsFunc(Groups, func(g tls.CurveID) bool { return f[3] == fmt.Sprint(uint16(g)) }) {
		return false
	}
	ext := "-" + f[2] + "-"
	return strings.Contains(ext, "-43-") && strings.Contains(ext, "-51-")
}

// Hello is the first TLS record this client's HTTP client (Client: TLS 1.3, X25519MLKEM768 alone, ALPN h2 +
// http/1.1) sends, captured at a local listener. It dials a host name so SNI is sent, as to the API (JA3 counts that
// the extension is sent, not its value).
func Hello() ([]byte, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	type got struct {
		b   []byte
		err error
	}
	ch := make(chan got, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- got{nil, err}
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		h := make([]byte, 5)
		if _, err := io.ReadFull(c, h); err != nil {
			ch <- got{nil, err}
			return
		}
		b := make([]byte, 5+int(binary.BigEndian.Uint16(h[3:])))
		copy(b, h)
		_, err = io.ReadFull(c, b[5:])
		ch <- got{b, err}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	go Client(nil, 10*time.Second, nil).Get(fmt.Sprintf("https://localhost:%d/", port)) // fails once the listener closes
	g := <-ch
	return g.b, g.err
}
