// Package keyimage draws a key fingerprint the way OpenSSH does (sshkey.c fingerprint_randomart, the "drunken
// bishop"): a 17x9 field, the bishop starts in the centre, each digest byte gives four moves (low bit pairs first:
// bit 0 = right/left, bit 1 = down/up, clamped at the walls), each visit raises a cell up to '^', then 'S' marks the
// start and 'E' the end. Same ramp, same framing as ssh-keygen -lv; the text form is us1:SHA256:<base64, no padding>.
package keyimage

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

const (
	fldBase = 8
	fldY    = fldBase + 1
	fldX    = fldBase*2 + 1
	ramp    = " .o+=*BOX@%&#/^SE"
	Title   = "UNDERSEAL KEY"
)

// Randomart is fingerprint_randomart(alg, digest, title): title and alg are written in brackets on the borders.
func Randomart(alg string, digest []byte, title string) string {
	var field [fldX][fldY]int
	n := len(ramp) - 1
	x, y := fldX/2, fldY/2
	for _, in := range digest {
		for b := 0; b < 4; b++ {
			if in&1 != 0 {
				x++
			} else {
				x--
			}
			if in&2 != 0 {
				y++
			} else {
				y--
			}
			x = max(0, min(x, fldX-1))
			y = max(0, min(y, fldY-1))
			if field[x][y] < n-2 {
				field[x][y]++
			}
			in >>= 2
		}
	}
	field[fldX/2][fldY/2] = n - 1
	field[x][y] = n
	t := "[" + title + "]"
	if len(t) > fldX-1 { // title[FLDSIZE_X]: snprintf truncates to 16 characters
		t = t[:fldX-1]
	}
	var b strings.Builder
	border := func(s string) {
		b.WriteByte('+')
		i := 0
		for ; i < (fldX-len(s))/2; i++ {
			b.WriteByte('-')
		}
		b.WriteString(s)
		for i += len(s); i < fldX; i++ {
			b.WriteByte('-')
		}
		b.WriteByte('+')
	}
	border(t)
	b.WriteByte('\n')
	for yy := 0; yy < fldY; yy++ {
		b.WriteByte('|')
		for xx := 0; xx < fldX; xx++ {
			b.WriteByte(ramp[min(field[xx][yy], n)])
		}
		b.WriteString("|\n")
	}
	border("[" + alg + "]")
	return b.String()
}

// Fingerprint is a public key's identity: the SHA-256 digest, its key image and its text form.
type Fingerprint struct {
	Digest []byte
	Image  string // [UNDERSEAL KEY] ... [SHA256]
	Text   string // us1:SHA256:<base64 no padding>
}

// Of fingerprints public identity bytes.
func Of(public []byte) Fingerprint {
	d := sha256.Sum256(public)
	return Fingerprint{d[:], Randomart("SHA256", d[:], Title), "us1:SHA256:" + base64.RawStdEncoding.EncodeToString(d[:])}
}

// SideBySide puts two images next to each other (the key-change alert: registered vs now).
func SideBySide(leftLabel, left, rightLabel, right string) string {
	l, r := strings.Split(left, "\n"), strings.Split(right, "\n")
	w := fldX + 2
	var b strings.Builder
	b.WriteString(pad(leftLabel, w) + "   " + rightLabel + "\n")
	for i := 0; i < max(len(l), len(r)); i++ {
		var a, c string
		if i < len(l) {
			a = l[i]
		}
		if i < len(r) {
			c = r[i]
		}
		b.WriteString(pad(a, w) + "   " + c + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func pad(s string, w int) string {
	if len(s) >= w {
		return s
	}
	return s + strings.Repeat(" ", w-len(s))
}
