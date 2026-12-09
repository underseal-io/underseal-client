// Package devkey is the device key, written once for the CLI and the plugin: a 32-byte master seed -> the CKKS
// secret key and its fingerprint, and the server key for a key plan. The seed is made on this computer, lives only in
// its keystore (the OS keychain; on Linux with none, a key file only this user can read), and is never exported or
// imported; only the server key leaves.
package devkey

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"strconv"

	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/keyimage"
)

// Preset is the parameter set of the device key.
const Preset = "h16-g20-a31-l22"

// Derive is the device key of a master seed: the CKKS secret (Keygen) and the fingerprint of its public identity.
func Derive(master []byte) (*ckks.SecretKey, keyimage.Fingerprint, error) {
	if len(master) != 32 {
		return nil, keyimage.Fingerprint{}, fmt.Errorf("a device key master is 32 bytes, not %d", len(master))
	}
	p, err := ckks.Preset(Preset)
	if err != nil {
		return nil, keyimage.Fingerprint{}, err
	}
	sk := ckks.Keygen(p, master)
	return sk, keyimage.Of(sk.PublicID(Preset)), nil
}

// Secret is the CKKS secret of a master seed only (no fingerprint: a request checks the stored key id instead, so it
// never builds the 3 MB public identity). Its key id is the seed's own (Rand.KeyID).
func Secret(master []byte) (*ckks.SecretKey, error) {
	if len(master) != 32 {
		return nil, fmt.Errorf("a device key master is 32 bytes, not %d", len(master))
	}
	p, err := ckks.Preset(Preset)
	if err != nil {
		return nil, err
	}
	return ckks.Keygen(p, master), nil
}

// Plan is the part of GET /api/plan the server key is made from.
type Plan struct {
	Preset    string         `json:"preset"`
	KeySet    string         `json:"key_set"`
	RotLevels map[string]int `json:"rot_levels"`
	RelinTop  int            `json:"relin_top"`
	Order     []string       `json:"order"`
}

// ServerKey is sk's server key (evaluation keys) for plan, in the wire order the plan names.
func ServerKey(sk *ckks.SecretKey, p *Plan) ([]byte, error) {
	if p.Preset != Preset {
		return nil, fmt.Errorf("server plan preset %s; this client makes %s keys (update the client)", p.Preset, Preset)
	}
	rot := map[int]int{}
	for k, v := range p.RotLevels {
		s, err := strconv.Atoi(k)
		if err != nil {
			return nil, fmt.Errorf("server plan rotation %q: %w", k, err)
		}
		rot[s] = v
	}
	return sk.ServerKey(p.Preset, rot, p.RelinTop, p.Order), nil
}

// CRC32C is the Castagnoli checksum in Cloud Storage's form: base64 of the big-endian 4 bytes.
func CRC32C(b []byte) string {
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli)))
	return base64.StdEncoding.EncodeToString(out[:])
}
