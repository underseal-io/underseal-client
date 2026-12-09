package keystore

import "io/fs"

// ownedByMe: the key file store is Linux only; Windows always has Credential Manager.
func ownedByMe(fs.FileInfo) bool { return false }
