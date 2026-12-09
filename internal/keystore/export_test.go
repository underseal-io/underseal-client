package keystore

// UseKeyFiles points the key file store at root with machine id id and lets it stand in for any keyring that does
// not answer (tests only); the returned func undoes it.
func UseKeyFiles(root, id string) func() {
	r, a, m := keyFileRoot, keyFileAllowed, machineID
	keyFileRoot = func() (string, error) { return root, nil }
	keyFileAllowed = func(Keyring) bool { return true }
	machineID = func() string { return id }
	return func() { keyFileRoot, keyFileAllowed, machineID = r, a, m }
}

// SetMachineID changes the machine id the key file store sees (tests only).
func SetMachineID(id string) { machineID = func() string { return id } }
