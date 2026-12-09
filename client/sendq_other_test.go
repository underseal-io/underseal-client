//go:build !darwin && !linux

package client

func setRcvBuf(uintptr, int) error { return nil } // the test checks the hand-off only here

func setSndBuf(uintptr, int) error { return nil }
