package main

import (
	"os"
	"testing"
	"time"
)

// FAKE_SERVE=forms|windows: sobe só o Qlik simulado e grava o endereço em /tmp/fake-<modo>.
func TestFakeServe(t *testing.T) {
	m := os.Getenv("FAKE_SERVE")
	if m == "" {
		t.Skip()
	}
	s := fakeQlik(t, m)
	os.WriteFile("/tmp/fake-"+m, []byte(s.URL), 0644)
	time.Sleep(150 * time.Second)
}
