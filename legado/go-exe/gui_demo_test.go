package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// GUI_DEMO=1 go test -run TestGUIDemo : sobe a interface com um Qlik simulado.
func TestGUIDemo(t *testing.T) {
	if os.Getenv("GUI_DEMO") == "" {
		t.Skip()
	}
	srv := fakeQlik(t, "forms")
	defer srv.Close()
	cfg := &Config{Servidor: strings.TrimPrefix(srv.URL, "https://"), Tag: "Diario", Pasta: t.TempDir()}
	saveConfig(cfg)
	saveCred(&cred{User: `EMPRESA\joao`, Pass: "S3nha!"})
	if os.Getenv("GUI_DEMO") == "dia" {
		if _, _, err := verificar(cfg, &cred{User: `EMPRESA\joao`, Pass: "S3nha!"}); err != nil {
			t.Fatal(err)
		}
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:47811")
	g := &gui{token: "demo", host: "127.0.0.1:47811", cfg: cfg, ping: time.Now()}
	say = func(f string, a ...any) {
		g.mu.Lock()
		g.prog.Linhas = append(g.prog.Linhas, fmt.Sprintf(f, a...))
		g.mu.Unlock()
	}
	go http.Serve(ln, g.routes())
	os.WriteFile("/tmp/gui-ready", []byte("ok"), 0644)
	time.Sleep(90 * time.Second)
}
