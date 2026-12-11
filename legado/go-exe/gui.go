package main

// Interface com telas: um servidor só em 127.0.0.1 e uma janela do Edge em modo
// aplicativo. O processo termina quando a janela é fechada.

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML string

type progresso struct {
	Rodando bool     `json:"rodando"`
	Linhas  []string `json:"linhas"`
	Erro    string   `json:"erro"`
	Data    string   `json:"data"`
}

type gui struct {
	mu       sync.Mutex
	token    string
	host     string
	cfg      *Config
	prog     progresso
	ping     time.Time
	fechar   time.Time
	arquivo  map[string]string
	erroAuto string
	cat      *catalogo
	catQ     *qlik
	donos    map[string]string
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func runGUI(cfg *Config, arquivo, erroAuto string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		mensagem("Monitor de cargas Qlik", "Não consegui abrir a janela: "+err.Error())
		return
	}
	g := &gui{token: randHex(16), host: ln.Addr().String(), cfg: cfg, ping: time.Now(), erroAuto: erroAuto}
	if arquivo != "" {
		p := strings.Trim(arquivo, `"' `)
		if b, err := os.ReadFile(p); err == nil {
			g.arquivo = map[string]string{"nome": filepath.Base(p), "texto": capLog(decodeLog(b))}
		}
	}
	say = func(format string, a ...any) {
		g.mu.Lock()
		g.prog.Linhas = append(g.prog.Linhas, fmt.Sprintf(format, a...))
		g.mu.Unlock()
	}
	srv := &http.Server{Handler: g.routes(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	abrirJanela("http://" + g.host + "/?t=" + g.token)

	// Fica aberto enquanto a janela der sinal de vida.
	for {
		time.Sleep(2 * time.Second)
		g.mu.Lock()
		rodando := g.prog.Rodando
		semPing := time.Since(g.ping)
		fechou := !g.fechar.IsZero() && time.Since(g.fechar) > 6*time.Second && g.fechar.After(g.ping)
		g.mu.Unlock()
		if rodando {
			continue
		}
		if fechou || semPing > 4*time.Minute {
			return
		}
	}
}

func (g *gui) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.URL.Query().Get("t") != g.token {
			http.Error(w, "acesso negado", 403)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(strings.Replace(uiHTML, "{{TOKEN}}", g.token, 1)))
	})
	api := func(path string, h func(r *http.Request) (any, error)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Host != g.host || r.Header.Get("X-Token") != g.token {
				http.Error(w, "acesso negado", 403)
				return
			}
			g.mu.Lock()
			g.ping = time.Now()
			g.mu.Unlock()
			v, err := h(r)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if err != nil {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"erro": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(v)
		})
	}
	body := func(r *http.Request, v any) error {
		return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<20)).Decode(v)
	}
	cfgOK := func() (*Config, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.cfg == nil {
			return nil, fmt.Errorf("configure o endereço da QMC e a tag primeiro")
		}
		c := *g.cfg
		return &c, nil
	}

	api("/api/ping", func(r *http.Request) (any, error) { return "ok", nil })
	api("/api/fechar", func(r *http.Request) (any, error) {
		g.mu.Lock()
		g.fechar = time.Now()
		g.mu.Unlock()
		return "ok", nil
	})

	api("/api/estado", func(r *http.Request) (any, error) {
		g.mu.Lock()
		cfg, arq, erroAuto := g.cfg, g.arquivo, g.erroAuto
		g.arquivo, g.erroAuto = nil, ""
		g.mu.Unlock()
		st := map[string]any{"versao": versao, "config": cfg, "arquivo": arq, "erroAuto": erroAuto, "hoje": hoje()}
		if c, err := loadCred(); err == nil {
			st["usuario"] = c.User
			st["temChave"] = c.ApiKey != ""
		}
		if cfg != nil {
			st["dias"] = listarDias(cfg)
			st["filtroDesc"] = cfg.filtro().descricao()
		}
		return st, nil
	})

	api("/api/dia", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		d, err := carregarDia(cfg, r.URL.Query().Get("data"))
		if err != nil {
			return nil, fmt.Errorf("não há verificação salva nesse dia")
		}
		return semTexto(d), nil
	})

	api("/api/log", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		d, err := carregarDia(cfg, r.URL.Query().Get("data"))
		if err != nil {
			return nil, err
		}
		for _, t := range d.Tasks {
			if t.ID == r.URL.Query().Get("id") {
				return map[string]string{"texto": t.Log.Text}, nil
			}
		}
		return nil, fmt.Errorf("task não encontrada")
	})

	api("/api/verificar", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		c, err := loadCred()
		if err != nil {
			return nil, fmt.Errorf("cadastre o usuário e a senha do Qlik em Configuração")
		}
		g.mu.Lock()
		if g.prog.Rodando {
			g.mu.Unlock()
			return nil, fmt.Errorf("já existe uma verificação em andamento")
		}
		g.prog = progresso{Rodando: true}
		g.mu.Unlock()
		go func() {
			day, _, err := verificar(cfg, c)
			g.mu.Lock()
			defer g.mu.Unlock()
			g.prog.Rodando = false
			if err != nil {
				g.prog.Erro = err.Error()
				registrarErro(cfg.Pasta, err.Error())
			} else {
				g.prog.Data = day.Date
			}
		}()
		return "ok", nil
	})

	api("/api/progresso", func(r *http.Request) (any, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		p := g.prog
		p.Linhas = append([]string{}, p.Linhas...)
		return p, nil
	})

	api("/api/testar", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		c, err := loadCred()
		if err != nil {
			return nil, fmt.Errorf("cadastre o usuário e a senha primeiro")
		}
		q := newQlik(cfg.Servidor, c.User, c.Pass)
		modo, err := q.login()
		if err != nil {
			return nil, err
		}
		ts, err := q.selecionar(cfg.filtro())
		if err != nil {
			return nil, err
		}
		return map[string]any{"modo": modo, "tasks": len(ts)}, nil
	})

	api("/api/catalogo", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		c, err := loadCred()
		if err != nil {
			return nil, fmt.Errorf("cadastre o usuário e a senha do Qlik primeiro")
		}
		q := newQlik(cfg.Servidor, c.User, c.Pass)
		if _, err := q.login(); err != nil {
			return nil, err
		}
		cat, err := q.catalogo()
		if err != nil {
			return nil, err
		}
		g.mu.Lock()
		g.cat, g.catQ, g.donos = cat, q, nil
		g.mu.Unlock()
		return cat, nil
	})

	api("/api/previa", func(r *http.Request) (any, error) {
		var f Filtro
		if err := body(r, &f); err != nil {
			return nil, err
		}
		if err := f.validar(); err != nil {
			return nil, err
		}
		g.mu.Lock()
		cat, q, donos := g.cat, g.catQ, g.donos
		g.mu.Unlock()
		if cat == nil {
			return nil, fmt.Errorf("carregue a lista de tasks do Qlik primeiro")
		}
		if f.precisaDono() && donos == nil {
			d, err := q.donosApps()
			if err != nil {
				return nil, fmt.Errorf("não consegui ler os donos dos apps: %v", err)
			}
			donos = d
			g.mu.Lock()
			g.donos = d
			g.mu.Unlock()
		}
		ids := []string{}
		for i := range cat.raw {
			if f.match(&cat.raw[i], donos) {
				ids = append(ids, cat.raw[i].ID)
			}
		}
		return map[string]any{"ids": ids, "descricao": f.descricao()}, nil
	})

	api("/api/config", func(r *http.Request) (any, error) {
		var c Config
		if err := body(r, &c); err != nil {
			return nil, err
		}
		if err := saveConfig(&c); err != nil {
			return nil, err
		}
		g.mu.Lock()
		g.cfg = &c
		g.mu.Unlock()
		return c, nil
	})

	api("/api/credencial", func(r *http.Request) (any, error) {
		var in struct {
			User, Pass, ApiKey string
			RemoverChave       bool
		}
		if err := body(r, &in); err != nil {
			return nil, err
		}
		old, _ := loadCred()
		c := &cred{User: strings.TrimSpace(in.User), Pass: in.Pass, ApiKey: strings.TrimSpace(in.ApiKey)}
		if c.User == "" {
			return nil, fmt.Errorf("informe o usuário (ex.: DOMINIO\\usuario)")
		}
		if old != nil {
			if c.Pass == "" {
				c.Pass = old.Pass
			}
			if c.ApiKey == "" && !in.RemoverChave {
				c.ApiKey = old.ApiKey
			}
		}
		if c.Pass == "" {
			return nil, fmt.Errorf("informe a senha")
		}
		if err := saveCred(c); err != nil {
			return nil, err
		}
		return map[string]any{"usuario": c.User, "temChave": c.ApiKey != ""}, nil
	})

	api("/api/anexar", func(r *http.Request) (any, error) {
		var in struct{ Data, ID, Nome, Base64, Texto string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		cfg, err := cfgOK()
		if err != nil && in.ID != "" {
			return nil, err
		}
		if cfg == nil {
			cfg = &Config{}
		}
		var b []byte
		if in.Base64 != "" {
			if b, err = base64.StdEncoding.DecodeString(in.Base64); err != nil {
				return nil, err
			}
		} else {
			b = []byte(in.Texto)
		}
		if len(strings.TrimSpace(string(b))) == 0 {
			return nil, fmt.Errorf("o log está vazio")
		}
		g.mu.Lock()
		g.prog = progresso{}
		g.mu.Unlock()
		d, day, err := anexar(cfg, in.Data, in.ID, in.Nome, b)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"diag": d}
		if day != nil {
			out["dia"] = semTexto(day)
		}
		return out, nil
	})

	api("/api/agenda", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return map[string]any{"existe": false}, nil
		}
		a := consultarAgenda(nomeAgenda(cfg))
		if ex, _ := a["existe"].(bool); !ex && nomeAgendaAntigo(cfg) != "" {
			a = consultarAgenda(nomeAgendaAntigo(cfg))
		}
		return a, nil
	})

	api("/api/agendar", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		var in struct{ Hora string }
		body(r, &in)
		if !regexp.MustCompile(`^\d{2}:\d{2}$`).MatchString(in.Hora) {
			return nil, fmt.Errorf("horário inválido")
		}
		if err := criarAgenda(nomeAgenda(cfg), in.Hora); err != nil {
			return nil, err
		}
		if old := nomeAgendaAntigo(cfg); old != "" {
			if ex, _ := consultarAgenda(old)["existe"].(bool); ex {
				removerAgenda(old)
			}
		}
		return consultarAgenda(nomeAgenda(cfg)), nil
	})

	api("/api/desagendar", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		err1 := removerAgenda(nomeAgenda(cfg))
		if old := nomeAgendaAntigo(cfg); old != "" {
			if ex, _ := consultarAgenda(old)["existe"].(bool); ex {
				err1 = removerAgenda(old)
			}
		}
		if ex, _ := consultarAgenda(nomeAgenda(cfg))["existe"].(bool); ex && err1 != nil {
			return nil, err1
		}
		return map[string]any{"existe": false}, nil
	})

	api("/api/abrir", func(r *http.Request) (any, error) {
		cfg, err := cfgOK()
		if err != nil {
			return nil, err
		}
		switch r.URL.Query().Get("o") {
		case "pasta":
			abrir(cfg.Pasta)
		case "relatorio":
			d := r.URL.Query().Get("data")
			if !dateRe.MatchString(d) {
				return nil, fmt.Errorf("data inválida")
			}
			abrir(filepath.Join(cfg.Pasta, "relatorio-"+d+".html"))
		}
		return "ok", nil
	})
	return mux
}

const nomeAgendaPadrao = "Qlik Monitor"

// nomeAgenda: a versão 1 criava "Qlik Monitor - <tag>"; se ela existir, continua sendo usada até reagendar.
func nomeAgenda(cfg *Config) string { return nomeAgendaPadrao }
func nomeAgendaAntigo(cfg *Config) string {
	if cfg.Tag == "" {
		return ""
	}
	return "Qlik Monitor - " + cfg.Tag
}

// semTexto tira o texto dos logs (a janela busca só quando você clica em "Ver log").
func semTexto(d *Day) *Day {
	c := *d
	c.Tasks = make([]Task, len(d.Tasks))
	for i, t := range d.Tasks {
		t.Log.Text = ""
		c.Tasks[i] = t
	}
	return &c
}
