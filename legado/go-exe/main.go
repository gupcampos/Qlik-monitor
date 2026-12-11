package main

// Monitor de cargas Qlik — verifica diariamente as tasks de uma tag no Qlik Sense
// Enterprise on Windows, baixa o log das que falharam, diagnostica o erro e mostra
// tudo numa janela. Aceita log anexado manualmente.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const versao = "2.1"

type Config struct {
	Servidor string  `json:"servidor"`
	Tag      string  `json:"tag,omitempty"` // versão 1: só a tag
	Pasta    string  `json:"pasta"`
	Filtro   *Filtro `json:"filtro,omitempty"`
}

func (c *Config) filtro() *Filtro {
	if c.Filtro == nil {
		f := &Filtro{Modo: "filtros"}
		if strings.TrimSpace(c.Tag) != "" {
			f.Tags = []string{strings.TrimSpace(c.Tag)}
		}
		c.Filtro = f
	}
	if c.Filtro.Modo == "" {
		c.Filtro.Modo = "filtros"
	}
	return c.Filtro
}

type cred struct {
	User   string `json:"user"`
	Pass   string `json:"pass"`
	ApiKey string `json:"apiKey,omitempty"`
}

type LogInfo struct {
	Available bool   `json:"available"`
	Text      string `json:"text,omitempty"`
	Error     string `json:"error,omitempty"`
	Source    string `json:"source,omitempty"`
	File      string `json:"file,omitempty"`
}

type Task struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Tipo       string   `json:"tipo,omitempty"`
	App        string   `json:"app"`
	Stream     string   `json:"stream,omitempty"`
	Enabled    bool     `json:"enabled"`
	StatusCode int      `json:"statusCode"`
	Status     string   `json:"status"`
	StartTime  string   `json:"startTime"`
	StopTime   string   `json:"stopTime"`
	Duration   int64    `json:"duration"`
	RanToday   bool     `json:"ranToday"`
	Details    []string `json:"details"`
	Log        LogInfo  `json:"log"`
	Diag       *Diag    `json:"diagnostico,omitempty"`
}

type Day struct {
	Tool        string `json:"tool"`
	Version     int    `json:"version"`
	GeneratedAt string `json:"generatedAt"`
	Date        string `json:"date"`
	Server      string `json:"server"`
	Tag         string `json:"tag"`
	Tasks       []Task `json:"tasks"`
}

var statusNomes = map[int]string{0: "NeverStarted", 1: "Triggered", 2: "Started", 3: "Queued", 4: "AbortInitiated", 5: "Aborting", 6: "Aborted", 7: "FinishedSuccess", 8: "FinishedFail", 9: "Skipped", 10: "Retry", 11: "Error", 12: "Reset"}

func kind(t *Task) string {
	c := t.StatusCode
	switch {
	case c == 7 && !t.RanToday:
		return "notrun"
	case c == 7:
		return "ok"
	case c == 6 || c == 8 || c == 11:
		return "fail"
	case c == 9:
		return "skip"
	case (c >= 1 && c <= 5) || c == 10:
		return "run"
	}
	return "notrun"
}

func (d *Day) problemas() int {
	n := 0
	for i := range d.Tasks {
		if k := kind(&d.Tasks[i]); k == "fail" || k == "notrun" || k == "skip" {
			n++
		}
	}
	return n
}

// say recebe o andamento da verificação (a janela mostra ao vivo).
var say = func(format string, a ...any) {}

var exeDir string

func main() {
	exe, _ := os.Executable()
	exeDir = filepath.Dir(exe)
	auto, arquivo := false, ""
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--auto":
			auto = true
		case a == "--analisar" && i+1 < len(args):
			arquivo = args[i+1]
			i++
		case !strings.HasPrefix(a, "--"):
			arquivo = a // arquivo arrastado sobre o .exe
		}
	}
	cfg, cfgErr := loadConfig()
	if auto {
		rodarAuto(cfg, cfgErr)
		return
	}
	runGUI(cfg, arquivo, "")
}

// rodarAuto: execução agendada. Só abre a janela se algo precisar de atenção.
func rodarAuto(cfg *Config, cfgErr error) {
	pasta := `C:\QlikMonitor`
	if cfg != nil {
		pasta = cfg.Pasta
	}
	os.MkdirAll(pasta, 0755)
	falha := func(msg string) {
		registrarErro(pasta, msg)
		escreverRelatorioErro(filepath.Join(pasta, "relatorio-"+hoje()+".html"), msg, cfg)
		runGUI(cfg, "", msg)
	}
	if cfgErr != nil {
		falha("O programa ainda não foi configurado. Preencha a aba Configuração.")
		return
	}
	c, err := loadCred()
	if err != nil {
		falha("Usuário e senha do Qlik não encontrados. Preencha em Configuração.")
		return
	}
	day, _, err := verificar(cfg, c)
	if err != nil {
		falha(err.Error())
		return
	}
	if day.problemas() > 0 {
		runGUI(cfg, "", "")
	}
}

// ---------- verificação ----------

func verificar(cfg *Config, c *cred) (*Day, string, error) {
	say("Conectando em https://%s como %s…", cfg.Servidor, c.User)
	q := newQlik(cfg.Servidor, c.User, c.Pass)
	modo, err := q.login()
	if err != nil {
		return nil, "", err
	}
	say("Conectado (%s).", modo)
	f := cfg.filtro()
	desc := f.descricao()
	qts, err := q.selecionar(f)
	if err != nil {
		return nil, "", fmt.Errorf("não consegui listar as tasks: %v", err)
	}
	say("%d tasks selecionadas (%s).", len(qts), desc)
	if len(qts) == 0 {
		say("Atenção: nenhuma task atende aos filtros. Revise a seleção em Configuração.")
	}
	now := time.Now()
	data := now.Format("2006-01-02")
	pastaLog := filepath.Join(cfg.Pasta, "logs", data)
	os.MkdirAll(pastaLog, 0755)

	day := &Day{Tool: "qlik-monitor", Version: 1, GeneratedAt: now.Format(time.RFC3339), Date: data, Server: cfg.Servidor, Tag: desc}
	for _, qt := range qts {
		r := qt.Operational.Last
		t := Task{ID: qt.ID, Name: qt.Name, Tipo: tipoNome[qt.tipo], App: qt.assoc(), Stream: qt.stream(), Enabled: qt.Enabled, StatusCode: r.Status, Status: statusNomes[r.Status], Duration: r.Duration, Details: []string{}}
		if st := parseT(r.StartTime); !st.IsZero() {
			t.StartTime = st.Format(time.RFC3339)
			y1, m1, d1 := st.Date()
			y2, m2, d2 := now.Date()
			t.RanToday = y1 == y2 && m1 == m2 && d1 == d2
		}
		if et := parseT(r.StopTime); !et.IsZero() {
			t.StopTime = et.Format(time.RFC3339)
		}
		for _, d := range r.Details {
			if d.Message != "" {
				t.Details = append(t.Details, d.Message)
			}
		}
		k := kind(&t)
		say("%s — %s", t.Name, rotulo(k))
		txt := ""
		if k == "fail" {
			say("Baixando o log de %s…", t.Name)
			b, src, err := q.scriptLog(qt)
			if err != nil {
				t.Log = LogInfo{Available: false, Error: "Não foi possível baixar o log: " + err.Error()}
				say("Log indisponível: %v", err)
			} else {
				txt = capLog(decodeLog(b))
				f := filepath.Join(pastaLog, nomeArquivo(t.Name)+".log")
				os.WriteFile(f, b, 0644)
				t.Log = LogInfo{Available: true, Text: txt, Source: src, File: f}
			}
		}
		if k == "fail" || k == "notrun" || k == "skip" {
			if k == "fail" {
				say("Diagnosticando %s…", t.Name)
			}
			t.Diag = diagnosticar(c.ApiKey, &t, txt)
		}
		day.Tasks = append(day.Tasks, t)
	}
	rel, err := salvarDia(cfg, day)
	if err != nil {
		return nil, "", err
	}
	say("Pronto: %d tasks verificadas, %d precisam de atenção.", len(day.Tasks), day.problemas())
	return day, rel, nil
}

func parseT(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 1900 {
		return time.Time{}
	}
	return t.Local()
}

func rotulo(k string) string {
	return map[string]string{"fail": "falhou", "notrun": "não rodou hoje", "skip": "pulada", "run": "em execução", "ok": "sucesso"}[k]
}

var badName = regexp.MustCompile(`[\\/:*?"<>|]`)

func nomeArquivo(s string) string { return strings.TrimSpace(badName.ReplaceAllString(s, "_")) }

func salvarDia(cfg *Config, day *Day) (string, error) {
	os.MkdirAll(cfg.Pasta, 0755)
	jp := filepath.Join(cfg.Pasta, "qlik-monitor-"+day.Date+".json")
	b, _ := json.MarshalIndent(day, "", "  ")
	if err := os.WriteFile(jp, b, 0644); err != nil {
		return "", fmt.Errorf("não consegui gravar em %s: %v", cfg.Pasta, err)
	}
	rp := filepath.Join(cfg.Pasta, "relatorio-"+day.Date+".html")
	if err := escreverRelatorio(rp, day); err != nil {
		return "", err
	}
	return rp, nil
}

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func listarDias(cfg *Config) []string {
	m, _ := filepath.Glob(filepath.Join(cfg.Pasta, "qlik-monitor-*.json"))
	var ds []string
	for _, f := range m {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "qlik-monitor-"), ".json")
		if dateRe.MatchString(d) {
			ds = append(ds, d)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ds)))
	return ds
}

func carregarDia(cfg *Config, data string) (*Day, error) {
	if !dateRe.MatchString(data) {
		return nil, errors.New("data inválida")
	}
	b, err := os.ReadFile(filepath.Join(cfg.Pasta, "qlik-monitor-"+data+".json"))
	if err != nil {
		return nil, err
	}
	var d Day
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// anexar: log manual para uma task (taskID) ou avulso (taskID vazio).
func anexar(cfg *Config, data, taskID, nome string, b []byte) (*Diag, *Day, error) {
	txt := capLog(decodeLog(b))
	key := ""
	if c, err := loadCred(); err == nil {
		key = c.ApiKey
	}
	if taskID == "" {
		return diagnosticar(key, nil, txt), nil, nil
	}
	day, err := carregarDia(cfg, data)
	if err != nil {
		return nil, nil, err
	}
	for i := range day.Tasks {
		t := &day.Tasks[i]
		if t.ID != taskID {
			continue
		}
		dest := filepath.Join(cfg.Pasta, "logs", day.Date, nomeArquivo(t.Name)+" (anexado).log")
		os.MkdirAll(filepath.Dir(dest), 0755)
		os.WriteFile(dest, b, 0644)
		t.Log = LogInfo{Available: true, Text: txt, Source: "anexado manualmente", File: dest}
		t.Diag = diagnosticar(key, t, txt)
		if _, err := salvarDia(cfg, day); err != nil {
			return nil, nil, err
		}
		return t.Diag, day, nil
	}
	return nil, nil, errors.New("task não encontrada nesse dia")
}

// ---------- configuração e credencial ----------

func cfgDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = exeDir
	}
	p := filepath.Join(d, "QlikMonitor")
	os.MkdirAll(p, 0700)
	return p
}

func loadConfig() (*Config, error) {
	b, err := os.ReadFile(filepath.Join(cfgDir(), "config.json"))
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.Servidor == "" {
		return nil, errors.New("configuração incompleta")
	}
	c.filtro()
	if c.Pasta == "" {
		c.Pasta = `C:\QlikMonitor`
	}
	return &c, nil
}

func saveConfig(c *Config) error {
	c.Servidor = limparServidor(c.Servidor)
	c.Tag = strings.TrimSpace(c.Tag)
	c.Pasta = strings.TrimSpace(c.Pasta)
	if c.Pasta == "" {
		c.Pasta = `C:\QlikMonitor`
	}
	if c.Servidor == "" {
		return errors.New("preencha o endereço da QMC")
	}
	if err := c.filtro().validar(); err != nil {
		return err
	}
	if err := os.MkdirAll(c.Pasta, 0755); err != nil {
		return fmt.Errorf("não consegui criar a pasta %s: %v", c.Pasta, err)
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(cfgDir(), "config.json"), b, 0600)
}

func limparServidor(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	return s
}

func credPath() string { return filepath.Join(cfgDir(), "credencial.dat") }

func loadCred() (*cred, error) {
	b, err := os.ReadFile(credPath())
	if err != nil {
		return nil, err
	}
	d, err := unprotect(b)
	if err != nil {
		return nil, err
	}
	var c cred
	if err := json.Unmarshal(d, &c); err != nil || c.User == "" {
		return nil, errors.New("credencial inválida")
	}
	return &c, nil
}

func saveCred(c *cred) error {
	b, _ := json.Marshal(c)
	e, err := protect(b)
	if err != nil {
		return fmt.Errorf("não consegui proteger a senha: %v", err)
	}
	return os.WriteFile(credPath(), e, 0600)
}

// ---------- utilidades ----------

func hoje() string { return time.Now().Format("2006-01-02") }

func registrarErro(pasta, msg string) {
	f, err := os.OpenFile(filepath.Join(pasta, "erros.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\r\n", time.Now().Format("2006-01-02 15:04:05"), msg)
}
