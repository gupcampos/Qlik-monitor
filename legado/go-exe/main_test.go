package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMD4(t *testing.T) {
	for in, want := range map[string]string{"": "31d6cfe0d16ae931b73c59d7e0c089c0", "abc": "a448017aaf21d8525fc10ae87aa6729d", "12345678901234567890123456789012345678901234567890123456789012345678901234567890": "e33b4ddc9c38f2199c3e7b164fcc0536"} {
		h := md4sum([]byte(in))
		if got := hex.EncodeToString(h[:]); got != want {
			t.Fatalf("md4(%q)=%s want %s", in, got, want)
		}
	}
	h := md4sum(utf16le("Password"))
	if hex.EncodeToString(h[:]) != "a4f49c406510bdcab6824ee7c30fd852" {
		t.Fatal("NT hash errado")
	}
}

// Vetor do MS-NLMP 4.2.4 (NTLMv2)
func TestNTLMv2Vector(t *testing.T) {
	ntowf := ntowfv2("User", "Password", "Domain")
	if hex.EncodeToString(ntowf) != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatalf("NTOWFv2 %x", ntowf)
	}
	srv, _ := hex.DecodeString("0123456789abcdef")
	cc, _ := hex.DecodeString("aaaaaaaaaaaaaaaa")
	ti, _ := hex.DecodeString("02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000")
	temp := ntv2temp(make([]byte, 8), cc, ti)
	if p := hex.EncodeToString(ntProof(ntowf, srv, temp)); p != "68cd0ab851e51c96aabc927bebef6a1c" {
		t.Fatalf("NTProofStr %s", p)
	}
}

// Servidor que imita o proxy/QRS do Qlik.
func fakeQlik(t *testing.T, mode string) *httptest.Server {
	const user, pass = `EMPRESA\joao`, "S3nha!"
	authed := map[string]bool{}
	iniciadas := map[string]time.Time{} // task -> quando o "Start" foi pedido
	logTxt := "\xff\xfe" + string(utf16le("20261211T060151 LOAD * FROM [lib://QVDs/Clientes.qvd] (qvd)\r\n20261211T060151 Error: Cannot open file: 'lib://QVDs/Clientes.qvd'\r\nExecution Failed\r\n"))
	var srv *httptest.Server
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("xrfkey") != "" && r.Header.Get("X-Qlik-Xrfkey") != r.URL.Query().Get("xrfkey") {
			w.WriteHeader(400)
			return
		}
		c, _ := r.Cookie("X-Qlik-Session")
		ok := c != nil && authed[c.Value]
		p := r.URL.Path
		switch {
		case p == "/internal_forms_authentication/":
			if r.Method == "GET" {
				w.Write([]byte("<form method=post>login</form>"))
				return
			}
			r.ParseForm()
			if r.Form.Get("username") == user && r.Form.Get("pwd") == pass {
				authed["s1"] = true
				http.SetCookie(w, &http.Cookie{Name: "X-Qlik-Session", Value: "s1", Path: "/"})
				http.Redirect(w, r, r.URL.Query().Get("targetId"), 302)
				return
			}
			w.Write([]byte("<form>login invalido</form>"))
			return
		case p == "/internal_windows_authentication/":
			a := r.Header.Get("Authorization")
			if a == "" {
				w.Header().Add("Www-Authenticate", "Negotiate")
				w.Header().Add("Www-Authenticate", "NTLM")
				w.WriteHeader(401)
				return
			}
			tok, _ := base64.StdEncoding.DecodeString(strings.Fields(a)[1])
			typ := binary.LittleEndian.Uint32(tok[8:])
			if typ == 1 {
				ch := make([]byte, 48)
				copy(ch, "NTLMSSP\x00")
				binary.LittleEndian.PutUint32(ch[8:], 2)
				binary.LittleEndian.PutUint32(ch[20:], nfUnicode|nfNTLM|nfExtSec)
				copy(ch[24:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
				ti := append(append([]byte{2, 0, 14, 0}, utf16le("EMPRESA")...), 0, 0, 0, 0)
				binary.LittleEndian.PutUint16(ch[40:], uint16(len(ti)))
				binary.LittleEndian.PutUint32(ch[44:], 48)
				ch = append(ch, ti...)
				w.Header().Set("Www-Authenticate", "NTLM "+base64.StdEncoding.EncodeToString(ch))
				w.WriteHeader(401)
				return
			}
			// type 3: verifica o NTProofStr
			sb := func(o int) []byte {
				l := int(binary.LittleEndian.Uint16(tok[o:]))
				off := int(binary.LittleEndian.Uint32(tok[o+4:]))
				return tok[off : off+l]
			}
			nt := sb(20)
			dom, name := splitUser(user)
			proof := ntProof(ntowfv2(name, pass, dom), []byte{1, 2, 3, 4, 5, 6, 7, 8}, nt[16:])
			if string(proof) != string(nt[:16]) || string(sb(36)) != string(utf16le("joao")) {
				w.WriteHeader(401)
				return
			}
			authed["s2"] = true
			http.SetCookie(w, &http.Cookie{Name: "X-Qlik-Session", Value: "s2", Path: "/"})
			http.Redirect(w, r, r.URL.Query().Get("targetId"), 302)
			return
		}
		if !ok {
			target := srv.URL + r.URL.RequestURI()
			if mode == "windows" && strings.Contains(r.UserAgent(), "Windows") {
				http.Redirect(w, r, "/internal_windows_authentication/?targetId="+target, 302)
			} else {
				http.Redirect(w, r, "/internal_forms_authentication/?targetId="+target, 302)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		day := time.Now().UTC().Format("2006-01-02")
		switch {
		case p == "/qrs/about":
			w.Write([]byte(`{"buildVersion":"14.187.3"}`))
		case strings.HasPrefix(p, "/qrs/task/") && strings.HasSuffix(p, "/start"):
			if r.Method != "POST" {
				w.WriteHeader(405)
				return
			}
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/qrs/task/"), "/start")
			if id == "proibida" {
				w.WriteHeader(403)
				return
			}
			iniciadas[id] = time.Now().UTC()
			w.WriteHeader(204)
		case p == "/qrs/reloadtask/full":
			w.Write(simularExecucao(iniciadas, r.URL.Query().Get("filter"), fmt.Sprintf(`[
{"id":"t1","name":"Reload Vendas","enabled":true,"app":{"id":"a1","name":"Vendas","stream":{"name":"Comercial"}},"modifiedByUserName":"EMPRESA\\\\maria","customProperties":[{"value":"Alta","definition":{"name":"Criticidade"}}],"tags":[{"name":"Diario"}],"operational":{"lastExecutionResult":{"status":8,"startTime":"%[1]sT09:00:00.000Z","stopTime":"%[1]sT09:01:00.000Z","duration":60000,"fileReferenceID":"f1","details":[{"message":"Task finished with state FinishedFail"}]}}},
{"id":"t2","name":"Reload Estoque","enabled":true,"app":{"id":"a2","name":"Estoque","stream":{"name":"Operacoes"}},"tags":[{"name":"Diario"}],"operational":{"lastExecutionResult":{"status":8,"startTime":"%[1]sT09:30:00.000Z","stopTime":"%[1]sT09:31:00.000Z","duration":60000,"fileReferenceID":"00000000-0000-0000-0000-000000000000","details":[{"message":"Reload failed: ORA-12170: TNS:Connect timeout occurred"}]}}},
{"id":"t3","name":"Reload RH","enabled":true,"app":{"id":"a3","name":"RH","stream":{"name":"RH"}},"tags":[{"name":"Diario"}],"operational":{"lastExecutionResult":{"status":7,"startTime":"%[1]sT08:00:00.000Z","stopTime":"%[1]sT08:02:00.000Z","duration":120000,"fileReferenceID":"f3","details":[]}}},
{"id":"t5","name":"Teste Homolog","enabled":false,"app":{"id":"a5","name":"Sandbox"},"tags":[{"name":"Dev"}],"operational":{"lastExecutionResult":{"status":8,"startTime":"%[1]sT08:00:00.000Z","duration":1000,"details":[]}}},
{"id":"t4","name":"Reload Antigo","enabled":true,"app":{"id":"a4","name":"X"},"tags":[{"name":"Diario"}],"operational":{"lastExecutionResult":{"status":7,"startTime":"2020-01-01T08:00:00.000Z","stopTime":"2020-01-01T08:02:00.000Z","duration":1000,"details":[]}}}
]`, day)))
		case p == "/qrs/externalprogramtask/full":
			w.Write([]byte(`[{"id":"e1","name":"Copia arquivos","enabled":true,"path":"C:\\\\scripts\\\\copia.bat","tags":[{"name":"Diario"}],"operational":{"lastExecutionResult":{"status":8,"details":[]}}}]`))
		case p == "/qrs/usersynctask/full":
			w.WriteHeader(404)
		case p == "/qrs/tag":
			w.Write([]byte(`[{"name":"Diario"},{"name":"Dev"}]`))
		case p == "/qrs/stream":
			w.Write([]byte(`[{"name":"Comercial"},{"name":"Operacoes"},{"name":"RH"}]`))
		case p == "/qrs/custompropertydefinition/full":
			w.Write([]byte(`[{"name":"Criticidade","choiceValues":["Alta","Baixa"],"objectTypes":["ReloadTask"]},{"name":"Area","objectTypes":["App"]}]`))
		case p == "/qrs/app/full":
			w.Write([]byte(`[{"id":"a1","owner":{"userId":"joao","userDirectory":"EMPRESA","name":"Joao Silva"}},{"id":"a2","owner":{"userId":"ana","userDirectory":"EMPRESA","name":"Ana"}}]`))
		case p == "/qrs/reloadtask/t1/scriptlog":
			w.Write([]byte(`{"value":"tok-1"}`))
		case p == "/qrs/download/reloadtask/tok-1/scriptlog.txt":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte(logTxt))
		default:
			w.WriteHeader(404)
		}
	})
	srv = httptest.NewTLSServer(h)
	return srv
}

func runFlow(t *testing.T, mode string) {
	srv := fakeQlik(t, mode)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	dir := t.TempDir()
	cfg := &Config{Servidor: host, Tag: "Diario", Pasta: dir}
	day, rel, err := verificar(cfg, &cred{User: `EMPRESA\joao`, Pass: "S3nha!"})
	if err != nil {
		t.Fatalf("%s: %v", mode, err)
	}
	if len(day.Tasks) != 4 || day.problemas() != 3 {
		t.Fatalf("tasks=%d problemas=%d", len(day.Tasks), day.problemas())
	}
	t1 := day.Tasks[0]
	if !t1.Log.Available || !strings.Contains(t1.Log.Text, "Cannot open file") || t1.Diag.Categoria != "Arquivo de origem" {
		t.Fatalf("t1 %+v %+v", t1.Log, t1.Diag)
	}
	t2 := day.Tasks[1]
	if t2.Log.Available || !strings.Contains(t2.Log.Error, "Não foi possível baixar o log") || t2.Diag.Categoria != "Conexão / consulta ao banco" {
		t.Fatalf("t2 %+v %+v", t2.Log, t2.Diag)
	}
	if kind(&day.Tasks[3]) != "notrun" || kind(&day.Tasks[2]) != "ok" {
		t.Fatal("kinds")
	}
	b, _ := os.ReadFile(rel)
	h := string(b)
	for _, s := range []string{"Log indisponível", "Arquivo de origem", "3 de 4 tasks precisam", "Não rodou hoje", "Cannot open file"} {
		if !strings.Contains(h, s) {
			t.Fatalf("relatório sem %q", s)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "qlik-monitor-"+day.Date+".json")); err != nil {
		t.Fatal(err)
	}
	// senha errada
	q := newQlik(host, `EMPRESA\joao`, "errada")
	if _, err := q.login(); err == nil {
		t.Fatal("login com senha errada passou")
	}
	os.WriteFile("/tmp/relatorio-"+mode+".html", b, 0644)
}

func TestFluxoFormulario(t *testing.T) { runFlow(t, "forms") }
func TestFluxoWindows(t *testing.T)    { runFlow(t, "windows") }

func TestAvulso(t *testing.T) {
	d := diagRegras(nil, "linha 1\nSQL##f - SqlState: 08001, ErrorCode: 17, ErrorMsg: [Microsoft][ODBC SQL Server Driver] SQL Server does not exist or access denied\nExecution Failed")
	if d.Categoria != "Conexão / consulta ao banco" || d.Trecho == "" {
		t.Fatalf("%+v", d)
	}
	if err := escreverRelatorioAvulso("/tmp/avulso.html", "x.log", "abc", d); err != nil {
		t.Fatal(err)
	}
}

func TestFiltros(t *testing.T) {
	srv := fakeQlik(t, "forms")
	defer srv.Close()
	q := newQlik(strings.TrimPrefix(srv.URL, "https://"), `EMPRESA\joao`, "S3nha!")
	if _, err := q.login(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		f    Filtro
		want string
	}{
		{Filtro{Tags: []string{"diario"}}, "t1,t2,t3,t4"},
		{Filtro{}, "t1,t2,t3,t5,t4"},
		{Filtro{Tags: []string{"Diario", "Dev"}}, "t1,t2,t3,t5,t4"},
		{Filtro{Tags: []string{"Diario", "Dev"}, TagsTodas: true}, ""},
		{Filtro{Nome: "reload", NomeModo: "comeca", Excluir: "rh, antigo"}, "t1,t2"},
		{Filtro{Nome: "^reload (v|e)", NomeModo: "regex"}, "t1,t2"},
		{Filtro{Stream: "comer"}, "t1"},
		{Filtro{Dono: "ana"}, "t2"},
		{Filtro{Habilitada: "nao"}, "t5"},
		{Filtro{Status: []string{"sucesso"}}, "t3,t4"},
		{Filtro{Props: []PropFiltro{{Nome: "criticidade", Valor: "alta"}}}, "t1"},
		{Filtro{Props: []PropFiltro{{Nome: "Criticidade"}}}, "t1"},
		{Filtro{ModificadaPor: "maria"}, "t1"},
		{Filtro{Tipos: []string{"reload", "external", "usersync"}, Tags: []string{"Diario"}}, "t1,t2,t3,t4,e1"},
		{Filtro{Modo: "selecao", IDs: []string{"t5", "e1"}}, "t5,e1"},
	}
	for i, c := range cases {
		ts, err := q.selecionar(&c.f)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, x := range ts {
			ids = append(ids, x.ID)
		}
		if got := strings.Join(ids, ","); got != c.want {
			t.Errorf("caso %d (%s): %s, queria %s", i, c.f.descricao(), got, c.want)
		}
	}
	cat, err := q.catalogo()
	if err != nil || len(cat.Tags) != 2 || len(cat.Props) != 1 || len(cat.Tasks) != 6 {
		t.Fatalf("catalogo %v %+v", err, cat)
	}
	// task de programa externo: sem log de script, com aviso
	f := &Filtro{Tipos: []string{"external"}}
	ts, _ := q.selecionar(f)
	if _, _, err := q.scriptLog(ts[0]); err == nil || !strings.Contains(err.Error(), "não geram log") {
		t.Fatal(err)
	}
}

// simularExecucao aplica o filtro "id eq X" e, para task iniciada, mostra Started
// nos primeiros 2 s e depois o fim (sucesso; "t1" termina com falha de novo).
func simularExecucao(iniciadas map[string]time.Time, filtro, corpo string) []byte {
	var ts []map[string]any
	if err := json.Unmarshal([]byte(corpo), &ts); err != nil {
		panic(err)
	}
	saida := []map[string]any{}
	for _, t := range ts {
		id, _ := t["id"].(string)
		if filtro != "" && filtro != "id eq "+id {
			continue
		}
		if quando, ok := iniciadas[id]; ok {
			r := t["operational"].(map[string]any)["lastExecutionResult"].(map[string]any)
			r["startTime"] = quando.Format("2006-01-02T15:04:05.000Z")
			if time.Since(quando) < 2*time.Second {
				r["status"] = 2
			} else if id == "t1" {
				r["status"] = 8
			} else {
				r["status"] = 7
				r["details"] = []any{}
			}
		}
		saida = append(saida, t)
	}
	b, _ := json.Marshal(saida)
	return b
}
