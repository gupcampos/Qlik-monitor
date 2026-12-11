package main

// Conexão com o QRS (Qlik Repository Service) pelo mesmo endereço da QMC.

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"
)

type qlik struct {
	srv, base, ua, xrf string
	user, pass         string
	c                  *http.Client
}

func newQlik(srv, user, pass string) *qlik {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // certificado autoassinado do Qlik
		MaxConnsPerHost: 1,                                     // NTLM precisa da mesma conexão
		Proxy:           nil,
	}
	c := &http.Client{Jar: jar, Transport: tr, Timeout: 180 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &qlik{srv: srv, base: "https://" + srv, ua: "Windows", xrf: "QlikMonitor12345", user: user, pass: pass, c: c}
}

func (q *qlik) url(p string) string {
	sep := "?"
	if strings.Contains(p, "?") {
		sep = "&"
	}
	return q.base + "/qrs" + p + sep + "xrfkey=" + q.xrf
}

func (q *qlik) once(method, u string, form url.Values, auth string) (*http.Response, []byte, error) {
	var rb io.Reader
	if form != nil {
		rb = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, u, rb)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("X-Qlik-Xrfkey", q.xrf)
	req.Header.Set("User-Agent", q.ua)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := q.c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, b, err
}

func authSchemes(r *http.Response) (ntlm, nego bool) {
	for _, v := range r.Header.Values("Www-Authenticate") {
		u := strings.ToUpper(strings.TrimSpace(v))
		if strings.HasPrefix(u, "NTLM") {
			ntlm = true
		}
		if strings.HasPrefix(u, "NEGOTIATE") {
			nego = true
		}
	}
	return
}

func (q *qlik) ntlm(method, u string, form url.Values, scheme string) (*http.Response, []byte, error) {
	r1, b1, err := q.once(method, u, form, scheme+" "+base64.StdEncoding.EncodeToString(ntlmNegotiate()))
	if err != nil {
		return nil, nil, err
	}
	if r1.StatusCode != 401 {
		return r1, b1, nil
	}
	var chal []byte
	for _, v := range r1.Header.Values("Www-Authenticate") {
		f := strings.Fields(v)
		if len(f) == 2 && strings.EqualFold(f[0], scheme) {
			chal, _ = base64.StdEncoding.DecodeString(f[1])
		}
	}
	if chal == nil {
		return r1, b1, nil
	}
	t3, err := ntlmAuthenticate(chal, q.user, q.pass)
	if err != nil {
		return nil, nil, err
	}
	return q.once(method, u, form, scheme+" "+base64.StdEncoding.EncodeToString(t3))
}

// send segue redirecionamentos e responde ao login do Windows quando o Qlik pede.
func (q *qlik) send(method, u string, form url.Values) (*http.Response, []byte, string, error) {
	tried := map[string]bool{}
	for hop := 0; hop < 12; hop++ {
		resp, body, err := q.once(method, u, form, "")
		if err != nil {
			return nil, nil, u, err
		}
		if resp.StatusCode == 401 && !tried[u] {
			if n, g := authSchemes(resp); n || g {
				tried[u] = true
				scheme := "NTLM"
				if !n {
					scheme = "Negotiate"
				}
				resp, body, err = q.ntlm(method, u, form, scheme)
				if err != nil {
					return nil, nil, u, err
				}
			}
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := resp.Header.Get("Location")
			if loc == "" {
				return resp, body, u, nil
			}
			nu, err := resp.Request.URL.Parse(loc)
			if err != nil {
				return nil, nil, u, err
			}
			u = nu.String()
			if method == "POST" {
				method, form = "GET", nil
			}
			continue
		}
		return resp, body, u, nil
	}
	return nil, nil, u, errors.New("o Qlik redirecionou vezes demais")
}

func (q *qlik) about() bool {
	resp, b, _, err := q.send("GET", q.url("/about"), nil)
	if err != nil || resp.StatusCode != 200 {
		return false
	}
	var a map[string]any
	if json.Unmarshal(b, &a) != nil {
		return false
	}
	_, ok := a["buildVersion"]
	return ok
}

// login tenta o login do Windows e, se o Qlik recusar, a tela de login (formulário).
func (q *qlik) login() (string, error) {
	q.ua = "Windows"
	if q.about() {
		return "login do Windows", nil
	}
	q.ua = "Mozilla/5.0 (Windows NT 10.0; QlikMonitor)"
	resp, _, final, err := q.send("GET", q.url("/about"), nil)
	if err != nil {
		return "", fmt.Errorf("não consegui acessar https://%s (%v). Confira o endereço da QMC e se você está na rede da empresa/VPN", q.srv, err)
	}
	if !strings.Contains(strings.ToLower(final), "forms_authentication") {
		return "", fmt.Errorf("o Qlik recusou o usuário %s e não mostrou a tela de login (HTTP %d). Confira usuário e senha (opção 6)", q.user, resp.StatusCode)
	}
	if _, _, _, err = q.send("POST", final, url.Values{"username": {q.user}, "pwd": {q.pass}}); err != nil {
		return "", fmt.Errorf("falha ao enviar a tela de login: %v", err)
	}
	if q.about() {
		return "tela de login", nil
	}
	return "", fmt.Errorf("o Qlik recusou o usuário ou a senha de %s. Use a opção 6 para corrigir", q.user)
}

func (q *qlik) getBytes(p string) ([]byte, error) {
	resp, b, _, err := q.send("GET", q.url(p), nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		s := strings.TrimSpace(string(b))
		if len(s) > 200 {
			s = s[:200]
		}
		return nil, fmt.Errorf("o QRS respondeu HTTP %d em %s %s", resp.StatusCode, strings.SplitN(p, "?", 2)[0], s)
	}
	return b, nil
}

func (q *qlik) getJSON(p string, v any) error {
	b, err := q.getBytes(p)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("resposta inesperada do QRS em %s: %v", strings.SplitN(p, "?", 2)[0], err)
	}
	return nil
}

type qrsTask struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Enabled            bool   `json:"enabled"`
	ModifiedByUserName string `json:"modifiedByUserName"`
	Path               string `json:"path"`
	UserDirectory      *struct {
		Name string `json:"name"`
	} `json:"userDirectory"`
	App *struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Stream *struct {
			Name string `json:"name"`
		} `json:"stream"`
	} `json:"app"`
	Tags []struct {
		Name string `json:"name"`
	} `json:"tags"`
	CustomProperties []struct {
		Value      string `json:"value"`
		Definition struct {
			Name string `json:"name"`
		} `json:"definition"`
	} `json:"customProperties"`
	Operational struct {
		Last struct {
			Status            int    `json:"status"`
			StartTime         string `json:"startTime"`
			StopTime          string `json:"stopTime"`
			Duration          int64  `json:"duration"`
			FileReferenceID   string `json:"fileReferenceID"`
			ScriptLogLocation string `json:"scriptLogLocation"`
			Details           []struct {
				Message string `json:"message"`
			} `json:"details"`
		} `json:"lastExecutionResult"`
	} `json:"operational"`
	tipo string
}

// tarefas lista as tasks dos tipos pedidos (recarga, programa externo, sincronização de usuários).
func (q *qlik) tarefas(tipos []string) ([]qrsTask, error) {
	var all []qrsTask
	for _, tp := range tipos {
		var ts []qrsTask
		if err := q.getJSON(tipoEndpoint[tp], &ts); err != nil {
			if tp != "reload" && strings.Contains(err.Error(), "HTTP 404") {
				continue // versão do Qlik sem esse tipo de task
			}
			return nil, err
		}
		for i := range ts {
			ts[i].tipo = tp
		}
		all = append(all, ts...)
	}
	return all, nil
}

// donosApps: id do app -> "DOMINIO\usuario (Nome)", para o filtro de dono.
func (q *qlik) donosApps() (map[string]string, error) {
	var apps []struct {
		ID    string `json:"id"`
		Owner struct {
			UserID        string `json:"userId"`
			UserDirectory string `json:"userDirectory"`
			Name          string `json:"name"`
		} `json:"owner"`
	}
	if err := q.getJSON("/app/full", &apps); err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, a := range apps {
		m[a.ID] = a.Owner.UserDirectory + `\` + a.Owner.UserID + " (" + a.Owner.Name + ")"
	}
	return m, nil
}

type catalogo struct {
	Tags    []string         `json:"tags"`
	Streams []string         `json:"streams"`
	Props   []map[string]any `json:"props"`
	Tasks   []map[string]any `json:"tasks"`
	raw     []qrsTask
}

// catalogo: o que a tela precisa para montar os filtros (tags, streams, propriedades e tasks).
func (q *qlik) catalogo() (*catalogo, error) {
	c := &catalogo{Tags: []string{}, Streams: []string{}, Props: []map[string]any{}, Tasks: []map[string]any{}}
	var named []struct {
		Name string `json:"name"`
	}
	if err := q.getJSON("/tag", &named); err == nil {
		for _, n := range named {
			c.Tags = append(c.Tags, n.Name)
		}
	}
	named = nil
	if err := q.getJSON("/stream", &named); err == nil {
		for _, n := range named {
			c.Streams = append(c.Streams, n.Name)
		}
	}
	var defs []struct {
		Name         string   `json:"name"`
		ChoiceValues []string `json:"choiceValues"`
		ObjectTypes  []string `json:"objectTypes"`
	}
	if err := q.getJSON("/custompropertydefinition/full", &defs); err == nil {
		for _, d := range defs {
			for _, o := range d.ObjectTypes {
				if strings.HasSuffix(o, "Task") {
					c.Props = append(c.Props, map[string]any{"nome": d.Name, "valores": d.ChoiceValues})
					break
				}
			}
		}
	}
	all, err := q.tarefas(tipoOrdem)
	if err != nil {
		return nil, err
	}
	c.raw = all
	for i := range all {
		t := &all[i]
		var tags []string
		for _, tg := range t.Tags {
			tags = append(tags, tg.Name)
		}
		c.Tasks = append(c.Tasks, map[string]any{"id": t.ID, "nome": t.Name, "tipo": tipoNome[t.tipo], "app": t.assoc(), "stream": t.stream(),
			"tags": tags, "habilitada": t.Enabled, "status": statusNomes[t.Operational.Last.Status], "statusCode": t.Operational.Last.Status})
	}
	return c, nil
}

// scriptLog baixa o log da última execução; se o QRS falhar, tenta ler o arquivo direto.
func (q *qlik) scriptLog(t qrsTask) ([]byte, string, error) {
	r := t.Operational.Last
	if t.tipo != "" && t.tipo != "reload" {
		return nil, "", errors.New("tasks de " + strings.ToLower(tipoNome[t.tipo]) + " não geram log de script no Qlik")
	}
	var qerr error
	ref := strings.TrimSpace(r.FileReferenceID)
	if ref == "" || ref == "00000000-0000-0000-0000-000000000000" {
		qerr = errors.New("a execução não tem referência de log no QRS")
	} else {
		var tok struct {
			Value string `json:"value"`
		}
		if err := q.getJSON("/reloadtask/"+t.ID+"/scriptlog?fileReferenceId="+url.QueryEscape(ref), &tok); err != nil {
			qerr = err
		} else if tok.Value == "" {
			qerr = errors.New("o QRS não liberou o download do log")
		} else if b, err := q.getBytes("/download/reloadtask/" + tok.Value + "/scriptlog.txt"); err != nil {
			qerr = err
		} else {
			return b, "QRS", nil
		}
	}
	if loc := strings.TrimSpace(r.ScriptLogLocation); loc != "" {
		if b, err := os.ReadFile(loc); err == nil {
			return b, "pasta de logs", nil
		}
	}
	return nil, "", qerr
}
