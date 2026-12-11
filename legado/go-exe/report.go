package main

// Relatório HTML (abre no navegador, funciona offline).

import (
	"fmt"
	"html/template"
	"os"
	"sort"
	"strings"
	"time"
)

type taskView struct {
	*Task
	Kind, Label, Inicio, Dur string
	LogOK, LogMissing        bool
	LogTail                  string
}

type reportData struct {
	Title, Sub, Gerado string
	Big                string
	Bad                bool
	Verdict            string
	Counts             []struct {
		N   int
		L   string
		Red bool
	}
	Tasks      []taskView
	NoLog      int
	Avulso     *Diag
	AvulsoNome string
	AvulsoLog  string
	Erro       string
	Pasta      string
}

func fmtTime(s string) string {
	t := parseT(s)
	if t.IsZero() {
		return "—"
	}
	return t.Format("02/01 15:04")
}

func fmtDur(ms int64) string {
	if ms <= 0 {
		return ""
	}
	s := ms / 1000
	if s < 60 {
		return fmt.Sprintf("%d s", s)
	}
	return fmt.Sprintf("%d min %02d s", s/60, s%60)
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "...\n" + strings.ToValidUTF8(s[len(s)-n:], "")
}

func escreverRelatorio(path string, d *Day) error {
	ord := map[string]int{"fail": 0, "notrun": 1, "skip": 2, "run": 3, "ok": 4}
	labels := map[string]string{"fail": "Falhou", "notrun": "Não rodou hoje", "skip": "Pulada", "run": "Em execução", "ok": "Sucesso"}
	n := map[string]int{}
	var tv []taskView
	noLog := 0
	for i := range d.Tasks {
		t := &d.Tasks[i]
		k := kind(t)
		n[k]++
		v := taskView{Task: t, Kind: k, Label: labels[k], Inicio: fmtTime(t.StartTime), Dur: fmtDur(t.Duration)}
		if k == "fail" {
			v.LogOK = t.Log.Available && t.Log.Text != ""
			v.LogMissing = !v.LogOK
			if v.LogMissing {
				noLog++
			}
			if v.LogOK {
				v.LogTail = tail(t.Log.Text, 60000)
			}
		}
		tv = append(tv, v)
	}
	sort.SliceStable(tv, func(i, j int) bool {
		if ord[tv[i].Kind] != ord[tv[j].Kind] {
			return ord[tv[i].Kind] < ord[tv[j].Kind]
		}
		return strings.ToLower(tv[i].Name) < strings.ToLower(tv[j].Name)
	})
	bad := n["fail"] + n["notrun"] + n["skip"]
	rd := reportData{
		Title:  "Cargas Qlik · " + dataBR(d.Date),
		Sub:    fmt.Sprintf("Tag “%s” · %s", d.Tag, d.Server),
		Gerado: fmtTime(d.GeneratedAt), Tasks: tv, NoLog: noLog, Bad: bad > 0,
	}
	if bad > 0 {
		rd.Big = fmt.Sprint(bad)
		rd.Verdict = fmt.Sprintf("%d de %d tasks precisam de atenção", bad, len(tv))
	} else {
		rd.Big = "✓"
		rd.Verdict = fmt.Sprintf("Todas as %d tasks rodaram com sucesso", len(tv))
	}
	if len(tv) == 0 {
		rd.Verdict = "Nenhuma task atende aos filtros"
	}
	rd.Counts = []struct {
		N   int
		L   string
		Red bool
	}{{n["fail"], "Falharam", n["fail"] > 0}, {n["ok"], "Sucesso", false}, {n["notrun"], "Não rodaram hoje", false}, {n["skip"], "Puladas", false}}
	return render(path, rd)
}

func escreverRelatorioAvulso(path, nome, txt string, d *Diag) error {
	return render(path, reportData{Title: "Análise de log · " + nome, Sub: "Log anexado manualmente", Gerado: time.Now().Format("02/01 15:04"), Avulso: d, AvulsoNome: nome, AvulsoLog: tail(txt, 60000)})
}

func escreverRelatorioErro(path, msg string, cfg *Config) error {
	sub := ""
	pasta := ""
	if cfg != nil {
		sub = fmt.Sprintf("Tasks: %s · %s", cfg.filtro().descricao(), cfg.Servidor)
		pasta = cfg.Pasta
	}
	return render(path, reportData{Title: "Cargas Qlik · " + dataBR(hoje()), Sub: sub, Gerado: time.Now().Format("02/01 15:04"), Erro: msg, Pasta: pasta, Big: "!", Bad: true, Verdict: "A verificação de hoje não conseguiu rodar"})
}

func dataBR(d string) string {
	t, err := time.Parse("2006-01-02", d)
	if err != nil {
		return d
	}
	return t.Format("02/01/2006")
}

func render(path string, rd reportData) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("não consegui criar o relatório %s: %v", path, err)
	}
	defer f.Close()
	return tpl.Execute(f, rd)
}

var tpl = template.Must(template.New("r").Funcs(template.FuncMap{"inc": func(i int) int { return i + 1 }}).Parse(`<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{color-scheme:light dark;--bg:light-dark(#d5dbe0,#16191c);--panel:light-dark(#fff,#1f2327);--ink:light-dark(#0b0c0d,#eef1f3);--mute:light-dark(#4a5560,#9aa4ad);--line:light-dark(#b6bfc7,#30363c);--red:#e8251a;--redbg:light-dark(#fde7e5,#3a1714);--amb:light-dark(#9a5b00,#f2b13c);--ambbg:light-dark(#fff3dc,#33270f)}
*{box-sizing:border-box;min-width:0}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
h1,h2,h3{font-family:"Segoe UI Semibold","Segoe UI",sans-serif;line-height:1.1;margin:0}
.wrap{max-width:1240px;margin:0 auto;padding:0 20px}
.top{background:var(--ink);color:var(--panel)}.top .wrap{padding-block:18px}.top h1{font-size:clamp(24px,3.4vw,34px)}.top p{margin:4px 0 0;opacity:.75;font-size:14px}
.board{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,3fr);gap:20px;padding-block:24px}@media(max-width:900px){.board{grid-template-columns:minmax(0,1fr)}}
.ro{background:var(--panel);border-radius:10px;padding:24px;align-self:start}
.big{font:700 clamp(64px,11vw,120px)/.9 "Segoe UI",sans-serif;margin:6px 0}.big.bad{color:var(--red)}
.verdict{font-size:22px;font-weight:600;line-height:1.2;margin-bottom:18px}
.counts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1px;background:var(--line);border:1px solid var(--line);border-radius:8px;overflow:hidden}
.counts div{background:var(--panel);padding:12px 14px}.counts b{display:block;font-size:28px;line-height:1.1}.counts span{font-size:13px;color:var(--mute)}
.note{font-size:13px;color:var(--mute)}
.list{display:flex;flex-direction:column;gap:8px}
.task{background:var(--panel);border-radius:8px;border-left:6px solid var(--line)}.task.fail{border-left-color:var(--red)}.task.notrun,.task.skip{border-left-color:var(--amb)}.task.ok{border-left-color:var(--ink)}
.task>summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 14px;padding:12px 16px}.task>summary::-webkit-details-marker{display:none}
.tn{font-weight:600;overflow-wrap:anywhere}.tm{font-size:13px;color:var(--mute)}
.badge{font-size:13px;font-weight:600;padding:3px 10px;border-radius:20px;align-self:start;white-space:nowrap;border:1px solid var(--line)}
.fail .badge{background:var(--red);color:#fff;border-color:var(--red)}.notrun .badge,.skip .badge{background:var(--ambbg);color:var(--amb);border-color:transparent}
.tb{padding:0 16px 16px;display:flex;flex-direction:column;gap:12px}
.msgs{margin:0;padding-left:18px;font-size:14px}
.warn{background:var(--ambbg);border-radius:6px;padding:10px 14px;font-size:14px}.warn b{color:var(--amb)}
.err{background:var(--redbg);border-radius:8px;padding:16px 18px}
.diag{border:1.5px solid var(--line);border-radius:8px;padding:14px 16px}.diag h3{font-size:17px;margin-bottom:6px}.diag h3 small{font-weight:400;font-size:13px;color:var(--mute)}
.diag p{margin:4px 0}.diag ol{margin:6px 0;padding-left:20px}
pre{font:12px/1.5 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0}
.diag pre{background:var(--redbg);padding:8px 10px;border-radius:6px}
.lv{max-height:420px;overflow:auto;background:var(--bg);border-radius:6px;padding:10px;white-space:pre}
details.log>summary{cursor:pointer;font-size:14px;font-weight:600}
code{font:13px Consolas,monospace}
</style></head><body>
<header class="top"><div class="wrap"><h1>{{.Title}}</h1><p>{{.Sub}}{{if .Gerado}} · gerado em {{.Gerado}}{{end}}</p></div></header>
{{define "diag"}}<div class="diag"><h3>{{.Categoria}} <small>{{if eq .Fonte "Claude"}}análise do Claude{{else}}diagnóstico por regras{{end}}{{if .Confianca}} · confiança {{.Confianca}}{{end}}</small></h3>
<p>{{.Causa}}</p>{{if .Trecho}}<pre>{{.Trecho}}</pre>{{end}}
{{if .Solucao}}<p><b>Como resolver</b></p><ol>{{range .Solucao}}<li>{{.}}</li>{{end}}</ol>{{end}}
{{if .Prevencao}}<p><b>Para não repetir:</b> {{.Prevencao}}</p>{{end}}</div>{{end}}
{{if .Avulso}}
<main class="wrap" style="padding-block:24px;display:flex;flex-direction:column;gap:16px">
<div class="ro">{{template "diag" .Avulso}}</div>
<details class="log ro"><summary>Ver log ({{.AvulsoNome}})</summary><pre class="lv">{{.AvulsoLog}}</pre></details>
</main>
{{else if .Erro}}
<main class="wrap" style="padding-block:24px">
<div class="ro"><div class="big bad">!</div><div class="verdict">{{.Verdict}}</div>
<div class="err"><b>Motivo:</b> {{.Erro}}</div>
<p class="note">Abra o qlik-monitor.exe e clique em “Verificar agora” para tentar de novo. Os erros ficam registrados em {{if .Pasta}}<code>{{.Pasta}}\erros.log</code>{{else}}erros.log{{end}}.</p></div>
</main>
{{else}}
<main class="wrap board">
<section class="ro">
<div class="big{{if .Bad}} bad{{end}}">{{.Big}}</div><div class="verdict">{{.Verdict}}</div>
<div class="counts">{{range .Counts}}<div><b{{if .Red}} style="color:var(--red)"{{end}}>{{.N}}</b><span>{{.L}}</span></div>{{end}}
<div style="grid-column:1/-1"><b style="font-size:18px">{{if .NoLog}}{{.NoLog}} falha(s) sem log{{else}}Logs de todas as falhas disponíveis{{end}}</b><span>Para anexar um log: abra o qlik-monitor.exe e use “Anexar log” no cartão da task.</span></div></div>
<p class="note">Este relatório e o JSON do dia ficam na pasta de saída. O JSON pode ser importado na página “Monitor de cargas Qlik”.</p>
</section>
<section class="list">
{{range .Tasks}}
<details class="task {{.Kind}}"{{if eq .Kind "fail"}} open{{end}}>
<summary><span class="tn">{{.Name}}</span><span class="badge">{{.Label}}</span><span class="tm">{{if and .Tipo (ne .Tipo "Recarga")}}{{.Tipo}} · {{end}}{{.App}}{{if .Stream}} · {{.Stream}}{{end}} · início {{.Inicio}}{{if .Dur}} · {{.Dur}}{{end}}</span></summary>
<div class="tb">
{{if .Details}}<ul class="msgs">{{range .Details}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .LogOK}}<p class="note" style="margin:0">{{if eq .Log.Source "anexado manualmente"}}Log anexado manualmente{{else}}Log baixado via {{.Log.Source}}{{end}} · <code>{{.Log.File}}</code></p>{{end}}
{{if .LogMissing}}<div class="warn"><b>Log indisponível.</b> {{if .Log.Error}}{{.Log.Error}}.{{else}}Não foi possível baixar o log.{{end}} O diagnóstico usa só as mensagens da QMC. Para anexar o log manualmente, use “Anexar log” no qlik-monitor.exe.</div>{{end}}
{{if .Diag}}{{template "diag" .Diag}}{{else}}<p class="note" style="margin:0">Status na QMC: {{.Status}}{{if .StopTime}} · fim {{.StopTime}}{{end}}</p>{{end}}
{{if .LogOK}}<details class="log"><summary>Ver log</summary><pre class="lv">{{.LogTail}}</pre></details>{{end}}
</div></details>
{{end}}
</section>
</main>
{{end}}
</body></html>`))
