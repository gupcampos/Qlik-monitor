package main

// Seleção das tasks: os mesmos critérios da lista de tasks da QMC, ou uma lista escolhida à mão.

import (
	"fmt"
	"regexp"
	"strings"
)

type PropFiltro struct {
	Nome  string `json:"nome"`
	Valor string `json:"valor"`
}

type Filtro struct {
	Modo          string       `json:"modo"` // "filtros" ou "selecao"
	IDs           []string     `json:"ids,omitempty"`
	Tipos         []string     `json:"tipos,omitempty"` // reload, external, usersync
	Tags          []string     `json:"tags,omitempty"`
	TagsTodas     bool         `json:"tagsTodas,omitempty"`
	Nome          string       `json:"nome,omitempty"`
	NomeModo      string       `json:"nomeModo,omitempty"` // contem, comeca, termina, igual, regex
	Excluir       string       `json:"excluir,omitempty"`  // termos separados por vírgula
	App           string       `json:"app,omitempty"`
	Stream        string       `json:"stream,omitempty"`
	Dono          string       `json:"dono,omitempty"`
	Habilitada    string       `json:"habilitada,omitempty"` // "", sim, nao
	Status        []string     `json:"status,omitempty"`
	Props         []PropFiltro `json:"props,omitempty"`
	ModificadaPor string       `json:"modificadaPor,omitempty"`
}

var tipoEndpoint = map[string]string{"reload": "/reloadtask/full", "external": "/externalprogramtask/full", "usersync": "/usersynctask/full"}
var tipoNome = map[string]string{"reload": "Recarga", "external": "Programa externo", "usersync": "Sincronização de usuários"}
var tipoOrdem = []string{"reload", "external", "usersync"}

var statusGrupo = map[string][]int{
	"sucesso": {7}, "falha": {8, 11}, "abortada": {4, 5, 6}, "pulada": {9},
	"nunca": {0, 12}, "andamento": {1, 2, 3, 10},
}
var statusGrupoNome = map[string]string{"sucesso": "sucesso", "falha": "falha", "abortada": "abortada", "pulada": "pulada", "nunca": "nunca executou", "andamento": "em andamento"}

func (f *Filtro) tiposBusca() []string {
	if f.Modo == "selecao" {
		return tipoOrdem
	}
	if len(f.Tipos) == 0 {
		return []string{"reload"}
	}
	var out []string
	for _, t := range tipoOrdem {
		for _, x := range f.Tipos {
			if x == t {
				out = append(out, t)
			}
		}
	}
	if len(out) == 0 {
		return []string{"reload"}
	}
	return out
}

func (f *Filtro) precisaDono() bool { return f.Modo != "selecao" && strings.TrimSpace(f.Dono) != "" }

func (f *Filtro) validar() error {
	if f.Modo == "selecao" {
		if len(f.IDs) == 0 {
			return fmt.Errorf("escolha pelo menos uma task na lista")
		}
		return nil
	}
	if f.NomeModo == "regex" && f.Nome != "" {
		if _, err := regexp.Compile("(?i)" + f.Nome); err != nil {
			return fmt.Errorf("expressão regular do nome inválida: %v", err)
		}
	}
	return nil
}

func low(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func (t *qrsTask) assoc() string {
	switch {
	case t.App != nil && t.App.Name != "":
		return t.App.Name
	case t.Path != "":
		return t.Path
	case t.UserDirectory != nil:
		return t.UserDirectory.Name
	}
	return ""
}

func (t *qrsTask) stream() string {
	if t.App != nil && t.App.Stream != nil {
		return t.App.Stream.Name
	}
	return ""
}

func (f *Filtro) match(t *qrsTask, donos map[string]string) bool {
	if f.Modo == "selecao" {
		for _, id := range f.IDs {
			if strings.EqualFold(id, t.ID) {
				return true
			}
		}
		return false
	}
	ok := false
	for _, tp := range f.tiposBusca() {
		if tp == t.tipo {
			ok = true
		}
	}
	if !ok {
		return false
	}
	if len(f.Tags) > 0 {
		has := map[string]bool{}
		for _, tg := range t.Tags {
			has[low(tg.Name)] = true
		}
		n := 0
		for _, w := range f.Tags {
			if has[low(w)] {
				n++
			}
		}
		if (f.TagsTodas && n < len(f.Tags)) || (!f.TagsTodas && n == 0) {
			return false
		}
	}
	if q := low(f.Nome); q != "" {
		nm := low(t.Name)
		switch f.NomeModo {
		case "comeca":
			ok = strings.HasPrefix(nm, q)
		case "termina":
			ok = strings.HasSuffix(nm, q)
		case "igual":
			ok = nm == q
		case "regex":
			re, err := regexp.Compile("(?i)" + strings.TrimSpace(f.Nome))
			ok = err == nil && re.MatchString(t.Name)
		default:
			ok = strings.Contains(nm, q)
		}
		if !ok {
			return false
		}
	}
	for _, x := range strings.Split(f.Excluir, ",") {
		if x = low(x); x != "" && strings.Contains(low(t.Name), x) {
			return false
		}
	}
	if q := low(f.App); q != "" && !strings.Contains(low(t.assoc()), q) {
		return false
	}
	if q := low(f.Stream); q != "" && !strings.Contains(low(t.stream()), q) {
		return false
	}
	if q := low(f.Dono); q != "" {
		if t.App == nil || !strings.Contains(low(donos[t.App.ID]), q) {
			return false
		}
	}
	if f.Habilitada == "sim" && !t.Enabled || f.Habilitada == "nao" && t.Enabled {
		return false
	}
	if len(f.Status) > 0 {
		ok = false
		for _, g := range f.Status {
			for _, c := range statusGrupo[g] {
				if c == t.Operational.Last.Status {
					ok = true
				}
			}
		}
		if !ok {
			return false
		}
	}
	for _, p := range f.Props {
		if low(p.Nome) == "" {
			continue
		}
		ok = false
		for _, cp := range t.CustomProperties {
			if low(cp.Definition.Name) == low(p.Nome) && (low(p.Valor) == "" || low(cp.Value) == low(p.Valor)) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if q := low(f.ModificadaPor); q != "" && !strings.Contains(low(t.ModifiedByUserName), q) {
		return false
	}
	return true
}

// descricao: resumo curto do que está sendo monitorado, para o cabeçalho e o relatório.
func (f *Filtro) descricao() string {
	if f.Modo == "selecao" {
		if len(f.IDs) == 1 {
			return "1 task escolhida"
		}
		return fmt.Sprintf("%d tasks escolhidas", len(f.IDs))
	}
	var p []string
	q := func(s string) string { return "“" + strings.TrimSpace(s) + "”" }
	if len(f.Tags) == 1 {
		p = append(p, "tag "+q(f.Tags[0]))
	} else if len(f.Tags) > 1 {
		var ts []string
		for _, t := range f.Tags {
			ts = append(ts, q(t))
		}
		j := " ou "
		if f.TagsTodas {
			j = " e "
		}
		p = append(p, "tags "+strings.Join(ts, j))
	}
	if strings.TrimSpace(f.Nome) != "" {
		m := map[string]string{"comeca": "começa com", "termina": "termina com", "igual": "igual a", "regex": "regex"}[f.NomeModo]
		if m == "" {
			m = "contém"
		}
		p = append(p, "nome "+m+" "+q(f.Nome))
	}
	if strings.TrimSpace(f.Excluir) != "" {
		p = append(p, "sem "+q(f.Excluir))
	}
	if strings.TrimSpace(f.App) != "" {
		p = append(p, "app "+q(f.App))
	}
	if strings.TrimSpace(f.Stream) != "" {
		p = append(p, "stream "+q(f.Stream))
	}
	if strings.TrimSpace(f.Dono) != "" {
		p = append(p, "dono "+q(f.Dono))
	}
	for _, pr := range f.Props {
		if strings.TrimSpace(pr.Nome) != "" {
			if pr.Valor != "" {
				p = append(p, pr.Nome+" = "+q(pr.Valor))
			} else {
				p = append(p, "com "+q(pr.Nome))
			}
		}
	}
	if f.Habilitada == "sim" {
		p = append(p, "habilitadas")
	} else if f.Habilitada == "nao" {
		p = append(p, "desabilitadas")
	}
	if len(f.Status) > 0 {
		var s []string
		for _, g := range f.Status {
			s = append(s, statusGrupoNome[g])
		}
		p = append(p, "status "+strings.Join(s, "/"))
	}
	if strings.TrimSpace(f.ModificadaPor) != "" {
		p = append(p, "modificada por "+q(f.ModificadaPor))
	}
	tipos := f.tiposBusca()
	if len(tipos) != 1 || tipos[0] != "reload" {
		var s []string
		for _, t := range tipos {
			s = append(s, strings.ToLower(tipoNome[t]))
		}
		p = append([]string{strings.Join(s, " + ")}, p...)
	}
	if len(p) == 0 {
		return "todas as tasks de recarga"
	}
	return strings.Join(p, " · ")
}

// selecionar busca no QRS e aplica o filtro.
func (q *qlik) selecionar(f *Filtro) ([]qrsTask, error) {
	all, err := q.tarefas(f.tiposBusca())
	if err != nil {
		return nil, err
	}
	var donos map[string]string
	if f.precisaDono() {
		if donos, err = q.donosApps(); err != nil {
			return nil, err
		}
	}
	var out []qrsTask
	for i := range all {
		if f.match(&all[i], donos) {
			out = append(out, all[i])
		}
	}
	return out, nil
}
