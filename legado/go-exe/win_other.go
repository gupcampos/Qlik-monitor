//go:build !windows

package main

// Só para compilar e testar fora do Windows.

import "fmt"

func protect(d []byte) ([]byte, error)   { return d, nil }
func unprotect(d []byte) ([]byte, error) { return d, nil }
func abrir(path string)                  { fmt.Println("(abrir)", path) }
func abrirJanela(url string)             { fmt.Println("JANELA", url) }
func mensagem(t, m string)               { fmt.Println(t, m) }
func criarAgenda(nome, hora string) error {
	agendaFake = map[string]any{"existe": true, "hora": hora, "proxima": "12/12/2026 " + hora, "ultima": ""}
	return nil
}
func removerAgenda(nome string) error            { agendaFake = map[string]any{"existe": false}; return nil }
func consultarAgenda(nome string) map[string]any { return agendaFake }

var agendaFake = map[string]any{"existe": false}
