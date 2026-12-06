package main

import (
	_ "embed"
	"net/http"
)

//go:embed ui/index.html
var embeddedUIHTML []byte

func (e *engine) serveUIHTML() rpcManagementResp {
	return rpcManagementResp{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: embeddedUIHTML,
	}
}
