package handler

import (
	"net/http"

	"github.com/hunterkritik-byte/dropvault-api/pkg/vercelhandler"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	vercelhandler.Handler(w, r)
}
