package main

import (
	"io"
	"net/http"
)

func exportOrdersHandler(w http.ResponseWriter, r *http.Request) {
	// Missing HTTP client timeout (OPS-RES-001)
	client := &http.Client{}
	req, _ := http.NewRequest("GET", "https://api.example.com/export", nil)
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// Unbounded body read without LimitReader (OPS-OOM-002) & missing defer resp.Body.Close() (OPS-LEAK-001)
	body, _ := io.ReadAll(resp.Body)
	w.Write(body)
}
