package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

// 1. SQL Injection via fmt.Sprintf (SEC-INJ-001)
func GetOrderUnsafe(db *sql.DB, orderID string) (*sql.Rows, error) {
	query := fmt.Sprintf("SELECT * FROM orders WHERE id = %s", orderID)
	return db.Query(query)
}


// 2. Command Injection via sh -c (SEC-INJ-003)
func RunToolUnsafe(userCmd string) ([]byte, error) {
	return exec.Command("sh", "-c", userCmd).Output()
}


// 3. Open Redirect via query param (SEC-TAINT-REDIRECT)
func RedirectNextUnsafe(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound)
}


// 4. Hardcoded DB Password (SEC-SEC-001)
func ConnectDBUnsafe() string {
	const db_password = "prod_go_secret_99"
	return db_password
}
