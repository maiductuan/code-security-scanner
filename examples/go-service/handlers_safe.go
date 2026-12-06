package main

import (
	"database/sql"
	"net/http"
	"os"
	"os/exec"
)

// 1. Safe Parameterized SQL Query
func GetOrderSafe(db *sql.DB, orderID string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM orders WHERE id = $1", orderID)
}


// 2. Safe Static Command Execution
func RunToolSafe() ([]byte, error) {
	return exec.Command("ls", "-la").Output()
}


// 3. Safe Static Redirect
func RedirectNextSafe(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}


// 4. Environment Variable Password Lookup
func ConnectDBSafe() string {
	return os.Getenv("DB_PASSWORD")
}
