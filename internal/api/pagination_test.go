package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"xray-panel-server/internal/dto"
)

// TestListPagination verifies ?page=&page_size= on the list endpoints:
// the page slice is returned, total is the full (filtered) count, the
// default page_size is 50, and page_size is capped at 200.
func TestListPagination(t *testing.T) {
	srv, token, _ := setupTestServer(t)
	h := srv.Handler()

	// Seed three users via the API.
	for i := 1; i <= 3; i++ {
		rec := doRequest(t, h, http.MethodPost, "/api/v1/users", token,
			dto.CreateUserRequest{Name: fmt.Sprintf("PageUser%d", i)}, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /api/v1/users: %d %s", rec.Code, rec.Body.String())
		}
	}

	getUsers := func(query string) dto.UserListResponse {
		t.Helper()
		rec := doRequest(t, h, http.MethodGet, "/api/v1/users"+query, token, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/users%s: %d %s", query, rec.Code, rec.Body.String())
		}
		var env dto.Envelope[dto.UserListResponse]
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		return env.Data
	}

	// Page 1 of 2: total stays 3 while only 2 rows are returned.
	page1 := getUsers("?page=1&page_size=2")
	if page1.Total != 3 || len(page1.Users) != 2 || page1.Page != 1 || page1.PageSize != 2 {
		t.Fatalf("page 1: %+v", page1)
	}
	// Page 2: the remaining row.
	page2 := getUsers("?page=2&page_size=2")
	if page2.Total != 3 || len(page2.Users) != 1 || page2.Page != 2 || page2.PageSize != 2 {
		t.Fatalf("page 2: %+v", page2)
	}
	// Page past the end: empty page, total unchanged.
	page3 := getUsers("?page=3&page_size=2")
	if page3.Total != 3 || len(page3.Users) != 0 {
		t.Fatalf("page 3: %+v", page3)
	}
	// No params: default page_size 50 returns everything.
	def := getUsers("")
	if def.Total != 3 || len(def.Users) != 3 || def.Page != 1 || def.PageSize != 50 {
		t.Fatalf("default page: %+v", def)
	}
	// page_size above the cap clamps to 200.
	capped := getUsers("?page_size=500")
	if capped.PageSize != 200 || len(capped.Users) != 3 {
		t.Fatalf("capped page_size: %+v", capped)
	}
	// Invalid values fall back to defaults.
	invalid := getUsers("?page=abc&page_size=-5")
	if invalid.Page != 1 || invalid.PageSize != 50 || len(invalid.Users) != 3 {
		t.Fatalf("invalid page params: %+v", invalid)
	}
	// The q filter narrows total as well as the page.
	filtered := getUsers("?q=PageUser1&page_size=50")
	if filtered.Total != 1 || len(filtered.Users) != 1 || filtered.Users[0].Name != "PageUser1" {
		t.Fatalf("filtered page: %+v", filtered)
	}

	// Tokens list is paginated too (seed provides the single default token).
	rec := doRequest(t, h, http.MethodGet, "/api/v1/tokens?page=1&page_size=1", token, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/tokens: %d %s", rec.Code, rec.Body.String())
	}
	var tokEnv dto.Envelope[dto.TokenListResponse]
	if err := json.Unmarshal(rec.Body.Bytes(), &tokEnv); err != nil {
		t.Fatal(err)
	}
	if tokEnv.Data.Total != 1 || len(tokEnv.Data.Tokens) != 1 ||
		tokEnv.Data.Page != 1 || tokEnv.Data.PageSize != 1 {
		t.Fatalf("tokens page: %+v", tokEnv.Data)
	}
}
