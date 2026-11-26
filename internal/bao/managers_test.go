package bao

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagersReady(t *testing.T) {
	svc := `[{"Node":{"Node":"m1"},"Checks":[{"Status":"passing"},{"Status":"passing"}]},{"Node":{"Node":"m2"},"Checks":[{"Status":"passing"},{"Status":"critical"}]}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "catalog/nodes") {
			w.Write([]byte(`[{"Node":"m1"},{"Node":"m2"},{"Node":"m3"}]`))
			return
		}
		w.Write([]byte(svc))
	}))
	defer srv.Close()
	old := consulAPI
	consulAPI = srv.URL + "/v1/"
	defer func() { consulAPI = old }()
	err := ManagersReady(context.Background())
	if err == nil || !strings.Contains(err.Error(), "m2, m3") || strings.Contains(err.Error(), "m1") {
		t.Fatalf("got %v", err)
	}
	svc = `[{"Node":{"Node":"m1"},"Checks":[{"Status":"passing"}]},{"Node":{"Node":"m2"},"Checks":[{"Status":"passing"}]},{"Node":{"Node":"m3"},"Checks":[{"Status":"passing"}]}]`
	if err := ManagersReady(context.Background()); err != nil {
		t.Fatal(err)
	}
}
