package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hunterkritik-byte/dropvault-api/internal/config"
)

func TestHealth(t *testing.T) {
	handler := New(nil,nil,nil,config.Config{AllowedOrigins:[]string{"https://app.example.test"}})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet,"/api/v1/health",nil)
	handler.ServeHTTP(recorder,request)
	if recorder.Code!=http.StatusOK { t.Fatalf("expected status %d, got %d",http.StatusOK,recorder.Code) }
	var body map[string]string
	if err:=json.Unmarshal(recorder.Body.Bytes(),&body);err!=nil { t.Fatalf("decode response: %v",err) }
	if body["status"]!="ok" { t.Fatalf("expected status ok, got %q",body["status"]) }
	if recorder.Header().Get("X-Content-Type-Options")!="nosniff" { t.Fatal("security header missing") }
}

func TestCORSRejectsUnlistedOrigin(t *testing.T) {
	handler:=New(nil,nil,nil,config.Config{AllowedOrigins:[]string{"https://app.example.test"}})
	recorder:=httptest.NewRecorder()
	request:=httptest.NewRequest(http.MethodGet,"/api/v1/health",nil)
	request.Header.Set("Origin","https://evil.example")
	handler.ServeHTTP(recorder,request)
	if recorder.Code!=http.StatusForbidden { t.Fatalf("expected forbidden, got %d",recorder.Code) }
}
