package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	password:="correct horse battery staple"
	hash,err:=hashPassword(password)
	if err!=nil { t.Fatal(err) }
	if !verifyPassword(hash,password) { t.Fatal("expected password hash to verify") }
	if verifyPassword(hash,"incorrect password") { t.Fatal("incorrect password unexpectedly verified") }
}

func TestPasswordLengthValidation(t *testing.T) {
	if _,err:=hashPassword("short");err==nil { t.Fatal("expected short password to be rejected") }
	if _,err:=hashPassword(string(make([]byte,129)));err==nil { t.Fatal("expected oversized password to be rejected") }
}

func TestRateLimiter(t *testing.T) {
	limiter:=newRateLimiter()
	handler:=limiter.limit(2,time.Minute,http.HandlerFunc(func(w http.ResponseWriter,_ *http.Request){w.WriteHeader(http.StatusNoContent)}))
	for i:=0;i<2;i++ {
		recorder:=httptest.NewRecorder()
		request:=httptest.NewRequest(http.MethodPost,"/api/v1/auth/login",nil)
		request.RemoteAddr="192.0.2.10:1234"
		handler.ServeHTTP(recorder,request)
		if recorder.Code!=http.StatusNoContent { t.Fatalf("request %d: expected 204, got %d",i+1,recorder.Code) }
	}
	recorder:=httptest.NewRecorder()
	request:=httptest.NewRequest(http.MethodPost,"/api/v1/auth/login",nil)
	request.RemoteAddr="192.0.2.10:1234"
	handler.ServeHTTP(recorder,request)
	if recorder.Code!=http.StatusTooManyRequests { t.Fatalf("expected 429, got %d",recorder.Code) }
	if recorder.Header().Get("Retry-After")=="" { t.Fatal("expected Retry-After header") }
}

func TestCleanFilename(t *testing.T) {
	if got:=cleanFilename("../../private\\report.txt");got!="report.txt" { t.Fatalf("unexpected sanitized filename %q",got) }
}
