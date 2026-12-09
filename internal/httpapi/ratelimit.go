package httpapi

import (
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type rateEntry struct { start time.Time; count int }
type rateLimiter struct { mu sync.Mutex; entries map[string]rateEntry }

func newRateLimiter() *rateLimiter { return &rateLimiter{entries:make(map[string]rateEntry)} }

func (l *rateLimiter) limit(max int, window time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		host,_,err:=net.SplitHostPort(r.RemoteAddr)
		if err!=nil { host=r.RemoteAddr }
		route:=r.Pattern
		if route=="" { route=r.URL.Path }
		key:=host+"|"+route
		now:=time.Now()
		l.mu.Lock()
		entry:=l.entries[key]
		if entry.start.IsZero() || now.Sub(entry.start)>=window { entry=rateEntry{start:now} }
		entry.count++
		l.entries[key]=entry
		if len(l.entries)>20000 {
			for k,v:=range l.entries { if now.Sub(v.start)>2*window { delete(l.entries,k) } }
		}
		remaining:=max-entry.count
		l.mu.Unlock()
		if remaining<0 {
			retry:=int(window.Seconds()-now.Sub(entry.start).Seconds())
			if retry<1 { retry=1 }
			w.Header().Set("Retry-After",strconv.Itoa(retry))
			writeError(w,http.StatusTooManyRequests,"rate_limited","Too many requests. Please wait and try again.")
			return
		}
		next.ServeHTTP(w,r)
	})
}
