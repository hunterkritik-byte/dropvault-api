package httpapi

import (
	"context"
	"net/http"
	"net/mail"
	"strings"
	"time"
)

const sessionCookie = "dropvault_session"
const sessionLifetime = 30 * 24 * time.Hour

type credentials struct {
	Email string `json:"email"`
	Password string `json:"password"`
}
type userResponse struct {
	ID string `json:"id"`
	Email string `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) register(w http.ResponseWriter,r *http.Request) {
	var input credentials
	if !decodeJSON(w,r,&input) { return }
	email:=strings.ToLower(strings.TrimSpace(input.Email))
	parsed,err:=mail.ParseAddress(email)
	if err!=nil || parsed.Address!=email || len(email)>254 { writeError(w,400,"invalid_email","Enter a valid email address");return }
	passwordHash,err:=hashPassword(input.Password)
	if err!=nil { writeError(w,400,"invalid_password",err.Error());return }
	id,err:=newID()
	if err!=nil { writeError(w,500,"internal_error","Could not create account");return }
	_,err=s.db.ExecContext(r.Context(),"INSERT INTO users(id,email,password_hash) VALUES($1,$2,$3)",id,email,passwordHash)
	if err!=nil {
		if strings.Contains(strings.ToLower(err.Error()),"unique") { writeError(w,409,"email_in_use","An account with this email already exists");return }
		writeError(w,500,"database_error","Could not create account");return
	}
	user,err:=s.createSession(w,r,id,email)
	if err!=nil { _,_=s.db.ExecContext(r.Context(),"DELETE FROM users WHERE id=$1",id);writeError(w,500,"session_error","Could not create session");return }
	writeJSON(w,http.StatusCreated,user)
}

func (s *Server) login(w http.ResponseWriter,r *http.Request) {
	var input credentials
	if !decodeJSON(w,r,&input) { return }
	email:=strings.ToLower(strings.TrimSpace(input.Email))
	if len(input.Password)>128 { writeError(w,401,"invalid_credentials","Email or password is incorrect");return }
	var id,hash string
	var created time.Time
	err:=s.db.QueryRowContext(r.Context(),"SELECT id::text,password_hash,created_at FROM users WHERE email=$1",email).Scan(&id,&hash,&created)
	if err!=nil || !verifyPassword(hash,input.Password) { writeError(w,401,"invalid_credentials","Email or password is incorrect");return }
	user,err:=s.createSession(w,r,id,email)
	if err!=nil { writeError(w,500,"session_error","Could not create session");return }
	user.CreatedAt=created
	writeJSON(w,200,user)
}

func (s *Server) createSession(w http.ResponseWriter,r *http.Request,userID,email string)(userResponse,error) {
	token,hash,err:=newToken()
	if err!=nil{return userResponse{},err}
	id,err:=newID()
	if err!=nil{return userResponse{},err}
	expires:=time.Now().Add(sessionLifetime)
	if _,err=s.db.ExecContext(r.Context(),"INSERT INTO sessions(id,user_id,token_hash,expires_at) VALUES($1,$2,$3,$4)",id,userID,hash,expires);err!=nil{return userResponse{},err}
	sameSite:=http.SameSiteLaxMode
	if s.cfg.CookieSecure { sameSite=http.SameSiteNoneMode }
	http.SetCookie(w,&http.Cookie{Name:sessionCookie,Value:token,Path:"/api/v1",Expires:expires,MaxAge:int(sessionLifetime.Seconds()),HttpOnly:true,Secure:s.cfg.CookieSecure,SameSite:sameSite})
	var created time.Time
	_ = s.db.QueryRowContext(r.Context(),"SELECT created_at FROM users WHERE id=$1",userID).Scan(&created)
	return userResponse{ID:userID,Email:email,CreatedAt:created},nil
}

func (s *Server) sessionUser(r *http.Request)(string,error) {
	cookie,err:=r.Cookie(sessionCookie)
	if err!=nil{return "",err}
	var userID string
	err=s.db.QueryRowContext(r.Context(),"SELECT user_id::text FROM sessions WHERE token_hash=$1 AND expires_at>NOW()",tokenHash(cookie.Value)).Scan(&userID)
	return userID,err
}
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		userID,err:=s.sessionUser(r)
		if err!=nil { writeError(w,401,"authentication_required","Please sign in to continue");return }
		next.ServeHTTP(w,r.WithContext(context.WithValue(r.Context(),userContextKey{},userID)))
	})
}
type userContextKey struct{}
func userIDFrom(r *http.Request) string { id,_:=r.Context().Value(userContextKey{}).(string);return id }

func (s *Server) me(w http.ResponseWriter,r *http.Request) {
	var user userResponse
	err:=s.db.QueryRowContext(r.Context(),"SELECT id::text,email,created_at FROM users WHERE id=$1",userIDFrom(r)).Scan(&user.ID,&user.Email,&user.CreatedAt)
	if err!=nil { writeError(w,401,"authentication_required","Please sign in again");return }
	writeJSON(w,200,user)
}
func (s *Server) logout(w http.ResponseWriter,r *http.Request) {
	cookie,err:=r.Cookie(sessionCookie)
	if err==nil { _,_=s.db.ExecContext(r.Context(),"DELETE FROM sessions WHERE token_hash=$1",tokenHash(cookie.Value)) }
	http.SetCookie(w,&http.Cookie{Name:sessionCookie,Value:"",Path:"/api/v1",MaxAge:-1,HttpOnly:true,Secure:s.cfg.CookieSecure,SameSite:http.SameSiteNoneMode})
	writeJSON(w,200,map[string]string{"status":"signed_out"})
}

