package server

import (
 "bytes"
 "context"
 "crypto"
 "crypto/hmac"
 "crypto/rsa"
 "crypto/sha256"
 "encoding/base64"
 "encoding/json"
 "errors"
 "io"
 "math/big"
 "net/http"
 "net/url"
 "strings"
 "time"

 "nabuauth/internal/tokens"
)

const telegramOIDCIssuer = "https://oauth.telegram.org"
const telegramOIDCCookie = "nabuauth_telegram_oidc"

type telegramOIDCFlow struct {
 State, Verifier, Nonce, Next, Mode string
 LinkUser int64
 Popup bool
 Expires int64
}

func oidcFlowSeal(flow telegramOIDCFlow, secret string) string {
 raw,_:=json.Marshal(flow)
 payload:=base64.RawURLEncoding.EncodeToString(raw)
 mac:=hmac.New(sha256.New,[]byte(secret))
 mac.Write([]byte("nabuauth:telegram:oidc:flow:"+payload))
 return payload+"."+base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func oidcFlowOpen(value,secret string,now time.Time)(telegramOIDCFlow,error){
 var flow telegramOIDCFlow
 p,sig,ok:=strings.Cut(value,".")
 if !ok||len(value)>8192{return flow,errors.New("invalid flow")}
 signature,e:=base64.RawURLEncoding.DecodeString(sig);if e!=nil{return flow,e}
 mac:=hmac.New(sha256.New,[]byte(secret));mac.Write([]byte("nabuauth:telegram:oidc:flow:"+p))
 if !hmac.Equal(mac.Sum(nil),signature){return flow,errors.New("invalid flow signature")}
 raw,e:=base64.RawURLEncoding.DecodeString(p);if e!=nil{return flow,e}
 if json.Unmarshal(raw,&flow)!=nil||flow.Expires<=now.Unix()||flow.State==""||flow.Verifier==""||flow.Nonce==""{return flow,errors.New("expired flow")}
 if flow.Mode!="signin"&&flow.Mode!="link"{return flow,errors.New("invalid flow mode")}
 return flow,nil
}
func (s *Server) setTelegramOIDCCookie(w http.ResponseWriter,value string,age int){
 http.SetCookie(w,&http.Cookie{Name:telegramOIDCCookie,Value:value,Path:"/login/telegram",MaxAge:age,HttpOnly:true,Secure:s.cfg.Server.UseSecureCookies(),SameSite:http.SameSiteLaxMode})
}
func (s *Server) startTelegramOIDC(w http.ResponseWriter,r *http.Request,f telegramFlow){
 state,_,e:=tokens.NewOpaque();if e!=nil{s.telegramUnavailable(w,r);return}
 verifier,_,e:=tokens.NewOpaque();if e!=nil{s.telegramUnavailable(w,r);return}
 nonce,_,e:=tokens.NewOpaque();if e!=nil{s.telegramUnavailable(w,r);return}
 flow:=telegramOIDCFlow{State:state,Verifier:verifier,Nonce:nonce,Next:safeTelegramNext(f.Next),Mode:f.Mode,Popup:f.Popup,Expires:time.Now().Add(10*time.Minute).Unix()}
 if f.Mode=="link"{u,ok:=s.currentUser(r);if !ok{http.Redirect(w,r,"/login",http.StatusFound);return};flow.LinkUser=u.ID}
 s.setTelegramOIDCCookie(w,oidcFlowSeal(flow,s.cfg.Telegram.OIDCSecret()),600)
 sum:=sha256.Sum256([]byte(verifier))
 q:=url.Values{"client_id":{s.cfg.Telegram.OIDCClientID()},"redirect_uri":{s.cfg.Server.Issuer+"/login/telegram/callback"},"response_type":{"code"},"scope":{"openid profile phone"},"state":{state},"nonce":{nonce},"code_challenge":{base64.RawURLEncoding.EncodeToString(sum[:])},"code_challenge_method":{"S256"}}
 w.Header().Set("Cache-Control","no-store");w.Header().Set("Referrer-Policy","no-referrer")
 http.Redirect(w,r,telegramOIDCIssuer+"/auth?"+q.Encode(),http.StatusFound)
}

type telegramOIDCClaims struct {
 Issuer string `json:"iss"`
 Audience json.RawMessage `json:"aud"`
 Subject string `json:"sub"`
 ID json.Number `json:"id"`
 Name string `json:"name"`
 GivenName string `json:"given_name"`
 FamilyName string `json:"family_name"`
 Username string `json:"preferred_username"`
 Picture string `json:"picture"`
 Phone string `json:"phone_number"`
 PhoneVerified bool `json:"phone_number_verified"`
 Nonce string `json:"nonce"`
 Exp int64 `json:"exp"`
 Iat int64 `json:"iat"`
 Nbf int64 `json:"nbf"`
 Azp string `json:"azp"`
}
type telegramJWK struct { Kty string `json:"kty"`; Kid string `json:"kid"`; Alg string `json:"alg"`; Use string `json:"use"`; N string `json:"n"`; E string `json:"e"` }
type telegramJWKS struct{ Keys []telegramJWK `json:"keys"` }

func verifyTelegramIDToken(jwt string,keys telegramJWKS,clientID,nonce string,now time.Time)(telegramOIDCClaims,error){
 var claims telegramOIDCClaims
 bad:=errors.New("invalid Telegram identity token")
 if len(jwt)>64<<10{return claims,bad}
 p:=strings.Split(jwt,".");if len(p)!=3{return claims,bad}
 raw,e:=base64.RawURLEncoding.DecodeString(p[0]);if e!=nil{return claims,bad}
 var header struct{ Alg string `json:"alg"`; Kid string `json:"kid"`; Crit []string `json:"crit"` }
 if json.Unmarshal(raw,&header)!=nil||header.Alg!="RS256"||header.Kid==""||len(header.Crit)>0{return claims,bad}
 sig,e:=base64.RawURLEncoding.DecodeString(p[2]);if e!=nil{return claims,bad}
 hash:=sha256.Sum256([]byte(p[0]+"."+p[1]));verified:=false
 for _,k:=range keys.Keys{
  if k.Kid!=header.Kid||k.Kty!="RSA"||(k.Alg!=""&&k.Alg!="RS256")||(k.Use!=""&&k.Use!="sig"){continue}
  n,e1:=base64.RawURLEncoding.DecodeString(k.N);ex,e2:=base64.RawURLEncoding.DecodeString(k.E)
  if e1!=nil||e2!=nil||len(ex)==0||len(ex)>4||len(n)<256||len(n)>1024{continue}
  exponent:=new(big.Int).SetBytes(ex).Int64();if exponent<3||exponent>2147483647||exponent%2==0{continue}
  pub:=&rsa.PublicKey{N:new(big.Int).SetBytes(n),E:int(exponent)}
  if rsa.VerifyPKCS1v15(pub,crypto.SHA256,hash[:],sig)==nil{verified=true;break}
 }
 if !verified{return claims,bad}
 raw,e=base64.RawURLEncoding.DecodeString(p[1]);if e!=nil{return claims,bad}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.UseNumber()
 if dec.Decode(&claims)!=nil||dec.Decode(new(any))!=io.EOF{return claims,bad}
 var aud string;var audiences []string
 if json.Unmarshal(claims.Audience,&aud)==nil{audiences=[]string{aud}}else if json.Unmarshal(claims.Audience,&audiences)!=nil{return claims,bad}
 // Only the registered NabuAuth client is accepted.
 if len(audiences)!=1||audiences[0]!=clientID||(claims.Azp!=""&&claims.Azp!=clientID){return claims,bad}
 id,e:=claims.ID.Int64()
 if e!=nil||id<=0||claims.Subject==""||claims.Issuer!=telegramOIDCIssuer||claims.Exp<=now.Unix()||claims.Iat<=0||claims.Iat>now.Add(time.Minute).Unix()||claims.Iat<now.Add(-15*time.Minute).Unix()||claims.Nbf>now.Add(time.Minute).Unix()||claims.Nonce!=nonce{return claims,bad}
 return claims,nil
}
func telegramOIDCClient()*http.Client{return &http.Client{Timeout:10*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}}
func oidcJSON(client *http.Client,req *http.Request,out any)error{
 res,e:=client.Do(req);if e!=nil{return errors.New("Telegram network error")};defer res.Body.Close()
 if res.StatusCode!=200{return errors.New("Telegram endpoint rejected request")}
 d:=json.NewDecoder(io.LimitReader(res.Body,1<<20));if d.Decode(out)!=nil||d.Decode(new(any))!=io.EOF{return errors.New("Telegram endpoint response invalid")};return nil
}
func(s *Server) exchangeTelegramOIDC(ctx context.Context,code string,f telegramOIDCFlow)(telegramOIDCClaims,error){
 var empty telegramOIDCClaims
 if code==""||len(code)>4096{return empty,errors.New("invalid authorization code")}
 form:=url.Values{"grant_type":{"authorization_code"},"code":{code},"redirect_uri":{s.cfg.Server.Issuer+"/login/telegram/callback"},"client_id":{s.cfg.Telegram.OIDCClientID()},"code_verifier":{f.Verifier}}
 req,e:=http.NewRequestWithContext(ctx,http.MethodPost,telegramOIDCIssuer+"/token",strings.NewReader(form.Encode()));if e!=nil{return empty,e}
 req.SetBasicAuth(s.cfg.Telegram.OIDCClientID(),s.cfg.Telegram.OIDCSecret());req.Header.Set("Content-Type","application/x-www-form-urlencoded")
 client:=telegramOIDCClient()
 var tok struct{IDToken string `json:"id_token"`}
 if e=oidcJSON(client,req,&tok);e!=nil{return empty,e}
 req,e=http.NewRequestWithContext(ctx,http.MethodGet,telegramOIDCIssuer+"/.well-known/jwks.json",nil);if e!=nil{return empty,e}
 var keys telegramJWKS;if e=oidcJSON(client,req,&keys);e!=nil{return empty,e}
 return verifyTelegramIDToken(tok.IDToken,keys,s.cfg.Telegram.OIDCClientID(),f.Nonce,time.Now())
}
func(s *Server) finishTelegramOIDC(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store");w.Header().Set("Referrer-Policy","no-referrer")
 c,e:=r.Cookie(telegramOIDCCookie);s.setTelegramOIDCCookie(w,"",-1)
 fail:=func(){s.renderLogin(w,r,http.StatusUnauthorized,"","","Could not complete the Telegram sign-in. Try again.")}
 if e!=nil||!s.cfg.Telegram.OIDCConfigured(){fail();return}
 f,e:=oidcFlowOpen(c.Value,s.cfg.Telegram.OIDCSecret(),time.Now())
 if e!=nil||!hmac.Equal([]byte(f.State),[]byte(r.URL.Query().Get("state")))||r.URL.Query().Get("error")!=""{fail();return}
 claims,e:=s.exchangeTelegramOIDC(r.Context(),r.URL.Query().Get("code"),f)
 if e!=nil{s.log.Warn("Telegram OIDC authentication failed");fail();return}
 id,_:=claims.ID.Int64()
 first:=claims.GivenName;if first==""{first=claims.Name}
 p:=telegramProfile{ID:id,FirstName:limitTelegramProfile(first,100),LastName:limitTelegramProfile(claims.FamilyName,100),Username:limitTelegramProfile(claims.Username,64)}
 // Do not merge accounts based on phone claims. Identity migration uses the
 // signed Telegram numeric profile ID already stored by the legacy integration.
 if f.Mode=="link"{u,ok:=s.currentUser(r);if !ok||u.ID!=f.LinkUser{fail();return};s.linkTelegram(w,r,p);return}
 s.finishTelegramSignIn(w,r,p,telegramFlow{Mode:"signin",Next:safeTelegramNext(f.Next),Popup:f.Popup})
}
