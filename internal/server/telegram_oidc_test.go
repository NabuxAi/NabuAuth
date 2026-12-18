package server

import (
 "crypto"
 "crypto/rand"
 "crypto/rsa"
 "crypto/sha256"
 "encoding/base64"
 "encoding/json"
 "math/big"
 "testing"
 "time"
)

func TestTelegramOIDCFlowSeal(t *testing.T){
 now:=time.Now()
 f:=telegramOIDCFlow{State:"state",Verifier:"verifier",Nonce:"nonce",Mode:"signin",Next:"/dashboard",Expires:now.Add(time.Minute).Unix()}
 sealed:=oidcFlowSeal(f,"test-key")
 got,e:=oidcFlowOpen(sealed,"test-key",now)
 if e!=nil||got!=f{t.Fatal("valid flow rejected")}
 if _,e:=oidcFlowOpen(sealed,"other-key",now);e==nil{t.Fatal("tampered flow accepted")}
 if _,e:=oidcFlowOpen(sealed,"test-key",now.Add(2*time.Minute));e==nil{t.Fatal("expired flow accepted")}
}
func TestTelegramOIDCIDToken(t *testing.T){
 key,e:=rsa.GenerateKey(rand.Reader,2048);if e!=nil{t.Fatal(e)}
 enc:=base64.RawURLEncoding.EncodeToString
 keys:=telegramJWKS{Keys:[]telegramJWK{{Kid:"test",Kty:"RSA",Alg:"RS256",Use:"sig",N:enc(key.N.Bytes()),E:enc(big.NewInt(int64(key.E)).Bytes())}}}
 now:=time.Now()
 sign:=func(c map[string]any)string{
  h:=enc([]byte(`{"alg":"RS256","kid":"test"}`));b,_:=json.Marshal(c);p:=h+"."+enc(b);d:=sha256.Sum256([]byte(p));sig,e:=rsa.SignPKCS1v15(rand.Reader,key,crypto.SHA256,d[:]);if e!=nil{t.Fatal(e)};return p+"."+enc(sig)
 }
 claims:=func()map[string]any{return map[string]any{"iss":telegramOIDCIssuer,"aud":"123","sub":"subject","id":int64(555),"iat":now.Unix(),"exp":now.Add(time.Hour).Unix(),"nonce":"expected"}}
 if c,e:=verifyTelegramIDToken(sign(claims()),keys,"123","expected",now);e!=nil||c.ID.String()!="555"{t.Fatal("valid token rejected",e)}
 for field,value:=range map[string]any{"iss":"https://evil.test","aud":"wrong","nonce":"wrong","exp":now.Add(-time.Minute).Unix(),"id":-1,"sub":""}{
  c:=claims();c[field]=value
  if _,e:=verifyTelegramIDToken(sign(c),keys,"123","expected",now);e==nil{t.Errorf("accepted invalid %s",field)}
 }
 if _,e:=verifyTelegramIDToken(sign(claims()),telegramJWKS{},"123","expected",now);e==nil{t.Fatal("accepted unknown key")}
}
