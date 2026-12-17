package server

import (
 "net/url"
 "testing"
)

func TestCommanderResourceBinding(t *testing.T) {
 for _, tc := range []struct{ client string; v url.Values; refresh, want bool }{
 {commanderOAuthClient,url.Values{"resource":{commanderOAuthResource}},false,true},
 {commanderOAuthClient,url.Values{},false,false},
 {commanderOAuthClient,url.Values{},true,true},
 {commanderOAuthClient,url.Values{"resource":{"https://other.example/mcp"}},true,false},
 {commanderOAuthClient,url.Values{"resource":{commanderOAuthResource,commanderOAuthResource}},false,false},
 {"legacy-client",url.Values{},false,true},
 } {
 if got:=validCommanderResource(tc.client,tc.v,tc.refresh);got!=tc.want {t.Fatalf("resource binding: %v, want %v",got,tc.want)}
 }
}
