package subserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const vkBundle = `{"outbounds":[
  {"type":"vless","tag":"VLESS","server":"x","server_port":1},
  {"type":"wdtt","tag":"WG-over-VK","server":"wgvk.example.org","server_port":10867,
   "password":"p4ss","vk_hashes":["aaa","bbb","ccc"],"obfs":"rtpopus3"}
]}`

func TestVKPageLeadsWithTheFreshestLiveHash(t *testing.T) {
	store := &fakeStore{bundles: map[string][]byte{"tok-1": []byte(vkBundle)},
		ok: []string{"zzz", "ccc", "bbb"}}
	resp := get(t, newServer(store).Handler(), "/vk/tok-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	page := string(body)
	const link = "wdtt://wgvk.example.org:10867:10879:9000:p4ss:ccc,bbb,aaa#Spaiter-VK"
	if !strings.Contains(page, `href="`+link+`"`) {
		t.Errorf("page lacks the tap link %q:\n%s", link, page)
	}
	if !strings.Contains(page, `<div class="link" id="link">`+link+`</div>`) {
		t.Errorf("page lacks the link text to copy:\n%s", page)
	}
	if !strings.Contains(page, vkTestFlight) {
		t.Errorf("page lacks the TestFlight link")
	}
	for name, want := range map[string]string{
		"Cache-Control":   "no-store",
		"Referrer-Policy": "no-referrer",
		"X-Robots-Tag":    "noindex",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'nonce-") {
		t.Errorf("CSP = %q, want a script nonce", csp)
	}
}

func TestVKPageKeepsTheBundleOrderWithoutARanking(t *testing.T) {
	store := &fakeStore{bundles: map[string][]byte{"tok-1": []byte(vkBundle)}}
	resp := get(t, newServer(store).Handler(), "/vk/tok-1")
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), ":p4ss:aaa,bbb,ccc#") {
		t.Errorf("hashes not in bundle order:\n%s", body)
	}
}

func TestVKPageAnswersLikeTheFeedForUnknownTokens(t *testing.T) {
	store := &fakeStore{bundles: map[string][]byte{"tok-1": []byte(vkBundle)}}
	h := newServer(store).Handler()
	for _, path := range []string{"/vk/nope", "/vk/", "/vk/tok-1/x"} {
		if resp := get(t, h, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestVKPageIsNotFoundWhenTheBundleHasNoVKNode(t *testing.T) {
	store := &fakeStore{bundles: map[string][]byte{
		"tok-1": []byte(`{"outbounds":[{"type":"vless","tag":"VLESS"}]}`),
		"tok-2": []byte(`{"outbounds":[{"type":"wdtt","tag":"WG-over-VK","server":"s","server_port":1,"password":"p","vk_hashes":[]}]}`),
	}}
	h := newServer(store).Handler()
	for _, path := range []string{"/vk/tok-1", "/vk/tok-2"} {
		if resp := get(t, h, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestVKPageRefusesWrites(t *testing.T) {
	store := &fakeStore{bundles: map[string][]byte{"tok-1": []byte(vkBundle)}}
	rec := httptest.NewRecorder()
	newServer(store).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/vk/tok-1", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

func TestOrderHashesAddsNothingAndDropsNothing(t *testing.T) {
	got := orderHashes([]string{"a", "b", "c"}, []string{"c", "x", "c", "a"})
	if strings.Join(got, ",") != "c,a,b" {
		t.Fatalf("orderHashes = %v, want [c a b]", got)
	}
}
