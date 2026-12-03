package subserver

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"strings"
)

// The iOS app that speaks to the WG-over-VK relay is a third-party one, "VK
// TURN Proxy" (github.com/anton48/vk-turn-proxy-ios), installed through
// TestFlight. It imports a wdtt:// link but has no subscription: it keeps only
// the FIRST VK call of the link, and when that call ends -- the holder
// re-creates calls several times a day -- the user has to import again. This
// page is the stable address they come back to: the same token as the
// subscription, the current link every time.
const (
	vkTestFlight = "https://testflight.apple.com/join/ANm6cmDv"
	// vkLinkName is the server name the app shows after the import, carried
	// in the link's fragment. No spaces: a tapped link reaches the app
	// percent-encoded and a pasted one does not, and a plain word reads the
	// same both ways.
	vkLinkName = "Spaiter-VK"
	// The wdtt:// format carries the relay's internal WireGuard port and the
	// Android app's loopback port after the DTLS port. The iOS app ignores
	// both; they are here so the link keeps the shape every parser expects.
	vkLinkWGPort    = "10879"
	vkLinkLocalPort = "9000"
)

// wdttOutbound is the slice of the bundle's WG-over-VK node the link needs.
type wdttOutbound struct {
	Type     string   `json:"type"`
	Server   string   `json:"server"`
	Port     int      `json:"server_port"`
	Password string   `json:"password"`
	Hashes   []string `json:"vk_hashes"`
}

// wdttLink is the app's import link for a bundle, or "" when the bundle has no
// WG-over-VK node. ranked are the hashes whose last check passed, best first;
// they lead the list because the app takes only the first one, and the bundle
// itself orders hashes for stability rather than freshness.
func wdttLink(bundle []byte, ranked []string) (string, error) {
	var parsed struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(bundle, &parsed); err != nil {
		return "", err
	}
	for _, raw := range parsed.Outbounds {
		var node wdttOutbound
		if err := json.Unmarshal(raw, &node); err != nil || node.Type != "wdtt" {
			continue
		}
		if node.Server == "" || node.Port == 0 || node.Password == "" || len(node.Hashes) == 0 {
			return "", nil
		}
		return "wdtt://" + node.Server + ":" + strconv.Itoa(node.Port) +
			":" + vkLinkWGPort + ":" + vkLinkLocalPort +
			":" + node.Password + ":" + strings.Join(orderHashes(node.Hashes, ranked), ",") +
			"#" + vkLinkName, nil
	}
	return "", nil
}

// orderHashes puts the ranked hashes that the bundle carries first, in rank
// order, then the rest of the bundle's hashes in their own order. Nothing is
// added: a hash the bundle does not know is not this user's to use.
func orderHashes(bundle, ranked []string) []string {
	in := make(map[string]bool, len(bundle))
	for _, h := range bundle {
		in[h] = true
	}
	out := make([]string, 0, len(bundle))
	seen := make(map[string]bool, len(bundle))
	for _, h := range ranked {
		if in[h] && !seen[h] {
			out = append(out, h)
			seen[h] = true
		}
	}
	for _, h := range bundle {
		if !seen[h] {
			out = append(out, h)
			seen[h] = true
		}
	}
	return out
}

func (s *Server) vkPage(w http.ResponseWriter, r *http.Request) {
	if !allowed(w, r) {
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/vk/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	// The same answer as /sub/ for a token without a cache, for the same
	// reason: the page must not tell a guessed token from a real one.
	bundle, found, err := s.store.BundleCache(token)
	if err != nil || !found {
		if err != nil {
			s.log.Error("reading a bundle cache failed", "error", err)
		}
		http.NotFound(w, r)
		return
	}
	ranked, err := s.store.OKVKHashes()
	if err != nil {
		// The page still works without the ranking; it only picks worse.
		s.log.Warn("reading the VK hash pool failed", "error", err)
	}
	link, err := wdttLink(bundle, ranked)
	if err != nil {
		s.log.Error("parsing a bundle cache failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if link == "" {
		http.NotFound(w, r)
		return
	}

	nonce, err := newNonce()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var page bytes.Buffer
	if err := vkTemplate.Execute(&page, vkPageData{
		// html/template rewrites a non-http scheme in href to "#ZgotmplZ";
		// this one is ours, built above from the user's own bundle.
		Link:       template.URL(link),
		LinkText:   link,
		TestFlight: vkTestFlight,
		Nonce:      nonce,
	}); err != nil {
		s.log.Error("rendering the VK page failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	// The page carries the user's relay password and the URL carries the
	// token: no cache may keep it, and no link followed from it may pass
	// the address on.
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "+
		"script-src 'nonce-"+nonce+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(page.Bytes())
}

type vkPageData struct {
	Link       template.URL
	LinkText   string
	TestFlight string
	Nonce      string
}

var vkTemplate = template.Must(template.New("vk").Parse(`<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>WG-over-VK для iPhone</title>
<style>
:root { color-scheme: light dark; --bg: #f2f2f7; --card: #fff; --text: #1c1c1e; --muted: #6c6c70; --accent: #0a84ff; }
@media (prefers-color-scheme: dark) { :root { --bg: #000; --card: #1c1c1e; --text: #f2f2f7; --muted: #98989f; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 17px/1.45 -apple-system, system-ui, sans-serif; }
main { max-width: 480px; margin: 0 auto; padding: 32px 16px 48px; }
h1 { font-size: 28px; margin: 0 0 8px; }
h2 { font-size: 17px; margin: 32px 0 8px; }
p, li { color: var(--muted); }
.open { display: block; margin: 24px 0 0; padding: 16px; border-radius: 14px; background: var(--accent); color: #fff; text-align: center; text-decoration: none; font-weight: 600; }
.copy { width: 100%; margin-top: 12px; padding: 14px; border: 0; border-radius: 14px; background: var(--card); color: var(--accent); font: inherit; font-weight: 600; }
.link { margin-top: 12px; padding: 12px; border-radius: 14px; background: var(--card); font: 12px/1.4 ui-monospace, Menlo, monospace; word-break: break-all; color: var(--muted); }
ol { padding-left: 20px; }
a { color: var(--accent); }
#copied { text-align: center; }
</style>
</head>
<body>
<main>
<h1>WG-over-VK для iPhone</h1>
<p>Обход «белых списков»: VPN внутри звонка ВКонтакте. Эта страница всегда показывает
<b>свежую</b> ссылку подключения — звонки на сервере периодически пересоздаются,
поэтому, если туннель перестал подключаться, откройте её снова и импортируйте заново.</p>
<a class="open" href="{{.Link}}">Открыть в VK TURN Proxy</a>
<button class="copy" id="copy" type="button">Скопировать ссылку</button>
<p id="copied" hidden>Скопировано</p>
<div class="link" id="link">{{.LinkText}}</div>
<h2>Первый раз</h2>
<ol>
<li>Установите <b>TestFlight</b> из App Store, затем откройте
<a href="{{.TestFlight}}">ссылку на VK TURN Proxy</a> и нажмите «Установить».</li>
<li>Вернитесь сюда и нажмите «Открыть в VK TURN Proxy» → <b>Import</b>.
Если страница открылась внутри Telegram и кнопка не срабатывает — меню (•••) →
«Открыть в Safari».</li>
<li>Или скопируйте ссылку и в приложении: <b>Settings → Import from Connection Link</b>.</li>
<li><b>VK Account Auth</b> оставьте выключенным — к звонку приложение подключается анонимно.
Нажмите кнопку подключения и разрешите VPN-профиль; первое подключение занимает до 30 с.</li>
</ol>
<h2>Если не подключается</h2>
<ol>
<li>Откройте эту страницу заново и импортируйте свежую ссылку: добавится ещё один сервер,
выберите его.</li>
<li>Если приложение показало окно с капчей ВКонтакте — решите её один раз.</li>
<li>Не помогает — напишите владельцу сервера.</li>
</ol>
<script nonce="{{.Nonce}}">
document.getElementById('copy').addEventListener('click', function () {
  var text = document.getElementById('link').textContent;
  var done = function () { document.getElementById('copied').hidden = false; };
  if (navigator.clipboard) { navigator.clipboard.writeText(text).then(done, done); } else { done(); }
});
</script>
</main>
</body>
</html>
`))
