package analytics

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"proxyscope/internal/capture"
)

const (
	maxHTMLScan  = 512 << 10
	maxVersions  = 5
	maxWPPlugins = 200 // plugins and themes listed per page
)

// Tech is one technology seen on a host.
type Tech struct {
	Category string   `json:"category"`
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
	Count    int      `json:"count"`    // responses showing it
	Evidence string   `json:"evidence"` // first direct match, or "implied by X"
	ID       uint64   `json:"id"`       // exchange holding Evidence (0 when implied)
	Implied  bool     `json:"implied"`
	lastID   uint64
}

type HostTech struct {
	Host    string `json:"host"`
	Scanned int    `json:"scanned"`
	Tech    []Tech `json:"tech"`
}

type prod struct {
	cat, name string
	implies   []string // "Category:Name"
}

// known maps a lowercased product token (Server, X-Powered-By, generator) to what it is.
var known = map[string]prod{
	"nginx":                    {"Web server", "Nginx", nil},
	"openresty":                {"Web server", "OpenResty", []string{"Web server:Nginx"}},
	"tengine":                  {"Web server", "Tengine", nil},
	"apache":                   {"Web server", "Apache HTTP Server", nil},
	"httpd":                    {"Web server", "Apache HTTP Server", nil},
	"microsoft-iis":            {"Web server", "IIS", []string{"OS:Windows"}},
	"microsoft-httpapi":        {"Web server", "HTTP.sys", []string{"OS:Windows"}},
	"litespeed":                {"Web server", "LiteSpeed", nil},
	"caddy":                    {"Web server", "Caddy", []string{"Language:Go"}},
	"lighttpd":                 {"Web server", "lighttpd", nil},
	"gws":                      {"Web server", "Google Web Server", nil},
	"esf":                      {"Web server", "Google ESF", nil},
	"gse":                      {"Web server", "Google Servlet Engine", nil},
	"cloudflare":               {"CDN", "Cloudflare", nil},
	"akamaighost":              {"CDN", "Akamai", nil},
	"akamainetstorage":         {"CDN", "Akamai NetStorage", nil},
	"cloudfront":               {"CDN", "Amazon CloudFront", nil},
	"amazons3":                 {"Hosting", "Amazon S3", nil},
	"awselb":                   {"Load balancer", "AWS ELB", nil},
	"bigip":                    {"Load balancer", "F5 BIG-IP", nil},
	"envoy":                    {"Proxy", "Envoy", nil},
	"istio-envoy":              {"Proxy", "Envoy (Istio)", nil},
	"haproxy":                  {"Proxy", "HAProxy", nil},
	"traefik":                  {"Proxy", "Traefik", []string{"Language:Go"}},
	"squid":                    {"Proxy", "Squid", nil},
	"varnish":                  {"Cache", "Varnish", nil},
	"ats":                      {"Proxy", "Apache Traffic Server", nil},
	"vercel":                   {"Hosting", "Vercel", nil},
	"netlify":                  {"Hosting", "Netlify", nil},
	"github.com":               {"Hosting", "GitHub Pages", nil},
	"heroku":                   {"Hosting", "Heroku", nil},
	"gunicorn":                 {"App server", "Gunicorn", []string{"Language:Python"}},
	"uvicorn":                  {"App server", "Uvicorn", []string{"Language:Python"}},
	"hypercorn":                {"App server", "Hypercorn", []string{"Language:Python"}},
	"waitress":                 {"App server", "Waitress", []string{"Language:Python"}},
	"werkzeug":                 {"App server", "Werkzeug", []string{"Language:Python"}},
	"tornadoserver":            {"App server", "Tornado", []string{"Language:Python"}},
	"twistedweb":               {"App server", "Twisted", []string{"Language:Python"}},
	"cherrypy":                 {"App server", "CherryPy", []string{"Language:Python"}},
	"python":                   {"Language", "Python", nil},
	"kestrel":                  {"App server", "Kestrel", []string{"Language:.NET"}},
	"jetty":                    {"App server", "Jetty", []string{"Language:Java"}},
	"apache-coyote":            {"App server", "Apache Tomcat", []string{"Language:Java"}},
	"tomcat":                   {"App server", "Apache Tomcat", []string{"Language:Java"}},
	"glassfish":                {"App server", "GlassFish", []string{"Language:Java"}},
	"wildfly":                  {"App server", "WildFly", []string{"Language:Java"}},
	"jboss":                    {"App server", "JBoss", []string{"Language:Java"}},
	"weblogic":                 {"App server", "WebLogic", []string{"Language:Java"}},
	"websphere":                {"App server", "WebSphere", []string{"Language:Java"}},
	"servlet":                  {"Language", "Java", nil},
	"jsp":                      {"Language", "Java", nil},
	"phusion_passenger":        {"App server", "Phusion Passenger", nil},
	"puma":                     {"App server", "Puma", []string{"Language:Ruby"}},
	"thin":                     {"App server", "Thin", []string{"Language:Ruby"}},
	"webrick":                  {"App server", "WEBrick", []string{"Language:Ruby"}},
	"unicorn":                  {"App server", "Unicorn", []string{"Language:Ruby"}},
	"cowboy":                   {"App server", "Cowboy", []string{"Language:Erlang/Elixir"}},
	"mochiweb":                 {"App server", "MochiWeb", []string{"Language:Erlang/Elixir"}},
	"php":                      {"Language", "PHP", nil},
	"perl":                     {"Language", "Perl", nil},
	"mod_perl":                 {"Server module", "mod_perl", []string{"Language:Perl"}},
	"mod_python":               {"Server module", "mod_python", []string{"Language:Python"}},
	"mod_wsgi":                 {"Server module", "mod_wsgi", []string{"Language:Python"}},
	"mod_ssl":                  {"Server module", "mod_ssl", nil},
	"mod_jk":                   {"Server module", "mod_jk", []string{"Language:Java"}},
	"mod_fcgid":                {"Server module", "mod_fcgid", nil},
	"openssl":                  {"Library", "OpenSSL", nil},
	"asp.net":                  {"Framework", "ASP.NET", []string{"Language:.NET"}},
	"express":                  {"Framework", "Express", []string{"Language:Node.js"}},
	"next.js":                  {"Framework", "Next.js", []string{"Language:Node.js", "JS library:React"}},
	"nuxt":                     {"Framework", "Nuxt", []string{"JS library:Vue.js"}},
	"sails":                    {"Framework", "Sails.js", []string{"Language:Node.js"}},
	"hapi":                     {"Framework", "hapi", []string{"Language:Node.js"}},
	"koa":                      {"Framework", "Koa", []string{"Language:Node.js"}},
	"deno":                     {"Language", "Deno", nil},
	"bun":                      {"Language", "Bun", nil},
	"plesk":                    {"Control panel", "Plesk", nil},
	"plesklin":                 {"Control panel", "Plesk", []string{"OS:Linux"}},
	"pleskwin":                 {"Control panel", "Plesk", []string{"OS:Windows"}},
	"cpanel":                   {"Control panel", "cPanel", nil},
	"wordpress":                {"CMS", "WordPress", []string{"Language:PHP"}},
	"drupal":                   {"CMS", "Drupal", []string{"Language:PHP"}},
	"joomla!":                  {"CMS", "Joomla", []string{"Language:PHP"}},
	"joomla":                   {"CMS", "Joomla", []string{"Language:PHP"}},
	"typo3":                    {"CMS", "TYPO3", []string{"Language:PHP"}},
	"magento":                  {"CMS", "Magento", []string{"Language:PHP"}},
	"mediawiki":                {"CMS", "MediaWiki", []string{"Language:PHP"}},
	"prestashop":               {"CMS", "PrestaShop", []string{"Language:PHP"}},
	"craft":                    {"CMS", "Craft CMS", []string{"Language:PHP"}},
	"concrete5":                {"CMS", "Concrete CMS", []string{"Language:PHP"}},
	"ghost":                    {"CMS", "Ghost", []string{"Language:Node.js"}},
	"umbraco":                  {"CMS", "Umbraco", []string{"Language:.NET"}},
	"sitecore":                 {"CMS", "Sitecore", []string{"Language:.NET"}},
	"dnn":                      {"CMS", "DNN", []string{"Language:.NET"}},
	"adobe experience manager": {"CMS", "Adobe Experience Manager", []string{"Language:Java"}},
	"shopify":                  {"CMS", "Shopify", nil},
	"wix.com":                  {"CMS", "Wix", nil},
	"squarespace":              {"CMS", "Squarespace", nil},
	"webflow":                  {"CMS", "Webflow", nil},
	"hugo":                     {"Static site generator", "Hugo", nil},
	"jekyll":                   {"Static site generator", "Jekyll", nil},
	"gatsby":                   {"Static site generator", "Gatsby", []string{"JS library:React"}},
	"docusaurus":               {"Static site generator", "Docusaurus", []string{"JS library:React"}},
	"astro":                    {"Static site generator", "Astro", nil},
	"hexo":                     {"Static site generator", "Hexo", nil},
	"vuepress":                 {"Static site generator", "VuePress", []string{"JS library:Vue.js"}},
	"vitepress":                {"Static site generator", "VitePress", []string{"JS library:Vue.js"}},
	"starlight":                {"Static site generator", "Starlight", []string{"Static site generator:Astro"}},
	"eleventy":                 {"Static site generator", "Eleventy", nil},
	"mkdocs":                   {"Static site generator", "MkDocs", nil},
	"gitbook":                  {"Static site generator", "GitBook", nil},
	"kong":                     {"API gateway", "Kong", nil},
	"apisix":                   {"API gateway", "Apache APISIX", nil},
	"daphne":                   {"App server", "Daphne", []string{"Language:Python"}},
	"aiohttp":                  {"App server", "aiohttp", []string{"Language:Python"}},
	"basehttp":                 {"App server", "Python http.server", []string{"Language:Python"}},
	"simplehttp":               {"App server", "Python http.server", []string{"Language:Python"}},
	"undertow":                 {"App server", "Undertow", []string{"Language:Java"}},
	"akka-http":                {"App server", "Akka HTTP", []string{"Language:Java"}},
	"swoole-http-server":       {"App server", "Swoole", []string{"Language:PHP"}},
	"frankenphp":               {"App server", "FrankenPHP", []string{"Language:PHP"}},
	"ibm_http_server":          {"Web server", "IBM HTTP Server", nil},
	"restify":                  {"Framework", "Restify", []string{"Language:Node.js"}},
	"minio":                    {"Hosting", "MinIO", []string{"Language:Go"}},
	"couchdb":                  {"Database", "CouchDB", []string{"Language:Erlang/Elixir"}},
	"keycdn-engine":            {"CDN", "KeyCDN", nil},
	"ddos-guard":               {"WAF", "DDoS-Guard", nil},
	"strapi":                   {"CMS", "Strapi", []string{"Language:Node.js"}},
	"directus":                 {"CMS", "Directus", []string{"Language:Node.js"}},
	"payload":                  {"CMS", "Payload", []string{"Language:Node.js"}},
	"discourse":                {"CMS", "Discourse", []string{"Framework:Ruby on Rails", "Language:Ruby"}},
	"dokuwiki":                 {"CMS", "DokuWiki", []string{"Language:PHP"}},
	"blogger":                  {"CMS", "Blogger", nil},
	"framer":                   {"CMS", "Framer", nil},
	"woocommerce":              {"CMS plugin", "WooCommerce", []string{"CMS:WordPress", "Language:PHP"}},
	"elementor":                {"CMS plugin", "Elementor", []string{"CMS:WordPress", "Language:PHP"}},
	"wpml":                     {"CMS plugin", "WPML", []string{"CMS:WordPress", "Language:PHP"}},
}

// osHints maps a lowercase substring of a Server comment or version suffix to an OS.
var osHints = []struct{ sub, os string }{
	{"ubuntu", "Ubuntu"}, {"debian", "Debian"}, {"deb", "Debian"}, {"centos", "CentOS"},
	{"red hat", "Red Hat Enterprise Linux"}, {"rhel", "Red Hat Enterprise Linux"}, {".el", "Red Hat Enterprise Linux"},
	{"rocky", "Rocky Linux"}, {"almalinux", "AlmaLinux"}, {"fedora", "Fedora"}, {"amazon", "Amazon Linux"}, {"suse", "SUSE"}, {"alpine", "Alpine Linux"},
	{"win64", "Windows"}, {"win32", "Windows"}, {"windows", "Windows"},
	{"freebsd", "FreeBSD"}, {"openbsd", "OpenBSD"}, {"darwin", "macOS"}, {"unix", "Unix"},
}

type rule struct {
	cat, name string
	header    string         // response header to inspect ("" for body rules)
	cookie    *regexp.Regexp // matched against cookie names
	path      *regexp.Regexp // matched against the URL path of a request that succeeded
	re        *regexp.Regexp // matched against the header value or body; group 1 = version
	kw        string         // text the body must contain for re to match: checking it first is much faster
	ct        string         // body rules: Content-Type substrings, any of them ("" = html)
	req       bool           // look at the request's header or body, not the response's
	redact    bool           // the header value is a credential: mask it in the evidence
	implies   []string
}

var rx = regexp.MustCompile

var rules = []rule{
	// Headers. re nil = presence is enough.
	{cat: "Framework", name: "ASP.NET", header: "X-AspNet-Version", re: rx(`^(.+)$`), implies: []string{"Language:.NET"}},
	{cat: "Framework", name: "ASP.NET MVC", header: "X-AspNetMvc-Version", re: rx(`^(.+)$`), implies: []string{"Language:.NET"}},
	{cat: "Framework", name: "ASP.NET", header: "X-SourceFiles", implies: []string{"Language:.NET", "Debug:ASP.NET debug build"}},
	{cat: "CMS", name: "Drupal", header: "X-Drupal-Cache", implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "Drupal", header: "X-Drupal-Dynamic-Cache", implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "WordPress", header: "X-Pingback", re: rx(`xmlrpc\.php`), implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "WordPress", header: "Link", re: rx(`/wp-json/`), implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "Shopify", header: "X-Shopify-Stage"},
	{cat: "CMS", name: "Wix", header: "X-Wix-Request-Id"},
	{cat: "CMS", name: "Magento", header: "X-Magento-Cache-Debug", implies: []string{"Language:PHP"}},
	{cat: "Framework", name: "Symfony", header: "X-Debug-Token", implies: []string{"Language:PHP", "Debug:Symfony profiler"}},
	{cat: "Framework", name: "Next.js", header: "X-Nextjs-Cache", implies: []string{"Language:Node.js", "JS library:React"}},
	{cat: "Framework", name: "Next.js", header: "X-Nextjs-Matched-Path", implies: []string{"Language:Node.js", "JS library:React"}},
	{cat: "Language", name: "Ruby", header: "X-Runtime", re: rx(`^\d+\.\d+$`)},
	{cat: "Framework", name: "Ruby on Rails", header: "X-Rack-Cache", implies: []string{"Language:Ruby"}},
	{cat: "Control panel", name: "Plesk", header: "X-Powered-By-Plesk"},
	{cat: "CDN", name: "Cloudflare", header: "CF-Ray"},
	{cat: "CDN", name: "Amazon CloudFront", header: "X-Amz-Cf-Id"},
	{cat: "CDN", name: "Amazon CloudFront", header: "Via", re: rx(`(?i)cloudfront`)},
	{cat: "CDN", name: "Fastly", header: "X-Fastly-Request-ID"},
	{cat: "CDN", name: "Fastly", header: "X-Served-By", re: rx(`^cache-`)},
	{cat: "CDN", name: "Akamai", header: "Akamai-GRN"},
	{cat: "CDN", name: "Akamai", header: "X-Akamai-Transformed"},
	{cat: "CDN", name: "Azure Front Door", header: "X-Azure-Ref"},
	{cat: "CDN", name: "Bunny CDN", header: "CDN-PullZone"},
	{cat: "Hosting", name: "Vercel", header: "X-Vercel-Id"},
	{cat: "Hosting", name: "Netlify", header: "X-NF-Request-ID"},
	{cat: "Hosting", name: "Fly.io", header: "Fly-Request-Id"},
	{cat: "Hosting", name: "GitHub Pages", header: "X-GitHub-Request-Id"},
	{cat: "Hosting", name: "Heroku", header: "Via", re: rx(`(?i)vegur`)},
	{cat: "Hosting", name: "Amazon S3", header: "X-Amz-Request-Id"},
	{cat: "Hosting", name: "Google Cloud", header: "X-Cloud-Trace-Context"},
	{cat: "Hosting", name: "Google Cloud Storage", header: "X-GUploader-UploadID"},
	{cat: "Hosting", name: "AWS (API Gateway/Lambda)", header: "X-Amzn-RequestId"},
	{cat: "Hosting", name: "Azure", header: "X-MS-Request-Id"},
	{cat: "Cache", name: "Varnish", header: "X-Varnish"},
	{cat: "Cache", name: "Varnish", header: "Via", re: rx(`(?i)varnish`)},
	{cat: "Cache", name: "LiteSpeed Cache", header: "X-LiteSpeed-Cache"},
	{cat: "Proxy", name: "Envoy", header: "X-Envoy-Upstream-Service-Time"},
	{cat: "API gateway", name: "Kong", header: "X-Kong-Upstream-Latency"},
	{cat: "API gateway", name: "Kong", header: "Via", re: rx(`(?i)kong/([\d.]+)`)},
	{cat: "WAF", name: "Sucuri", header: "X-Sucuri-ID"},
	{cat: "WAF", name: "Imperva Incapsula", header: "X-Iinfo"},
	{cat: "WAF", name: "Imperva Incapsula", header: "X-CDN", re: rx(`(?i)incapsula`)},
	{cat: "WAF", name: "AWS WAF", header: "X-Amzn-Waf-Action"},

	// Cookies.
	{cat: "Language", name: "PHP", cookie: rx(`^PHPSESSID$`)},
	{cat: "Language", name: "Java", cookie: rx(`^JSESSIONID$`)},
	{cat: "Framework", name: "ASP.NET", cookie: rx(`^ASP\.NET_SessionId$|^__RequestVerificationToken`), implies: []string{"Language:.NET"}},
	{cat: "Framework", name: "ASP.NET Core", cookie: rx(`^\.AspNetCore\.`), implies: []string{"Language:.NET"}},
	{cat: "Framework", name: "Classic ASP", cookie: rx(`^ASPSESSIONID`), implies: []string{"OS:Windows", "Web server:IIS"}},
	{cat: "Framework", name: "Laravel", cookie: rx(`^laravel_session$`), implies: []string{"Language:PHP"}},
	{cat: "Framework", name: "CodeIgniter", cookie: rx(`^ci_session$`), implies: []string{"Language:PHP"}},
	{cat: "Framework", name: "CakePHP", cookie: rx(`^CAKEPHP$`), implies: []string{"Language:PHP"}},
	{cat: "Framework", name: "Django", cookie: rx(`^csrftoken$|^django_language$`), implies: []string{"Language:Python"}},
	{cat: "Framework", name: "Express", cookie: rx(`^connect\.sid$|^express:sess$`), implies: []string{"Language:Node.js"}},
	{cat: "Framework", name: "Koa", cookie: rx(`^koa[.:]sess`), implies: []string{"Language:Node.js"}},
	{cat: "Framework", name: "Sails.js", cookie: rx(`^sails\.sid$`), implies: []string{"Language:Node.js"}},
	{cat: "Framework", name: "Ruby on Rails", cookie: rx(`^_[a-z0-9_]+_session$`), implies: []string{"Language:Ruby"}},
	{cat: "Language", name: "Ruby", cookie: rx(`^rack\.session$`)},
	{cat: "Framework", name: "Play", cookie: rx(`^PLAY_SESSION$`), implies: []string{"Language:Java"}},
	{cat: "Framework", name: "ColdFusion", cookie: rx(`^CFID$|^CFTOKEN$`)},
	{cat: "CMS", name: "WordPress", cookie: rx(`^wordpress_|^wp-settings-`), implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "Drupal", cookie: rx(`^S?SESS[0-9a-f]{32}$`), implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "Shopify", cookie: rx(`^_shopify_`)},
	{cat: "CMS", name: "Magento", cookie: rx(`^mage-`), implies: []string{"Language:PHP"}},
	{cat: "CDN", name: "Cloudflare", cookie: rx(`^__cf_bm$|^cf_clearance$|^__cfruid$|^__cflb$`)},
	{cat: "Load balancer", name: "AWS ELB", cookie: rx(`^AWSALB|^AWSELB`)},
	{cat: "Load balancer", name: "F5 BIG-IP", cookie: rx(`^BIGipServer`)},
	{cat: "WAF", name: "Imperva Incapsula", cookie: rx(`^incap_ses_|^visid_incap_|^nlbi_`)},
	{cat: "WAF", name: "Akamai Bot Manager", cookie: rx(`^ak_bmsc$|^bm_sz$|^_abck$`)},

	// HTML bodies.
	{cat: "CMS", name: "WordPress", re: rx(`/wp-(?:content|includes)/`), implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "Drupal", re: rx(`/sites/(?:default|all)/(?:files|themes|modules)/|Drupal\.settings`), implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "Joomla", re: rx(`/media/jui/|/components/com_`), implies: []string{"Language:PHP"}},
	{cat: "CMS", name: "Shopify", re: rx(`cdn\.shopify\.com`)},
	{cat: "CMS", name: "Wix", re: rx(`static\.wixstatic\.com`)},
	{cat: "CMS", name: "Squarespace", re: rx(`static1\.squarespace\.com`)},
	{cat: "Framework", name: "Next.js", re: rx(`__NEXT_DATA__|/_next/static/`), implies: []string{"JS library:React"}},
	{cat: "Framework", name: "Nuxt", re: rx(`__NUXT__|/_nuxt/`), implies: []string{"JS library:Vue.js"}},
	{cat: "Framework", name: "SvelteKit", re: rx(`__sveltekit`), implies: []string{"JS library:Svelte"}},
	{cat: "Framework", name: "Django", re: rx(`csrfmiddlewaretoken`), implies: []string{"Language:Python"}},
	{cat: "Framework", name: "Ruby on Rails", re: rx(`<meta name="csrf-param" content="authenticity_token"`), implies: []string{"Language:Ruby"}},
	{cat: "Framework", name: "ASP.NET", re: rx(`__VIEWSTATE|__EVENTVALIDATION`), implies: []string{"Language:.NET"}},
	{cat: "Framework", name: "Spring Boot", re: rx(`Whitelabel Error Page`), implies: []string{"Language:Java"}},
	{cat: "App server", name: "Apache Tomcat", re: rx(`Apache Tomcat/(\d[\d.]*)`), implies: []string{"Language:Java"}},
	{cat: "JS library", name: "Angular", re: rx(`ng-version="([\d.]+)"`)},
	{cat: "JS library", name: "AngularJS", re: rx(`\sng-app[=\s>]|angular(?:\.min)?\.js`)},
	{cat: "JS library", name: "React", re: rx(`data-reactroot|data-reactid|react(?:-dom)?(?:\.production)?(?:\.min)?\.js`)},
	{cat: "JS library", name: "Vue.js", re: rx(`\sdata-v-[0-9a-f]{8}|vue(?:@([\d.]+))?(?:/dist/vue)?(?:\.global)?(?:\.prod|\.min)?\.js`)},
	{cat: "JS library", name: "jQuery", re: rx(`jquery[.-]?(\d+\.\d+(?:\.\d+)?)?(?:\.slim)?(?:\.min)?\.js`)},
	{cat: "JS library", name: "Bootstrap", re: rx(`bootstrap(?:@([\d.]+))?[^"']*?(?:\.min)?\.(?:css|js)`)},
	{cat: "Analytics", name: "Google Analytics", re: rx(`google-analytics\.com/|gtag\('config'`)},
	{cat: "Analytics", name: "Google Tag Manager", re: rx(`googletagmanager\.com/gtm\.js`)},
	{cat: "Debug", name: "Werkzeug debugger", re: rx(`Werkzeug Debugger|__debugger__`)},
	{cat: "Debug", name: "Django debug page", re: rx(`You're seeing this error because you have <code>DEBUG = True</code>`)},
	{cat: "Debug", name: "Laravel Ignition", re: rx(`window\.ignite|ignition-`)},
	{cat: "Debug", name: "Python traceback", re: rx(`Traceback \(most recent call last\)`)},
	{cat: "Debug", name: "Java stack trace", re: rx(`at [a-z]+(?:\.[a-zA-Z_$][\w$]*)+\([A-Z]\w*\.java:\d+\)`)},
	{cat: "Debug", name: "PHP error", re: rx(`<b>(?:Fatal error|Warning|Parse error|Notice)</b>:.+ on line <b>\d+</b>`)},
}

var (
	productRe   = rx(`([A-Za-z][\w.!\-]*)(?:/([\w.\-+~]+))?`)
	commentRe   = rx(`\(([^)]*)\)`)
	generatorRe = []*regexp.Regexp{
		rx(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)`),
		rx(`(?i)<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']`),
	}
	nameVersionRe = rx(`^(.*?)[\s/-]+v?(\d[\w.\-]*)`)
	// "Jetty(9.4.43.v20210629)" holds a version where others have a comment.
	parenVersionRe = rx(`([A-Za-z])\((\d+(?:\.\d+)+)[^)]*\)`)
)

type fingerprinter struct {
	byHost map[string]*hostAcc
	// inScope hosts may be credited with an external service their pages call (via Origin/Referer).
	inScope map[string]bool
}

type hostAcc struct {
	scanned int
	tech    map[string]*Tech // key "Category:Name"
}

func (f *fingerprinter) host(h string) *hostAcc {
	if f.byHost == nil {
		f.byHost = map[string]*hostAcc{}
	}
	a := f.byHost[h]
	if a == nil {
		a = &hostAcc{tech: map[string]*Tech{}}
		f.byHost[h] = a
	}
	return a
}

// add credits host with the technologies of one exchange.
func (f *fingerprinter) add(host string, facts *Facts) {
	a := f.host(host)
	a.scanned++
	for _, h := range facts.Tech {
		id := facts.ID
		if h.Implied {
			id = 0
		}
		a.add(h.Cat, h.Name, h.Ver, h.Evidence, id, h.Implied)
	}
	if facts.Svc != "" {
		f.creditApp(host, facts)
	}
}

// techHits fingerprints one exchange. svc is the identity provider or third-party service the request
// went to, if any, and app the host[:port] of the page that sent it there.
func techHits(ex *capture.Exchange) (hits []Hit, svc service, app string) {
	if !ex.HasResponse {
		return nil, service{}, ""
	}
	// Clone: a substring would keep the whole body in memory.
	hit := func(h Hit) {
		hits = append(hits, Hit{h.Cat, strings.Clone(h.Name), strings.Clone(h.Ver), strings.Clone(h.Evidence), h.Implied})
	}
	rec := func(cat, name, ver, evidence string, implies []string) {
		hit(Hit{cat, name, ver, evidence, false})
		for _, im := range implies {
			c, n, _ := strings.Cut(im, ":")
			hit(Hit{c, n, "", "implied by " + name, true})
		}
	}
	hs := ex.Response.Headers
	for _, h := range hs {
		switch strings.ToLower(h.Name) {
		case "server", "x-powered-by", "x-generator", "x-server", "x-turbo-charged-by":
			products(h.Name+": "+h.Value, h.Value, strings.EqualFold(h.Name, "server"), rec)
		}
	}
	u, err := url.Parse(ex.Request.URL)
	if err != nil {
		u = &url.URL{}
	}
	// A failed request, or one the active scan guessed, says nothing about what the path belongs to.
	pathOK := ex.Response.Status < 400 && !contains(ex.Tags, "probe")
	reqText, resText := textOf(&ex.Request.Message), textOf(&ex.Response.Message)
	for _, r := range rules {
		msg, text := &ex.Response.Message, resText
		if r.req {
			msg, text = &ex.Request.Message, reqText
		}
		switch {
		case r.path != nil:
			if pathOK && r.path.MatchString(u.Path) {
				rec(r.cat, r.name, "", "path "+short(u.Path), r.implies)
			}
		case r.header != "":
			for _, h := range msg.Headers {
				if !strings.EqualFold(h.Name, r.header) {
					continue
				}
				ver := ""
				if r.re != nil {
					m := r.re.FindStringSubmatch(h.Value)
					if m == nil {
						continue
					}
					ver = group1(m)
				}
				v := short(h.Value)
				if r.redact {
					v = mask(h.Value)
				}
				rec(r.cat, r.name, ver, h.Name+": "+v, r.implies)
			}
		case r.cookie != nil:
			for _, h := range hs {
				if !strings.EqualFold(h.Name, "Set-Cookie") {
					continue
				}
				name, _, _ := strings.Cut(h.Value, "=")
				if r.cookie.MatchString(strings.TrimSpace(name)) {
					rec(r.cat, r.name, "", "Set-Cookie: "+strings.TrimSpace(name), r.implies)
				}
			}
			// Browsers also send cookies that a sibling subdomain or another port set, so a cookie in
			// the request is only a hint.
			for _, h := range ex.Request.Headers {
				if !strings.EqualFold(h.Name, "Cookie") {
					continue
				}
				for _, c := range strings.Split(h.Value, ";") {
					name, _, _ := strings.Cut(strings.TrimSpace(c), "=")
					if r.cookie.MatchString(name) {
						hit(Hit{r.cat, r.name, "", "sent Cookie: " + name, true})
					}
				}
			}
		default:
			if !text.is(r.ct) || !strings.Contains(text.body, r.kw) {
				continue
			}
			if loc := r.re.FindStringSubmatchIndex(text.body); loc != nil {
				ver := ""
				if len(loc) > 3 && loc[2] >= 0 {
					ver = text.body[loc[2]:loc[3]]
				}
				ev := short(text.body[loc[0]:loc[1]])
				if text.is("") { // text around a match in JSON or scripts may hold secrets
					ev = snippet(text.body, loc[0], loc[1])
				}
				rec(r.cat, r.name, ver, "body: "+ev, r.implies)
			}
		}
	}
	html := ""
	if resText.is("") {
		html = resText.body
	}
	serviceHits(hs, html, hit)
	if idp := auth(ex, resText.body, rec); idp != "" {
		svc = service{"Identity provider", idp}
	} else if s, ok := serviceOf(u.Hostname()); ok {
		svc = s
		rec(s.cat, s.name, "", "request to "+u.Host, nil)
	}
	// Following a link to a service's site is not using it. Sign-in does work by opening pages.
	link := svc.cat != "Identity provider" && capture.Get(ex.Request.Headers, "Sec-Fetch-Dest") == "document"
	if svc.name != "" && !link {
		from := capture.Get(ex.Request.Headers, "Origin")
		if from == "" || from == "null" {
			from = capture.Get(ex.Request.Headers, "Referer")
		}
		if u, err := url.Parse(from); err == nil {
			app = u.Host
		}
	}
	pageHits(html, rec)
	return hits, svc, app
}

// pageHits reads the generator tags of a page and the WordPress plugins and themes it loads.
func pageHits(html string, rec func(cat, name, ver, evidence string, implies []string)) {
	for _, re := range generatorRe {
		for _, m := range re.FindAllStringSubmatch(html, 10) { // plugins add their own tags
			gen := strings.TrimSpace(m[1])
			name, ver := gen, ""
			if v := nameVersionRe.FindStringSubmatch(gen); v != nil {
				name, ver = v[1], v[2]
			}
			p := lookup(name)
			if p.name == "" {
				p = prod{"Generator", name, nil}
			}
			rec(p.cat, p.name, ver, `<meta name="generator" content="`+short(gen)+`">`, p.implies)
		}
	}
	seen := map[string]bool{}
	for _, m := range wpPluginRe.FindAllStringSubmatch(html, -1) {
		if k := m[1] + m[2]; !seen[k] && len(seen) < maxWPPlugins {
			seen[k] = true
			rec("CMS plugin", m[2]+map[string]string{"plugins": " (plugin)", "themes": " (theme)"}[m[1]], "", "body: "+short(m[0]), nil)
		}
	}
}

// text is a decoded body with the content type that tells which rules apply to it.
type text struct{ ct, body string }

func textOf(m *capture.Message) text {
	ct := strings.ToLower(capture.Get(m.Headers, "Content-Type"))
	for _, s := range []string{"html", "javascript", "json", "xml", "text/plain", "x-www-form-urlencoded"} {
		if strings.Contains(ct, s) {
			return text{ct, decoded(m, maxHTMLScan)}
		}
	}
	return text{}
}

// is reports whether the text has one of the space-separated types ("" = html).
func (t text) is(types string) bool {
	if t.body == "" {
		return false
	}
	if types == "" {
		types = "html"
	}
	for _, s := range strings.Fields(types) {
		if strings.Contains(t.ct, s) {
			return true
		}
	}
	return false
}

// creditApp records a service on the in-scope app host whose page called it (Origin or Referer).
func (f *fingerprinter) creditApp(svcHost string, facts *Facts) {
	app := hostname(facts.App)
	if app == "" || app == svcHost || !f.inScope[app] || idpOf(app) != "" {
		return
	}
	if _, ok := serviceOf(app); ok {
		return
	}
	f.host(app).add(facts.SvcCat, facts.Svc, "", "calls "+svcHost+" (Origin/Referer "+facts.App+")", facts.ID, false)
}

// products parses "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f PHP/7.4.3" style values.
func products(evidence, v string, server bool, rec func(cat, name, ver, evidence string, implies []string)) {
	evidence = short(evidence)
	v = parenVersionRe.ReplaceAllString(v, "$1/$2")
	for _, c := range commentRe.FindAllStringSubmatch(v, -1) {
		if os := osHint(c[1]); os != "" {
			rec("OS", os, "", evidence, nil)
		}
	}
	rest := commentRe.ReplaceAllString(v, " ")
	for _, part := range strings.Split(rest, ",") {
		ms := productRe.FindAllStringSubmatch(part, -1)
		for i, m := range ms {
			name, ver := m[1], m[2]
			p := lookup(name)
			if p.name == "" {
				if i > 0 {
					continue // unknown trailing token, e.g. a module we don't track
				}
				// Unknown leading product: keep the whole value so "Google Frontend" stays one name.
				cat := "Platform"
				if server {
					cat = "Web server"
				}
				if len(ms) == 1 {
					p = prod{cat, name, nil}
				} else {
					p, ver = prod{cat, strings.TrimSpace(part), nil}, ""
				}
			}
			rec(p.cat, p.name, ver, evidence, p.implies)
			// Distro builds leak the OS in the version: PHP/7.4.3-4ubuntu2, nginx/1.14.2-deb.
			if j := strings.IndexAny(ver, "-+~"); j >= 0 {
				if os := osHint(ver[j:]); os != "" {
					rec("OS", os, "", evidence, nil)
				}
			}
			if p.name == strings.TrimSpace(part) && len(ms) > 1 {
				break
			}
		}
	}
}

func lookup(name string) prod {
	l := strings.ToLower(strings.TrimSpace(name))
	if p, ok := known[l]; ok {
		return p
	}
	if first, _, ok := strings.Cut(l, " "); ok {
		return known[first]
	}
	return prod{}
}

func osHint(s string) string {
	s = strings.ToLower(s)
	for _, h := range osHints {
		if strings.Contains(s, h.sub) {
			return h.os
		}
	}
	return ""
}

func (a *hostAcc) add(cat, name, ver, evidence string, id uint64, implied bool) {
	k := cat + ":" + name
	t := a.tech[k]
	if t == nil {
		t = &Tech{Category: cat, Name: name, Versions: []string{}, Evidence: evidence, ID: id, Implied: implied}
		a.tech[k] = t
	}
	if t.Implied && !implied { // direct evidence beats an inference
		t.Implied, t.Evidence, t.ID = false, evidence, id
	}
	if !implied && t.lastID != id {
		t.lastID = id
		t.Count++
	}
	if ver != "" && len(t.Versions) < maxVersions && !contains(t.Versions, ver) {
		t.Versions = append(t.Versions, ver)
	}
}

func (f *fingerprinter) report() []HostTech {
	out := []HostTech{}
	for h, a := range f.byHost {
		ht := HostTech{Host: h, Scanned: a.scanned, Tech: []Tech{}}
		for _, t := range a.tech {
			sort.Strings(t.Versions)
			ht.Tech = append(ht.Tech, *t)
		}
		sort.Slice(ht.Tech, func(i, j int) bool {
			x, y := ht.Tech[i], ht.Tech[j]
			return x.Category < y.Category || x.Category == y.Category && x.Name < y.Name
		})
		out = append(out, ht)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func group1(m []string) string {
	if len(m) > 1 {
		return m[1]
	}
	return ""
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func short(s string) string {
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

func snippet(s string, i, j int) string {
	i, j = max(0, i-30), min(len(s), j+30)
	return short(strings.Join(strings.Fields(s[i:j]), " "))
}

// Fingerprint returns the technologies one exchange reveals, as found by the analytics
// fingerprinter (security uses it to match versions against vulnerability data).
func Fingerprint(ex *capture.Exchange) []Tech {
	var f fingerprinter
	hits, _, _ := techHits(ex)
	f.add("", &Facts{ID: ex.ID, Tech: hits})
	for _, h := range f.report() {
		return h.Tech
	}
	return nil
}
