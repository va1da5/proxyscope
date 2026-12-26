package analytics

import (
	"net/url"
	"strings"

	"proxyscope/internal/capture"
)

type service struct{ cat, name string }

// services maps a host (exact or as a suffix after a dot) to the third-party service behind it.
// Prefer the host that serves the script or API over the marketing site.
var services = map[string]service{
	"google-analytics.com":                 {"Analytics", "Google Analytics"},
	"analytics.google.com":                 {"Analytics", "Google Analytics"},
	"googletagmanager.com":                 {"Analytics", "Google Tag Manager"},
	"cdn.segment.com":                      {"Analytics", "Segment"},
	"api.segment.io":                       {"Analytics", "Segment"},
	"mixpanel.com":                         {"Analytics", "Mixpanel"},
	"mxpnl.com":                            {"Analytics", "Mixpanel"},
	"amplitude.com":                        {"Analytics", "Amplitude"},
	"heapanalytics.com":                    {"Analytics", "Heap"},
	"hotjar.com":                           {"Analytics", "Hotjar"},
	"hotjar.io":                            {"Analytics", "Hotjar"},
	"clarity.ms":                           {"Analytics", "Microsoft Clarity"},
	"fullstory.com":                        {"Analytics", "FullStory"},
	"posthog.com":                          {"Analytics", "PostHog"},
	"plausible.io":                         {"Analytics", "Plausible"},
	"usefathom.com":                        {"Analytics", "Fathom"},
	"matomo.cloud":                         {"Analytics", "Matomo"},
	"cloudflareinsights.com":               {"Analytics", "Cloudflare Web Analytics"},
	"mc.yandex.ru":                         {"Analytics", "Yandex Metrica"},
	"scorecardresearch.com":                {"Analytics", "Comscore"},
	"mouseflow.com":                        {"Analytics", "Mouseflow"},
	"logrocket.com":                        {"Monitoring", "LogRocket"},
	"logrocket.io":                         {"Monitoring", "LogRocket"},
	"sentry.io":                            {"Monitoring", "Sentry"},
	"sentry-cdn.com":                       {"Monitoring", "Sentry"},
	"nr-data.net":                          {"Monitoring", "New Relic"},
	"js-agent.newrelic.com":                {"Monitoring", "New Relic"},
	"datadoghq-browser-agent.com":          {"Monitoring", "Datadog"},
	"browser-intake-datadoghq.com":         {"Monitoring", "Datadog"},
	"browser-intake-datadoghq.eu":          {"Monitoring", "Datadog"},
	"live.dynatrace.com":                   {"Monitoring", "Dynatrace"},
	"bugsnag.com":                          {"Monitoring", "Bugsnag"},
	"api.rollbar.com":                      {"Monitoring", "Rollbar"},
	"api.honeycomb.io":                     {"Monitoring", "Honeycomb"},
	"applicationinsights.azure.com":        {"Monitoring", "Azure Application Insights"},
	"dc.services.visualstudio.com":         {"Monitoring", "Azure Application Insights"},
	"js.stripe.com":                        {"Payments", "Stripe"},
	"api.stripe.com":                       {"Payments", "Stripe"},
	"stripe.network":                       {"Payments", "Stripe"},
	"paypalobjects.com":                    {"Payments", "PayPal"},
	"api.paypal.com":                       {"Payments", "PayPal"},
	"braintreegateway.com":                 {"Payments", "Braintree"},
	"braintree-api.com":                    {"Payments", "Braintree"},
	"adyen.com":                            {"Payments", "Adyen"},
	"klarnacdn.net":                        {"Payments", "Klarna"},
	"squarecdn.com":                        {"Payments", "Square"},
	"checkout.razorpay.com":                {"Payments", "Razorpay"},
	"api.razorpay.com":                     {"Payments", "Razorpay"},
	"cdn.paddle.com":                       {"Payments", "Paddle"},
	"js.mollie.com":                        {"Payments", "Mollie"},
	"intercom.io":                          {"Support", "Intercom"},
	"intercomcdn.com":                      {"Support", "Intercom"},
	"zdassets.com":                         {"Support", "Zendesk"},
	"client.crisp.chat":                    {"Support", "Crisp"},
	"js.driftt.com":                        {"Support", "Drift"},
	"embed.tawk.to":                        {"Support", "Tawk.to"},
	"livechatinc.com":                      {"Support", "LiveChat"},
	"launchdarkly.com":                     {"Feature flags", "LaunchDarkly"},
	"optimizely.com":                       {"Feature flags", "Optimizely"},
	"statsigapi.net":                       {"Feature flags", "Statsig"},
	"configcat.com":                        {"Feature flags", "ConfigCat"},
	"cdn.growthbook.io":                    {"Feature flags", "GrowthBook"},
	"visualwebsiteoptimizer.com":           {"Feature flags", "VWO"},
	"challenges.cloudflare.com":            {"Bot protection", "Cloudflare Turnstile"},
	"recaptcha.net":                        {"Bot protection", "reCAPTCHA"},
	"hcaptcha.com":                         {"Bot protection", "hCaptcha"},
	"arkoselabs.com":                       {"Bot protection", "Arkose Labs"},
	"funcaptcha.com":                       {"Bot protection", "Arkose Labs"},
	"js.datadome.co":                       {"Bot protection", "DataDome"},
	"captcha-delivery.com":                 {"Bot protection", "DataDome"},
	"perimeterx.net":                       {"Bot protection", "HUMAN (PerimeterX)"},
	"px-cdn.net":                           {"Bot protection", "HUMAN (PerimeterX)"},
	"cookielaw.org":                        {"Consent", "OneTrust"},
	"cookiebot.com":                        {"Consent", "Cookiebot"},
	"usercentrics.eu":                      {"Consent", "Usercentrics"},
	"hs-scripts.com":                       {"Marketing", "HubSpot"},
	"hsforms.net":                          {"Marketing", "HubSpot"},
	"hs-analytics.net":                     {"Marketing", "HubSpot"},
	"connect.facebook.net":                 {"Marketing", "Meta Pixel / SDK"},
	"doubleclick.net":                      {"Marketing", "Google Ads"},
	"googlesyndication.com":                {"Marketing", "Google Ads"},
	"googleadservices.com":                 {"Marketing", "Google Ads"},
	"snap.licdn.com":                       {"Marketing", "LinkedIn Insight"},
	"analytics.tiktok.com":                 {"Marketing", "TikTok Pixel"},
	"static.ads-twitter.com":               {"Marketing", "X (Twitter) Pixel"},
	"bat.bing.com":                         {"Marketing", "Microsoft Advertising"},
	"klaviyo.com":                          {"Marketing", "Klaviyo"},
	"list-manage.com":                      {"Marketing", "Mailchimp"},
	"criteo.com":                           {"Marketing", "Criteo"},
	"firebaseio.com":                       {"Backend service", "Firebase"},
	"firestore.googleapis.com":             {"Backend service", "Firebase"},
	"firebaseinstallations.googleapis.com": {"Backend service", "Firebase"},
	"supabase.co":                          {"Backend service", "Supabase"},
	"convex.cloud":                         {"Backend service", "Convex"},
	"hasura.app":                           {"Backend service", "Hasura"},
	"algolia.net":                          {"Backend service", "Algolia"},
	"algolianet.com":                       {"Backend service", "Algolia"},
	"ctfassets.net":                        {"Backend service", "Contentful"},
	"cdn.contentful.com":                   {"Backend service", "Contentful"},
	"api.sanity.io":                        {"Backend service", "Sanity"},
	"cdn.sanity.io":                        {"Backend service", "Sanity"},
	"cdn.prismic.io":                       {"Backend service", "Prismic"},
	"js.pusher.com":                        {"Backend service", "Pusher"},
	"pusherapp.com":                        {"Backend service", "Pusher"},
	"ably.io":                              {"Backend service", "Ably"},
	"api.mapbox.com":                       {"Backend service", "Mapbox"},
	"maps.googleapis.com":                  {"Backend service", "Google Maps"},
	"res.cloudinary.com":                   {"Backend service", "Cloudinary"},
	"imgix.net":                            {"Backend service", "imgix"},
	"api.openai.com":                       {"AI service", "OpenAI API"},
	"api.anthropic.com":                    {"AI service", "Anthropic API"},
	"generativelanguage.googleapis.com":    {"AI service", "Google Gemini API"},
	"cdn.jsdelivr.net":                     {"CDN", "jsDelivr"},
	"unpkg.com":                            {"CDN", "unpkg"},
	"cdnjs.cloudflare.com":                 {"CDN", "cdnjs"},
}

// serviceOf names the third-party service behind a host name (without port).
func serviceOf(host string) (service, bool) {
	host = strings.ToLower(host)
	for {
		if s, ok := services[host]; ok {
			return s, true
		}
		_, rest, ok := strings.Cut(host, ".")
		if !ok {
			return service{}, false
		}
		host = rest
	}
}

var srcHostRe = rx(`(?i)\ssrc=["']?(?:https?:)?//([\w.-]+)`)

// serviceHits finds services that a page loads (src attributes) or that its CSP allows. An allowed
// host may never be used, so a CSP match only counts as implied.
func serviceHits(hs []capture.Header, html string, hit func(Hit)) {
	seen := map[service]bool{}
	add := func(host, evidence string, implied bool) {
		if s, ok := serviceOf(host); ok && !seen[s] {
			seen[s] = true
			hit(Hit{s.cat, s.name, "", evidence + host, implied})
		}
	}
	for _, m := range srcHostRe.FindAllStringSubmatch(html, -1) {
		add(m[1], "body: loads ", false)
	}
	for _, h := range hs {
		if !strings.EqualFold(h.Name, "Content-Security-Policy") && !strings.EqualFold(h.Name, "Content-Security-Policy-Report-Only") {
			continue
		}
		for _, src := range strings.FieldsFunc(h.Value, func(r rune) bool { return r == ' ' || r == ';' || r == ',' }) {
			if _, rest, ok := strings.Cut(src, "://"); ok {
				src = rest
			}
			if u, err := url.Parse("//" + strings.TrimPrefix(src, "*.")); err == nil {
				add(u.Hostname(), "allowed by "+h.Name+": ", true)
			}
		}
	}
}
