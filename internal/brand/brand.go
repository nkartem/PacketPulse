// Package brand узнаёт известный сервис (YouTube, Instagram, Steam…) по имени
// сайта, а если имени нет, по владельцу адреса. Списки лежат прямо здесь:
// запросов в интернет пакет не делает.
package brand

import "strings"

// Откуда известно название.
const (
	BySite  = "site"  // по имени сайта: из TLS или DNS
	ByOwner = "owner" // только по владельцу адреса: точный сервис неизвестен
	ByPTR   = "ptr"   // только по обратному DNS: не проверено
)

// Of называет сервис. host это имя сайта или сервера, owner это название
// автономной системы («GOOGLE, US»), оба могут быть пустыми. Имя сайта важнее:
// на адресах облаков живут чужие сервисы.
func Of(host, owner string) (name, by string) {
	if name = bySite(host); name != "" {
		return name, BySite
	}
	if name = byOwner(owner); name != "" {
		return name, ByOwner
	}
	return "", ""
}

// OfServer называет сервис, когда известно и имя из обратного DNS. Его пишет
// владелец адреса и может назвать свой сервер хоть youtube.com. Поэтому такое
// имя годится, только если нет ни имени сайта, ни владельца, и помечается ByPTR.
func OfServer(site, ptr, owner string) (name, by string) {
	if site != "" || owner != "" {
		return Of(site, owner)
	}
	if name = bySite(ptr); name != "" {
		return name, ByPTR
	}
	return "", ""
}

// bySite ищет самый длинный известный конец имени: у s.youtube.com это
// youtube.com. Сравниваем целые части, иначе подошёл бы notyoutube.com.
func bySite(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	// www.apple.com.edgekey.net: сайт целиком записан перед именем Akamai.
	for _, cdn := range []string{".edgekey.net", ".edgesuite.net", ".akadns.net"} {
		if site, ok := strings.CutSuffix(h, cdn); ok {
			if name := bySite(site); name != "" {
				return name
			}
		}
	}
	for h != "" {
		if name := sites[h]; name != "" {
			return name
		}
		_, rest, ok := strings.Cut(h, ".")
		if !ok {
			return ""
		}
		h = rest
	}
	return ""
}

// byOwner сравнивает начало названия автономной системы целыми словами:
// «APPLE-ENGINEERING, US» это Apple, а «APPLETON-NET» нет.
func byOwner(owner string) string {
	o := strings.ToUpper(strings.TrimSpace(owner))
	for _, x := range owners {
		rest, ok := strings.CutPrefix(o, x.prefix)
		if ok && (rest == "" || strings.ContainsRune(" -_,.0123456789", rune(rest[0]))) {
			return x.name
		}
	}
	return ""
}

var sites = expand(map[string]string{
	// видео и музыка
	"YouTube":     "youtube.com youtu.be googlevideo.com ytimg.com youtube-nocookie.com youtubei.googleapis.com youtube.googleapis.com yt3.ggpht.com youtubekids.com",
	"Netflix":     "netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net netflix.net",
	"Twitch":      "twitch.tv ttvnw.net jtvnw.net twitchcdn.net",
	"TikTok":      "tiktok.com tiktokcdn.com tiktokv.com tiktokcdn-us.com tiktokcdn-eu.com tiktokv.eu tiktokv.us ttwstatic.com",
	"Spotify":     "spotify.com scdn.co spotifycdn.com spotify.net",
	"SoundCloud":  "soundcloud.com sndcdn.com",
	"Disney+":     "disneyplus.com disney-plus.net dssott.com bamgrid.com",
	"Prime Video": "primevideo.com amazonvideo.com aiv-cdn.net aiv-delivery.net pv-cdn.net",
	"Vimeo":       "vimeo.com vimeocdn.com",
	"Deezer":      "deezer.com dzcdn.net",
	"Apple Music": "music.apple.com itunes.apple.com audio-ssl.itunes.apple.com",
	"Apple TV":    "tv.apple.com",
	"Rutube":      "rutube.ru",
	"Кинопоиск":   "kinopoisk.ru",
	"Megogo":      "megogo.net megogo.ru",

	// соцсети и общение
	"Instagram":       "instagram.com cdninstagram.com ig.me",
	"Facebook":        "facebook.com facebook.net fbcdn.net fb.com fbsbx.com",
	"Messenger":       "messenger.com m.me",
	"WhatsApp":        "whatsapp.com whatsapp.net wa.me",
	"Threads":         "threads.net threads.com",
	"Telegram":        "telegram.org t.me telegram.me telesco.pe tdesktop.com telegram-cdn.org",
	"X (Twitter)":     "twitter.com x.com twimg.com t.co",
	"Snapchat":        "snapchat.com sc-cdn.net snapkit.com snap-dev.net",
	"Pinterest":       "pinterest.com pinimg.com",
	"Reddit":          "reddit.com redd.it redditmedia.com redditstatic.com",
	"LinkedIn":        "linkedin.com licdn.com",
	"Discord":         "discord.com discord.gg discordapp.com discordapp.net discord.media",
	"Signal":          "signal.org whispersystems.org",
	"Viber":           "viber.com",
	"Zoom":            "zoom.us zoom.com zoomgov.com",
	"Slack":           "slack.com slack-edge.com slackb.com slack-msgs.com",
	"Skype":           "skype.com",
	"Microsoft Teams": "teams.microsoft.com teams.live.com teams.cdn.office.net",
	"FaceTime":        "facetime.apple.com",
	"iMessage":        "ess.apple.com",
	"VK":              "vk.com vk.ru vk.me userapi.com vk-cdn.net vkvideo.ru vkuser.net",
	"OK.ru":           "ok.ru mycdn.me odnoklassniki.ru",

	// поиск, почта, работа
	"Google":           "google.com googleapis.com gstatic.com googleusercontent.com ggpht.com google.ru google.com.ua google.de google.co.uk google.pl gvt1.com gvt2.com gvt3.com 1e100.net withgoogle.com goo.gl app-measurement.com",
	"Gmail":            "gmail.com mail.google.com imap.gmail.com smtp.gmail.com gmail.googleapis.com",
	"Google Drive":     "drive.google.com docs.google.com drive.googleapis.com",
	"Google Meet":      "meet.google.com",
	"Google Maps":      "maps.google.com maps.googleapis.com",
	"Google Play":      "play.google.com play.googleapis.com android.clients.google.com",
	"Android (Google)": "mtalk.google.com connectivitycheck.gstatic.com",
	"Firebase":         "firebaseio.com firebase.google.com crashlytics.com firebaseinstallations.googleapis.com firebaselogging.googleapis.com",
	"Реклама и статистика Google": "doubleclick.net googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com googletagservices.com admob.com 2mdn.net",
	"Google Cloud": "cloud.google.com run.app appspot.com",
	"Bing":         "bing.com bing.net",
	"DuckDuckGo":   "duckduckgo.com",
	"Яндекс":       "yandex.ru yandex.net yandex.com yandex.ua yastatic.net ya.ru",
	"Mail.ru":      "mail.ru imgsmail.ru",
	"Yahoo":        "yahoo.com yimg.com yahoodns.net",
	"Proton":       "proton.me protonmail.com protonvpn.com",
	"Notion":       "notion.so notion.com notion.site",
	"Figma":        "figma.com",
	"Trello":       "trello.com",
	"Atlassian":    "atlassian.com atlassian.net jira.com bitbucket.org",
	"Dropbox":      "dropbox.com dropboxapi.com dropboxusercontent.com dropboxstatic.com",
	"Wikipedia":    "wikipedia.org wikimedia.org",
	"Datadog":      "datadoghq.com datadoghq.eu",
	"Sentry":       "sentry.io sentry-cdn.com",

	// нейросети и разработка
	"ChatGPT (OpenAI)": "openai.com chatgpt.com oaistatic.com oaiusercontent.com",
	"Claude":           "claude.ai anthropic.com claude.com claudeusercontent.com",
	"GitHub":           "github.com githubusercontent.com github.io githubassets.com ghcr.io githubcopilot.com",
	"GitLab":           "gitlab.com",
	"Docker":           "docker.com docker.io",
	"npm":              "npmjs.org npmjs.com",
	"PyPI":             "pypi.org pythonhosted.org",
	"Homebrew":         "brew.sh",
	"JetBrains":        "jetbrains.com",
	"VS Code":          "visualstudio.com vscode-cdn.net vscode.dev",

	// системы и магазины программ
	"Apple":             "apple.com aaplimg.com mzstatic.com cdn-apple.com apple-dns.net apple.news",
	"iCloud":            "icloud.com icloud-content.com apple-cloudkit.com me.com",
	"App Store":         "apps.apple.com",
	"Уведомления Apple": "push.apple.com courier-push-apple.com",
	"Siri":              "siri.apple.com",
	"Microsoft":         "microsoft.com msftncsi.com msftconnecttest.com msedge.net live.com msn.com microsoftonline.com msauth.net",
	"Microsoft 365":     "office.com office.net office365.com outlook.com sharepoint.com",
	"OneDrive":          "onedrive.com onedrive.live.com 1drv.com",
	"Windows Update":    "windowsupdate.com update.microsoft.com delivery.mp.microsoft.com",
	"Samsung":           "samsung.com samsungcloud.com samsungapps.com samsungcloudsolution.com samsungcloud.tv samsungosp.com samsungdm.com samsungelectronics.com",
	"Xiaomi":            "xiaomi.com xiaomi.net miui.com mi.com mi-img.com",
	"Huawei":            "huawei.com hicloud.com dbankcloud.com",
	"OPPO / realme":     "heytapmobile.com heytapmobi.com heytapdl.com coloros.com realme.com oppomobile.com allawnos.com",
	"LG":                "lge.com lgtvsdp.com lgtvcommon.com lgappstv.com",
	"Mozilla Firefox":   "mozilla.org mozilla.com mozilla.net firefox.com",

	// игры
	"Steam":       "steampowered.com steamcommunity.com steamcontent.com steamstatic.com steamserver.net steamgames.com steamusercontent.com",
	"PlayStation": "playstation.com playstation.net sonyentertainmentnetwork.com",
	"Xbox":        "xbox.com xboxlive.com xboxservices.com",
	"Nintendo":    "nintendo.com nintendo.net nintendowifi.net",
	"Epic Games":  "epicgames.com epicgames.dev unrealengine.com fortnite.com",
	"Roblox":      "roblox.com rbxcdn.com",
	"Battle.net":  "battle.net blizzard.com",
	"Riot Games":  "riotgames.com riotcdn.net leagueoflegends.com",
	"Minecraft":   "minecraft.net mojang.com minecraftservices.com",
	"EA":          "ea.com origin.com",

	// покупки, деньги, поездки
	"Amazon":      "amazon.com amazon.de amazon.co.uk amazon.pl media-amazon.com ssl-images-amazon.com amazon-adsystem.com",
	"Alexa":       "alexa.com alexa.amazon.com",
	"eBay":        "ebay.com ebaystatic.com ebayimg.com",
	"AliExpress":  "aliexpress.com aliexpress.ru alicdn.com",
	"PayPal":      "paypal.com paypalobjects.com",
	"Stripe":      "stripe.com stripe.network",
	"Uber":        "uber.com",
	"Booking":     "booking.com bstatic.com",
	"Airbnb":      "airbnb.com muscache.com",
	"Rozetka":     "rozetka.com.ua",
	"Ozon":        "ozon.ru ozone.ru",
	"Wildberries": "wildberries.ru wb.ru wbbasket.ru",
	"Сбер":        "sberbank.ru sber.ru",
	"Т-Банк":      "tinkoff.ru tbank.ru",

	// удалённый доступ и умный дом
	"TeamViewer":  "teamviewer.com",
	"AnyDesk":     "anydesk.com",
	"Tailscale":   "tailscale.com tailscale.io",
	"Tuya":        "tuyaeu.com tuyaus.com tuyacn.com tuya.com",
	"Philips Hue": "meethue.com",

	// облака и сети доставки: здесь живут чужие сервисы
	"Amazon AWS":      "amazonaws.com cloudfront.net awsstatic.com aws.amazon.com awsglobalaccelerator.com",
	"Microsoft Azure": "azure.com azureedge.net windows.net azurewebsites.net azurefd.net cloudapp.net trafficmanager.net",
	"Cloudflare":      "cloudflare.com cloudflare.net cloudflare-dns.com workers.dev pages.dev one.one.one.one cloudflareinsights.com",
	"Akamai":          "akamai.net akamaiedge.net akamaihd.net akamaitechnologies.com edgekey.net edgesuite.net akadns.net akamaized.net",
	"Fastly":          "fastly.net fastlylb.net",
	"Google DNS":      "dns.google",
	"Quad9":           "quad9.net",
	"Hetzner":         "your-server.de hetzner.com hetzner.cloud",
	"OVH":             "ovh.net ovh.com",
	"DigitalOcean":    "digitalocean.com digitaloceanspaces.com",
	"Let's Encrypt":   "letsencrypt.org lencr.org",
})

func expand(m map[string]string) map[string]string {
	res := map[string]string{}
	for name, list := range m {
		for _, s := range strings.Fields(list) {
			res[s] = name
		}
	}
	return res
}

// owners: начало названия автономной системы. У облаков и сетей доставки это
// только место, где лежит чужой сервис.
var owners = []struct{ prefix, name string }{
	{"GOOGLE-CLOUD-PLATFORM", "Google Cloud"}, {"GOOGLE", "Google"}, {"YOUTUBE", "YouTube"},
	{"FACEBOOK", "Meta (Facebook, Instagram, WhatsApp)"}, {"META", "Meta (Facebook, Instagram, WhatsApp)"},
	{"WHATSAPP", "WhatsApp"}, {"TELEGRAM", "Telegram"}, {"TWITTER", "X (Twitter)"},
	{"AS-SSI", "Netflix"}, {"NETFLIX", "Netflix"}, {"TWITCH", "Twitch"}, {"SPOTIFY", "Spotify"},
	{"APPLE", "Apple"}, {"MICROSOFT", "Microsoft"}, {"AMAZON", "Amazon AWS"},
	{"CLOUDFLARENET", "Cloudflare"}, {"CLOUDFLARE", "Cloudflare"}, {"AKAMAI", "Akamai"}, {"FASTLY", "Fastly"},
	{"VALVE", "Steam"}, {"BLIZZARD", "Battle.net"}, {"RIOT", "Riot Games"}, {"NINTENDO", "Nintendo"}, {"SONY", "Sony"},
	{"LINKEDIN", "LinkedIn"}, {"DROPBOX", "Dropbox"}, {"GITHUB", "GitHub"}, {"ZOOM", "Zoom"}, {"DISCORD", "Discord"},
	{"YANDEX", "Яндекс"}, {"VKONTAKTE", "VK"}, {"VK", "VK"}, {"MAILRU", "Mail.ru"},
	{"BYTEDANCE", "TikTok"}, {"TIKTOK", "TikTok"}, {"ALIBABA", "Alibaba"}, {"TENCENT", "Tencent"},
	{"HETZNER", "Hetzner"}, {"OVH", "OVH"}, {"DIGITALOCEAN", "DigitalOcean"}, {"ORACLE", "Oracle Cloud"},
}
