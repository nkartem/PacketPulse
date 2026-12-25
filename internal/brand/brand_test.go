package brand

import (
	"strings"
	"testing"
)

func TestOf(t *testing.T) {
	for _, c := range []struct{ host, owner, name, by string }{
		{"rr3---sn-abc.googlevideo.com", "GOOGLE, US", "YouTube", BySite},
		{"YouTubei.googleapis.com.", "", "YouTube", BySite},
		{"fonts.googleapis.com", "", "Google", BySite},
		{"scontent.cdninstagram.com", "FACEBOOK, US", "Instagram", BySite},
		{"17-courier.push.apple.com", "", "Уведомления Apple", BySite},
		{"server-1-2.r.cloudfront.net", "AMAZON-02, US", "Amazon AWS", BySite},
		{"1.courier-push-apple.com.akadns.net", "", "Уведомления Apple", BySite},
		{"www.apple.com.edgekey.net", "AKAMAI-AS, US", "Apple", BySite},
		{"e1.example.org.edgekey.net", "", "Akamai", BySite},
		{"example.org", "CLOUDFLARENET, US", "Cloudflare", ByOwner},
		{"", "FACEBOOK, US", "Meta (Facebook, Instagram, WhatsApp)", ByOwner},
		{"", "GOOGLE-CLOUD-PLATFORM, US", "Google Cloud", ByOwner},
		{"", "AMAZON-02 - Amazon.com, Inc., US", "Amazon AWS", ByOwner},
		// похожее имя это другой сайт
		{"notyoutube.com", "", "", ""},
		{"youtube.com.example.org", "", "", ""},
		{"", "APPLETON-NET, US", "", ""},
		{"", "", "", ""},
		{".", " ", "", ""},
		{"com", "", "", ""},
	} {
		if name, by := Of(c.host, c.owner); name != c.name || by != c.by {
			t.Errorf("Of(%q, %q) = %q, %q; нужно %q, %q", c.host, c.owner, name, by, c.name, c.by)
		}
	}
}

func TestSitesAreUnique(t *testing.T) {
	for s := range sites {
		if s != strings.ToLower(s) || !strings.Contains(s, ".") {
			t.Errorf("запись %q не похожа на имя сайта", s)
		}
	}
}
