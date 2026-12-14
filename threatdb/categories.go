package threatdb

import (
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// These lists have a separate purpose. They are never malware indicators,
// never fed to the model and never used to create host firewall rules.
//
//go:embed sources.json data/nsfw.txt.gz data/gambling.medium.txt.gz data/social.txt.gz licenses/HaGeZi-*.txt
var familyData embed.FS

type Category struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Count   int      `json:"count"`
	Source  string   `json:"source"`
	Domains []string `json:"-"`
	File    string   `json:"-"`
}

func (c Category) Contains(site string) bool {
	for strings.Contains(site, ".") {
		if _, ok := slices.BinarySearch(c.Domains, site); ok {
			return true
		}
		_, site, _ = strings.Cut(site, ".")
	}
	return false
}
func (c Category) GzipSource() ([]byte, error) { return familyData.ReadFile("data/" + c.File + ".gz") }
func FamilyLicense() ([]byte, error) {
	license, err := familyData.ReadFile("licenses/HaGeZi-GPL-3.0.txt")
	if err != nil {
		return nil, err
	}
	disclaimer, err := familyData.ReadFile("licenses/HaGeZi-disclaimer.txt")
	if err != nil {
		return nil, err
	}
	return []byte("Website category data from HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists).\nNetScope converted the original wildcard lists into grouped browser rules. The original sources in lists/ and converted blocklists are distributed under GPL-3.0.\n\n" + string(disclaimer) + "\n\n" + string(license)), nil
}

var OpenCategories = sync.OnceValues(func() ([]Category, error) {
	sources, err := familyData.ReadFile("sources.json")
	if err != nil {
		return nil, err
	}
	var entries map[string]struct {
		SHA string `json:"sha256"`
	}
	if err = json.Unmarshal(sources, &entries); err != nil {
		return nil, err
	}
	groups := []Category{
		{ID: "adult", Name: "Adult content", Source: "HaGeZi NSFW", File: "nsfw.txt"},
		{ID: "gambling", Name: "Gambling", Source: "HaGeZi Gambling Medium", File: "gambling.medium.txt"},
		{ID: "social", Name: "Social networks", Source: "HaGeZi Social", File: "social.txt"},
		{ID: "games", Name: "Gaming", Source: "NetScope curated", Domains: strings.Fields("roblox.com roblox.net rbxcdn.com epicgames.com fortnite.com minecraft.net steampowered.com steamcommunity.com steamgames.com ea.com playstation.com xbox.com battle.net blizzard.com riotgames.com leagueoflegends.com playvalorant.com poki.com crazygames.com miniclip.com addictinggames.com coolmathgames.com kongregate.com newgrounds.com armorGames.com itch.io gog.com nintendo.com ubisoft.com runescape.com worldofwarcraft.com y8.com friv.com gamejolt.com now.gg geForceNow.com rockstargames.com bungie.net supercell.com chess.com lichess.org")},
		{ID: "video", Name: "Video streaming", Source: "NetScope curated", Domains: strings.Fields("youtube.com youtu.be youtube-nocookie.com youtubekids.com netflix.com primevideo.com disneyplus.com hulu.com max.com hbomax.com peacocktv.com paramountplus.com twitch.tv dailymotion.com vimeo.com crunchyroll.com tubitv.com pluto.tv sling.com tubi.tv kick.com rumble.com streamable.com tv.apple.com roku.com hotstar.com discoveryplus.com funimation.com viki.com britbox.com my5.tv channel4.com itv.com dazn.com fubo.tv mgmplus.com criterionchannel.com mubi.com plex.tv")},
	}
	for i := range groups {
		c := &groups[i]
		expected := len(c.Domains)
		if c.File != "" {
			b, err := c.GzipSource()
			if err != nil {
				return nil, err
			}
			raw, err := Inflate(b, 12<<20)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != entries[c.File].SHA {
				return nil, errors.New("invalid family category source")
			}
			for row := range strings.Lines(string(raw)) {
				row = strings.TrimSpace(row)
				if v, ok := strings.CutPrefix(row, "# Number of entries: "); ok {
					expected, _ = strconv.Atoi(v)
				}
				if d, ok := strings.CutPrefix(row, "*."); ok {
					c.Domains = append(c.Domains, d)
				}
			}
		}
		for i, d := range c.Domains {
			if !ValidName(d) {
				return nil, fmt.Errorf("invalid %s domain", c.ID)
			}
			c.Domains[i] = strings.ToLower(d)
		}
		slices.Sort(c.Domains)
		c.Domains = slices.Compact(c.Domains)
		c.Count = len(c.Domains)
		if expected == 0 || expected != c.Count {
			return nil, errors.New("incomplete family category list")
		}
	}
	return groups, nil
})
